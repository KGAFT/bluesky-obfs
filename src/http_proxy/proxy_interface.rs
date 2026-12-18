use crate::Limits;
use crate::codec::tls_codec::TlsCodec;
use crate::dbg_log;
use crate::util::io_util::{
    EndPointSideChannel, SenderSideChannel, handler_channel_with_limits, receive_message,
    send_message,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, broadcast};
use tokio::time::timeout;
use tokio_util::bytes::Bytes;
use tokio_util::codec::{Framed, FramedParts};

const SETUP_TIMEOUT: Duration = Duration::from_secs(10);

pub struct ProxyInterface {
    connection_task: Option<tokio::task::JoinHandle<()>>,
    stop_sig: broadcast::Sender<()>,
    connection_dest: Arc<Mutex<Option<String>>>,
}

impl ProxyInterface {
    /// Bind the local setup proxy.
    ///
    /// The bind is awaited here rather than inside the spawned task: a failure
    /// (a second instance, or the port squatted) used to panic a detached task
    /// and surface much later as an unexplained handshake failure. Now it is an
    /// ordinary error at the call site.
    pub async fn new(port: u16) -> std::io::Result<(Self, SenderSideChannel)> {
        Self::with_limits(port, Limits::default()).await
    }

    pub async fn with_limits(
        port: u16,
        limits: Limits,
    ) -> std::io::Result<(Self, SenderSideChannel)> {
        let listener = TcpListener::bind(("127.0.0.1", port)).await?;
        let channel = handler_channel_with_limits(&limits);
        let stop_sig = broadcast::channel(1);
        let connection_dest = Arc::new(Mutex::new(None));
        let connection_dest_task = connection_dest.clone();
        let connection_task = tokio::task::spawn(async move {
            handle_connect(
                listener,
                channel.0,
                stop_sig.1,
                connection_dest_task,
                limits,
            )
            .await;
        });
        Ok((
            Self {
                connection_task: Some(connection_task),
                stop_sig: stop_sig.0,
                connection_dest,
            },
            channel.1,
        ))
    }

    pub async fn join_proxy(&mut self) {
        if let Some(handle) = self.connection_task.take() {
            // The task may already be gone (aborted, or panicked); joining is
            // best effort and must not take the caller down with it.
            let _ = handle.await;
        }
    }

    pub async fn connection_dest(&mut self) -> Option<String> {
        self.connection_dest.lock().await.clone()
    }

    pub async fn stop_proxy(&mut self) {
        // Errors only when there are no receivers left, i.e. the task already
        // exited — which is exactly the state this call is trying to reach.
        let _ = self.stop_sig.send(());
    }

    pub async fn abort_proxy(&mut self) {
        self.stop_proxy().await;
        if let Some(handle) = self.connection_task.take() {
            handle.abort()
        }
    }
}

impl Drop for ProxyInterface {
    fn drop(&mut self) {
        let _ = self.stop_sig.send(());
    }
}

/// Result of parsing the initial client request during proxy setup.
struct SetupResult {
    /// "host:port" of the requested destination — handed off via
    /// `connection_dest` for whatever owns dialing the real target.
    dest: String,
    /// For plain HTTP (non-CONNECT) requests, the full request (headers + any
    /// body already read off the client socket) that must go out as the
    /// first packet on the data channel, since it was consumed from the
    /// socket in order to parse it and find `dest`.
    initial_request: Option<Vec<u8>>,
    // The setup read may also have consumed bytes from the next record.
    read_ahead: Vec<u8>,
}

async fn handle_connect(
    listener: TcpListener,
    channel: EndPointSideChannel,
    mut stop_sig: broadcast::Receiver<()>,
    connection_dest: Arc<Mutex<Option<String>>>,
    limits: Limits,
) {
    // Keep shutdown available during accept, setup and backpressured sends.
    tokio::select! {
        _ = stop_sig.recv() => {}
        _ = run_session(listener, channel, connection_dest, limits) => {}
    }
}

async fn run_session(
    listener: TcpListener,
    channel: EndPointSideChannel,
    connection_dest: Arc<Mutex<Option<String>>>,
    limits: Limits,
) {
    let tx = channel.from_endpoint_snd;
    let mut rx = channel.to_endpoint_rcv;
    let Ok((mut client, _)) = listener.accept().await else {
        return;
    };
    client.set_nodelay(true).ok();
    let Ok(Some(setup)) = timeout(SETUP_TIMEOUT, proxy_setup(&mut client, &limits)).await else {
        return;
    };
    connection_dest.lock().await.replace(setup.dest);
    let mut parts = FramedParts::new(client, TlsCodec::new());
    parts.read_buf.extend_from_slice(&setup.read_ahead);
    let mut cli_stream = Framed::from_parts(parts);

    // Plain-HTTP case: the request was already consumed off the client
    // socket while parsing it for `dest`, so it must go out over the data
    // channel as the first packet before we start relaying further reads.
    // (CONNECT has nothing to replay — the 200 response already went
    // straight back to the client and the tunnel starts empty.)
    if let Some(initial) = setup.initial_request {
        if tx.send(Bytes::from(initial)).await.is_err() {
            return;
        }
    }

    loop {
        tokio::select! {
            // Bytes coming from the local client -> forward to the data channel.
            read = receive_message(&mut cli_stream)=> {
                    match read {
                        Ok(res) => {
                            match res {
                                Some(data) => {
                                    if tx.send(data.freeze()).await.is_err(){
                                        return
                                    }
                                }
                                None => {}
                            }
                        }
                        Err(disconnect) => {
                            if disconnect{
                                 dbg_log!("Client disconnected");
                                return;
                            }
                        }
                    }}

            // Bytes coming back from the data channel (the target's response) ->
            // write to the local client.
            data = rx.recv() => {
                match data {
                    Some(data) => {
                        if send_message(&mut cli_stream, data).await.is_err() {
                            return;
                        }
                    }
                    None => return,
                }
            }
        }
    }
}

async fn proxy_setup(client: &mut TcpStream, limits: &Limits) -> Option<SetupResult> {
    let mut buf = Vec::with_capacity(4096.min(limits.header_bytes));
    let mut scan = 0;
    let header_len = loop {
        if let Some(pos) = find_header_end(&buf[scan..]) {
            break scan + pos;
        }
        scan = buf.len().saturating_sub(3);
        read_more(client, &mut buf, limits.header_bytes).await?;
    };

    let mut headers = [httparse::EMPTY_HEADER; 64];
    let mut request = httparse::Request::new(&mut headers);
    if request.parse(&buf[..header_len]).ok()? != httparse::Status::Complete(header_len) {
        return None;
    }
    let (content_length, is_chunked) = framing(request.headers, limits)?;
    let path = request.path?;
    if request.method?.eq_ignore_ascii_case("CONNECT") {
        if is_chunked || content_length != 0 {
            return None;
        }
        let dest = path.to_owned();
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .ok()?;
        client.flush().await.ok()?;
        return Some(SetupResult {
            dest,
            initial_request: None,
            read_ahead: buf.split_off(header_len),
        });
    }

    let dest = extract_http_dest(path, &request)?;
    let end = if is_chunked {
        read_chunked_body(client, &mut buf, header_len, limits).await?
    } else {
        let end = header_len.checked_add(content_length)?;
        while buf.len() < end {
            read_more(client, &mut buf, end).await?;
        }
        end
    };

    Some(SetupResult {
        dest,
        read_ahead: buf.split_off(end),
        initial_request: Some(buf),
    })
}

fn framing(headers: &[httparse::Header<'_>], limits: &Limits) -> Option<(usize, bool)> {
    let mut content_length = None;
    let mut is_chunked = false;
    for header in headers {
        if header.name.eq_ignore_ascii_case("Content-Length") {
            let value = header.value.trim_ascii();
            if content_length.is_some() || value.is_empty() || !value.iter().all(u8::is_ascii_digit)
            {
                return None;
            }
            let len = std::str::from_utf8(value).ok()?.parse::<usize>().ok()?;
            if len > limits.setup_body_bytes {
                return None;
            }
            content_length = Some(len);
        } else if header.name.eq_ignore_ascii_case("Transfer-Encoding") {
            if is_chunked || !header.value.trim_ascii().eq_ignore_ascii_case(b"chunked") {
                return None;
            }
            is_chunked = true;
        }
    }
    if content_length.is_some() && is_chunked {
        return None;
    }
    Some((content_length.unwrap_or(0), is_chunked))
}

// The encoded body budget includes chunk metadata and trailers.
async fn read_chunked_body(
    client: &mut TcpStream,
    buf: &mut Vec<u8>,
    body_start: usize,
    limits: &Limits,
) -> Option<usize> {
    let limit = body_start.checked_add(limits.setup_body_bytes)?;
    let mut pos = body_start;
    loop {
        let line_limit = limit.min(pos.checked_add(limits.chunk_line_bytes)?);
        let size_line_end = read_line_end(client, buf, pos, line_limit).await?;
        let line = &buf[pos..size_line_end];
        let httparse::Status::Complete((used, size)) = httparse::parse_chunk_size(line).ok()?
        else {
            return None;
        };
        if used != line.len() || !line[0].is_ascii_hexdigit() {
            return None;
        }
        let chunk_size = usize::try_from(size).ok()?;
        if chunk_size == 0 {
            pos = size_line_end;
            let trailer_limit = limit.min(pos.checked_add(limits.trailer_bytes)?);
            loop {
                let end = read_line_end(client, buf, pos, trailer_limit).await?;
                if end == pos + 2 {
                    let mut trailers = [httparse::EMPTY_HEADER; 64];
                    let httparse::Status::Complete((used, fields)) =
                        httparse::parse_headers(&buf[size_line_end..end], &mut trailers).ok()?
                    else {
                        return None;
                    };
                    if used != end - size_line_end
                        || fields.iter().any(|field| {
                            field.name.eq_ignore_ascii_case("Content-Length")
                                || field.name.eq_ignore_ascii_case("Transfer-Encoding")
                        })
                    {
                        return None;
                    }
                    return Some(end);
                }
                pos = end;
            }
        }

        let chunk_end = size_line_end.checked_add(chunk_size)?.checked_add(2)?;
        if chunk_end > limit {
            return None;
        }
        while buf.len() < chunk_end {
            read_more(client, buf, chunk_end).await?;
        }
        if &buf[chunk_end - 2..chunk_end] != b"\r\n" {
            return None;
        }
        pos = chunk_end;
    }
}

async fn read_line_end(
    client: &mut TcpStream,
    buf: &mut Vec<u8>,
    start: usize,
    limit: usize,
) -> Option<usize> {
    let mut scan = start;
    loop {
        let end = buf.len().min(limit);
        if let Some(rel) = buf[scan..end].iter().position(|&b| b == b'\n') {
            let lf = scan + rel;
            return (lf > start && buf[lf - 1] == b'\r').then_some(lf + 1);
        }
        scan = end;
        read_more(client, buf, limit).await?;
    }
}

async fn read_more(client: &mut TcpStream, buf: &mut Vec<u8>, limit: usize) -> Option<()> {
    let mut tmp = [0u8; 4096];
    let take = limit.checked_sub(buf.len())?.min(tmp.len());
    if take == 0 {
        return None;
    }
    let n = client.read(&mut tmp[..take]).await.ok()?;
    if n == 0 {
        return None;
    }
    buf.extend_from_slice(&tmp[..n]);
    Some(())
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn extract_http_dest(path: &str, request: &httparse::Request) -> Option<String> {
    if let Some(rest) = path
        .strip_prefix("http://")
        .or_else(|| path.strip_prefix("https://"))
    {
        let host_port = rest.split('/').next().unwrap_or(rest);
        return Some(match host_port.split_once(':') {
            Some((h, p)) => format!("{h}:{p}"),
            None => format!("{host_port}:80"),
        });
    }

    request
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case("Host"))
        .and_then(|h| std::str::from_utf8(h.value).ok())
        .map(|host| {
            if host.contains(':') {
                host.to_string()
            } else {
                format!("{host}:80")
            }
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const POST: &[u8] = b"POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n";

    async fn pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let writer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        (writer, listener.accept().await.unwrap().0)
    }

    async fn parse(bytes: &[u8]) -> Option<SetupResult> {
        parse_with_limits(bytes, &Limits::default()).await
    }

    async fn parse_with_limits(bytes: &[u8], limits: &Limits) -> Option<SetupResult> {
        let (mut writer, mut reader) = pair().await;
        writer.write_all(bytes).await.unwrap();
        timeout(Duration::from_secs(2), proxy_setup(&mut reader, limits))
            .await
            .expect("setup stalled while the sender kept the socket open")
    }

    #[tokio::test]
    async fn enforces_custom_setup_limits() {
        let limits = crate::MemoryLimits {
            header_bytes: POST.len(),
            setup_body_bytes: 12,
            chunk_line_bytes: 3,
            trailer_bytes: 2,
            ..Default::default()
        }
        .build()
        .unwrap();
        let exact = [POST, b"2\r\nok\r\n0\r\n\r\n"].concat();
        assert!(parse_with_limits(&exact, &limits).await.is_some());
        for body in [
            &b"3\r\nabc\r\n0\r\n\r\n"[..],
            b"0;x\r\n\r\n",
            b"0\r\nX: v\r\n\r\n",
        ] {
            assert!(
                parse_with_limits(&[POST, body].concat(), &limits)
                    .await
                    .is_none()
            );
        }
        let fixed = b"POST / HTTP/1.1\r\nHost: test\r\nContent-Length: 13\r\n\r\n";
        assert!(parse_with_limits(fixed, &limits).await.is_none());
        let smaller = crate::MemoryLimits {
            header_bytes: POST.len() - 1,
            ..Default::default()
        }
        .build()
        .unwrap();
        assert!(parse_with_limits(&exact, &smaller).await.is_none());
    }

    #[tokio::test]
    async fn accepts_empty_or_populated_trailers_without_eof() {
        for body in [
            &b"0\r\n\r\n"[..],
            b"2;ext=true\r\nhi\r\n0\r\nX-Checksum: ok\r\n\r\n",
        ] {
            let bytes = [POST, body].concat();
            let request = parse(&bytes).await.unwrap();
            assert_eq!(request.initial_request.unwrap(), bytes);
            assert_eq!(request.dest, "localhost:80");
        }
    }

    #[tokio::test]
    async fn detects_boundary_with_fragmented_crlf_and_trailing_data() {
        let (mut writer, mut reader) = pair().await;
        let mut buf = b"1\r\na\r\n0\r".to_vec();
        writer.write_all(b"\n\r\n").await.unwrap();
        let end = read_chunked_body(&mut reader, &mut buf, 0, &Limits::default())
            .await
            .unwrap();
        assert_eq!(end, buf.len());
        buf.extend_from_slice(b"next");
        let end = read_chunked_body(&mut reader, &mut buf, 0, &Limits::default())
            .await
            .unwrap();
        assert_eq!(&buf[end..], b"next");
    }

    #[tokio::test]
    async fn rejects_invalid_lengths_and_delimiters_without_more_reads() {
        for body in [
            &b"ffffffffffffffff\r\n"[..],
            b"100000\r\n",
            b"1\r\nax\n0\r\n\r\n",
            b"0\r\nContent-Length: 1\r\n\r\n",
            b";bad\r\n\r\n",
        ] {
            assert!(parse(&[POST, body].concat()).await.is_none());
        }
        let limits = Limits::default();
        let line = vec![b'1'; limits.chunk_line_bytes];
        assert!(parse(&[POST, &line].concat()).await.is_none());
        let trailers = vec![b'a'; limits.trailer_bytes];
        assert!(parse(&[POST, b"0\r\n", &trailers].concat()).await.is_none());
    }

    #[tokio::test]
    async fn accepts_exact_encoded_budget_and_rejects_one_more_byte() {
        let (_writer, mut reader) = pair().await;
        let limits = Limits::default();
        // Five size digits, three CRLFs and the final zero plus CRLF.
        for extra in [0, 1] {
            let size = limits.setup_body_bytes - 14 + extra;
            let mut buf = format!("{size:x}\r\n").into_bytes();
            buf.resize(buf.len() + size, b'a');
            buf.extend_from_slice(b"\r\n0\r\n\r\n");
            assert_eq!(buf.len(), limits.setup_body_bytes + extra);
            assert_eq!(
                read_chunked_body(&mut reader, &mut buf, 0, &Limits::default()).await,
                (extra == 0).then_some(limits.setup_body_bytes)
            );
        }
    }

    #[tokio::test]
    async fn enforces_cumulative_chunk_budget() {
        let (_writer, mut reader) = pair().await;
        let mut buf = b"ffff0\r\n".to_vec();
        buf.resize(buf.len() + 0xffff0, b'x');
        buf.extend_from_slice(b"\r\n4\r\n");
        assert!(
            timeout(
                Duration::from_secs(1),
                read_chunked_body(&mut reader, &mut buf, 0, &Limits::default())
            )
            .await
            .unwrap()
            .is_none()
        );
    }

    #[tokio::test]
    async fn checks_all_framing_headers_before_forwarding() {
        for header in [
            "Content-Length: +1",
            "Content-Length: 1048577",
            "Content-Length: 0\r\ncontent-length: 0",
            "Content-Length: 0\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked",
            "Transfer-Encoding: xchunked",
            "Transfer-Encoding: chunked, gzip",
            "Transfer-Encoding: gzip, chunked",
        ] {
            let bytes = format!("POST / HTTP/1.1\r\nHost: local\r\n{header}\r\n\r\n0\r\n\r\n");
            assert!(parse(bytes.as_bytes()).await.is_none(), "{header}");
        }
        let bytes = b"POST / HTTP/1.1\r\nHost: local\r\nContent-Length: 2\r\n\r\nok";
        assert_eq!(parse(bytes).await.unwrap().initial_request.unwrap(), bytes);
    }

    #[tokio::test]
    async fn shutdown_interrupts_an_idle_client() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut writer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        writer.write_all(b"GET /").await.unwrap();
        let (channel, _other) = handler_channel_with_limits(&Limits::default());
        let (stop, rx) = broadcast::channel(1);
        let session = handle_connect(listener, channel, rx, Arc::default(), Limits::default());
        tokio::pin!(session);
        assert!(
            timeout(Duration::from_millis(20), &mut session)
                .await
                .is_err()
        );
        stop.send(()).unwrap();
        timeout(Duration::from_secs(1), session).await.unwrap();
    }
}
