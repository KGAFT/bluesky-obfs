use pin_project_lite::pin_project;
use std::io::{self, IoSlice};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default)]
struct Counters {
    read: AtomicU64,
    written: AtomicU64,
}

pin_project! {
    pub struct MeteredStream<S> {
        #[pin]
        inner: S,
        counters: Arc<Counters>,
    }
}

impl<S> MeteredStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            counters: Arc::default(),
        }
    }

    pub fn meter(&self) -> SpeedMeter {
        SpeedMeter {
            counters: self.counters.clone(),
            baseline: Mutex::new((
                Instant::now(),
                self.counters.read.load(Ordering::Relaxed),
                self.counters.written.load(Ordering::Relaxed),
            )),
        }
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct TransferSpeed {
    pub download_bytes_per_sec: f64,
    pub upload_bytes_per_sec: f64,
}

pub struct SpeedMeter {
    counters: Arc<Counters>,
    baseline: Mutex<(Instant, u64, u64)>,
}

impl SpeedMeter {
    pub fn sample(&self) -> TransferSpeed {
        let mut last = self.baseline.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        let elapsed = now.duration_since(last.0).as_secs_f64();
        if elapsed == 0.0 {
            return TransferSpeed::default();
        }
        let read = self.counters.read.load(Ordering::Relaxed);
        let written = self.counters.written.load(Ordering::Relaxed);
        let speed = TransferSpeed {
            download_bytes_per_sec: read.wrapping_sub(last.1) as f64 / elapsed,
            upload_bytes_per_sec: written.wrapping_sub(last.2) as f64 / elapsed,
        };
        *last = (now, read, written);
        speed
    }
}

impl<S: AsyncRead> AsyncRead for MeteredStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.project();
        let before = buf.filled().len();
        ready!(this.inner.poll_read(cx, buf))?;
        this.counters
            .read
            .fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite> AsyncWrite for MeteredStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        let count = ready!(this.inner.poll_write(cx, buf))?;
        this.counters
            .written
            .fetch_add(count as u64, Ordering::Relaxed);
        Poll::Ready(Ok(count))
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.project();
        let count = ready!(this.inner.poll_write_vectored(cx, bufs))?;
        this.counters
            .written
            .fetch_add(count as u64, Ordering::Relaxed);
        Poll::Ready(Ok(count))
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.project().inner.poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};
    use tokio::net::{TcpListener, TcpStream};

    #[test]
    fn concurrent_samples_count_one_transfer_once() {
        let meter = MeteredStream::new(()).meter();
        meter.counters.read.store(100, Ordering::Relaxed);
        std::thread::scope(|scope| {
            let calls: Vec<_> = (0..8).map(|_| scope.spawn(|| meter.sample())).collect();
            assert_eq!(
                calls
                    .into_iter()
                    .map(|t| t.join().unwrap())
                    .filter(|s| s.download_bytes_per_sec > 0.0)
                    .count(),
                1
            );
        });
    }

    #[tokio::test]
    async fn meters_localhost_tcp_stream() -> io::Result<()> {
        let addr = ("127.0.0.1", 19943);
        let listener = TcpListener::bind(addr).await?;
        let socket = TcpStream::connect(addr).await?;
        let (peer, _) = listener.accept().await?;
        let mut peer = MeteredStream::new(peer);
        let mut stream = MeteredStream::new(socket);
        let meter = stream.meter();
        let peer_meter = peer.meter();
        let start = meter.baseline.lock().unwrap().0;

        let request = b"ping";
        stream.write_all(request).await?;
        stream.shutdown().await?;
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await?;
        assert_eq!(received, request);

        let reply = b"pong from localhost";
        peer.write_all(reply).await?;
        peer.shutdown().await?;
        received.clear();
        stream.read_to_end(&mut received).await?;
        assert_eq!(received, reply);

        let speed = meter.sample();
        let seconds = (meter.baseline.lock().unwrap().0 - start).as_secs_f64();

        assert_eq!(speed.upload_bytes_per_sec, request.len() as f64 / seconds);
        assert_eq!(speed.download_bytes_per_sec, reply.len() as f64 / seconds);

        println!(
            " Send: Localhost TCP ({seconds:.6} s) | download {} B at {:.2} B/s | upload {} B at {:.2} B/s",
            reply.len(),
            speed.download_bytes_per_sec,
            request.len(),
            speed.upload_bytes_per_sec
        );

        let speed = peer_meter.sample();
        println!(
            " Receive: Localhost TCP ({seconds:.6} s) | download {} B at {:.2} B/s | upload {} B at {:.2} B/s",
            reply.len(),
            speed.download_bytes_per_sec,
            request.len(),
            speed.upload_bytes_per_sec
        );
        Ok(())
    }

    #[tokio::test]
    async fn samples_completed_transfers_in_each_direction() {
        let (inner, mut peer) = duplex(4);
        let mut stream = MeteredStream::new(inner);
        let meter = stream.meter();
        let start = meter.baseline.lock().unwrap().0;

        peer.write_all(b"in").await.unwrap();
        let mut incoming = [0; 2];
        stream.read_exact(&mut incoming).await.unwrap();
        assert_eq!(&incoming, b"in");

        stream.write_all(b"a").await.unwrap();
        let slices = [IoSlice::new(b"bcde"), IoSlice::new(b"f")];
        assert_eq!(stream.write_vectored(&slices).await.unwrap(), 3);
        stream.flush().await.unwrap();
        stream.shutdown().await.unwrap();
        let mut outgoing = Vec::new();
        peer.read_to_end(&mut outgoing).await.unwrap();
        assert_eq!(outgoing, b"abcd");

        let speed = meter.sample();
        let seconds = (meter.baseline.lock().unwrap().0 - start).as_secs_f64();
        println!(
            "Duplex ({seconds:.6} s) | download {} B at {:.2} B/s | upload {} B at {:.2} B/s",
            incoming.len(),
            speed.download_bytes_per_sec,
            outgoing.len(),
            speed.upload_bytes_per_sec
        );
        assert_eq!(speed.download_bytes_per_sec, 2.0 / seconds);
        assert_eq!(speed.upload_bytes_per_sec, 4.0 / seconds);
        let idle = meter.sample();
        println!(
            "Duplex idle | download {:.2} B/s | upload {:.2} B/s",
            idle.download_bytes_per_sec, idle.upload_bytes_per_sec
        );
        assert_eq!(idle.download_bytes_per_sec, 0.0);
        assert_eq!(idle.upload_bytes_per_sec, 0.0);
    }
}
