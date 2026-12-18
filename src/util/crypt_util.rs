use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit},
};
use the_fourth_utils::rand;
use the_fourth_utils::rand::Rng;

/// Bytes [`aes256_gcm_encrypt`] adds on top of its input: the 12-byte nonce it
/// prepends plus the 16-byte GCM tag.
pub const AES_GCM_OVERHEAD: usize = 12 + 16;

pub fn aes256_gcm_encrypt(key: &[u8], message: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| aes_gcm::Error)?;

    // GCM uses a 96-bit (12-byte) nonce.
    let mut nonce_bytes = [0u8; 12];
    rand::rng().fill_bytes(&mut nonce_bytes);

    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext = cipher.encrypt(nonce, message)?;

    // Store the nonce together with the ciphertext.
    let mut output = Vec::with_capacity(12 + ciphertext.len());
    output.extend_from_slice(&nonce_bytes);
    output.extend_from_slice(&ciphertext);

    Ok(output)
}

pub fn aes256_gcm_decrypt(key: &[u8], encrypted: &[u8]) -> Result<Vec<u8>, aes_gcm::Error> {
    if encrypted.len() < 12 + 16 {
        return Err(aes_gcm::Error);
    }

    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| aes_gcm::Error)?;

    let nonce = Nonce::from_slice(&encrypted[..12]);
    let ciphertext = &encrypted[12..];

    cipher.decrypt(nonce, ciphertext)
}

#[test]
fn rejects_bad_key_lengths() {
    for size in [0, 16, 31, 33] {
        let key = vec![0; size];
        assert!(aes256_gcm_encrypt(&key, b"test").is_err());
        assert!(aes256_gcm_decrypt(&key, &[0; AES_GCM_OVERHEAD]).is_err());
    }
}
