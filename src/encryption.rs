use aes_gcm::{aead::{Aead, KeyInit, AeadCore}, Aes256Gcm};
use aes_gcm::aead::generic_array::GenericArray;
use base64::{engine::general_purpose::STANDARD, Engine as _};
use argon2::{self, password_hash::{SaltString, rand_core::OsRng}};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, XChaCha20Poly1305, XNonce};
use thiserror::Error;
use zeroize::Zeroize;
use hmac::{Hmac, Mac, digest::KeyInit as HmacKeyInit};
use sha2::Sha256;
use ed25519_dalek::{SigningKey, VerifyingKey, Signature, Signer, Verifier};
use scrypt::{scrypt, Params as ScryptParams};
use rand::RngCore;

#[derive(Error, Debug)]
#[allow(dead_code)]
pub enum EncryptionError {
    #[error("Encryption failed: {0}")]
    EncryptionFailed(String),
    #[error("Decryption failed: {0}")]
    DecryptionFailed(String),
    #[error("Invalid key length")]
    InvalidKeyLength,
    #[error("Invalid data length")]
    InvalidDataLength,
    #[error("Hash error: {0}")]
    HashError(String),
    #[error("Signature error: {0}")]
    SignatureError(String),
    #[error("HMAC error: {0}")]
    HmacError(String),
    #[error("Key derivation error: {0}")]
    KeyDerivationError(String),
}

// Ed25519 key generation
#[allow(dead_code)]
pub fn generate_keypair() -> Result<(Vec<u8>, Vec<u8>), EncryptionError> {
    let mut rng = rand::thread_rng();
    let mut secret_bytes = [0u8; 32];
    rng.fill_bytes(&mut secret_bytes);
    let signing_key = SigningKey::from_bytes(&secret_bytes);
    let verifying_key = VerifyingKey::from(&signing_key);
    
    Ok((signing_key.to_bytes().to_vec(), verifying_key.to_bytes().to_vec()))
}

// Ed25519 signing
#[allow(dead_code)]
pub fn sign_message(message: &[u8], private_key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    let private_key: [u8; 32] = private_key.try_into().map_err(|_| {
        EncryptionError::SignatureError("Invalid private key length".to_string())
    })?;
    
    let signing_key = SigningKey::from_bytes(&private_key);
    let signature = signing_key.sign(message);
    Ok(signature.to_bytes().to_vec())
}

// Ed25519 signature verification
#[allow(dead_code)]
pub fn verify_signature(message: &[u8], signature: &[u8], public_key: &[u8]) -> Result<bool, EncryptionError> {
    let public_key: [u8; 32] = public_key.try_into().map_err(|_| {
        EncryptionError::SignatureError("Invalid public key length".to_string())
    })?;
    
    let verifying_key = VerifyingKey::from_bytes(&public_key).map_err(|_| {
        EncryptionError::SignatureError("Invalid public key".to_string())
    })?;
    
    let signature = Signature::from_slice(signature).map_err(|_| {
        EncryptionError::SignatureError("Invalid signature format".to_string())
    })?;
    
    Ok(verifying_key.verify(message, &signature).is_ok())
}

// HMAC-SHA256 generation
#[allow(dead_code)]
pub fn generate_hmac(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(key)
        .map_err(|e| EncryptionError::HmacError(e.to_string()))?;
    mac.update(data);
    Ok(mac.finalize().into_bytes().to_vec())
}

// HMAC-SHA256 verification
#[allow(dead_code)]
pub fn verify_hmac(data: &[u8], key: &[u8], hmac: &[u8]) -> Result<bool, EncryptionError> {
    let mut mac = <Hmac<Sha256> as HmacKeyInit>::new_from_slice(key)
        .map_err(|e| EncryptionError::HmacError(e.to_string()))?;
    mac.update(data);
    Ok(mac.verify_slice(hmac).is_ok())
}

// Scrypt key derivation
#[allow(dead_code)]
pub fn derive_key_scrypt(password: &str, salt: Option<&[u8]>) -> Result<Vec<u8>, EncryptionError> {
    let salt = match salt {
        Some(s) => s.to_vec(),
        None => {
            let mut salt = vec![0u8; 32];
            OsRng.fill_bytes(&mut salt);
            salt
        }
    };
    
    let params = ScryptParams::new(15, 8, 1, 32)
        .map_err(|e| EncryptionError::KeyDerivationError(e.to_string()))?;
    
    let mut key = vec![0u8; 32];
    scrypt(password.as_bytes(), &salt, &params, &mut key)
        .map_err(|e| EncryptionError::KeyDerivationError(e.to_string()))?;
    
    Ok(key)
}

// XChaCha20-Poly1305 encryption (extended nonce version)
#[allow(dead_code)]
pub fn encrypt_xchacha20(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    let key = Key::from_slice(key);
    let cipher = XChaCha20Poly1305::new(key);
    let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
    
    let encrypted = cipher.encrypt(&nonce, data)
        .map_err(|e| EncryptionError::EncryptionFailed(e.to_string()))?;
    
    let mut result = nonce.to_vec();
    result.extend_from_slice(&encrypted);
    Ok(result)
}

// XChaCha20-Poly1305 decryption
#[allow(dead_code)]
pub fn decrypt_xchacha20(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    if data.len() < 24 { // XChaCha20 uses 24-byte nonce
        return Err(EncryptionError::InvalidDataLength);
    }

    let key = Key::from_slice(key);
    let cipher = XChaCha20Poly1305::new(key);
    
    let nonce = XNonce::from_slice(&data[..24]);
    let ciphertext = &data[24..];
    
    cipher.decrypt(nonce, ciphertext)
        .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))
}

// Secure key derivation using Argon2 with improved parameters
#[allow(dead_code)]
pub fn derive_key(password: &str, salt: Option<&[u8]>) -> Result<Vec<u8>, EncryptionError> {
    let salt = match salt {
        Some(s) => SaltString::encode_b64(s).map_err(|e| EncryptionError::HashError(e.to_string()))?,
        None => SaltString::generate(&mut OsRng),
    };

    let argon2 = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        argon2::Params::new(32768, 4, 4, None).unwrap()
    );
    
    let password_hash = argon2::PasswordHash::generate(
        argon2,
        password.as_bytes(),
        &salt,
    ).map_err(|e| EncryptionError::HashError(e.to_string()))?;

    Ok(password_hash.hash.unwrap().as_bytes().to_vec())
}

// Enhanced encryption for sensitive data with additional authentication
#[allow(dead_code)]
pub fn encrypt_sensitive_data(data: &[u8], password: &str) -> Result<Vec<u8>, EncryptionError> {
    // Derive a strong key using Argon2
    let key = derive_key(password, None)?;
    
    // Encrypt using XChaCha20-Poly1305
    let encrypted = encrypt_xchacha20(data, &key)?;
    
    // Add HMAC for additional authentication
    let hmac = generate_hmac(&encrypted, &key)?;
    
    // Combine HMAC and encrypted data
    let mut result = hmac;
    result.extend_from_slice(&encrypted);
    
    Ok(result)
}

// Decrypt sensitive data with authentication verification
#[allow(dead_code)]
pub fn decrypt_sensitive_data(data: &[u8], password: &str) -> Result<Vec<u8>, EncryptionError> {
    if data.len() < 32 + 24 { // HMAC(32) + XChaCha20Poly1305 minimum size
        return Err(EncryptionError::InvalidDataLength);
    }

    // Split HMAC and encrypted data
    let (hmac, encrypted) = data.split_at(32);
    
    // Derive key
    let key = derive_key(password, None)?;
    
    // Verify HMAC
    if !verify_hmac(encrypted, &key, hmac)? {
        return Err(EncryptionError::HmacError("HMAC verification failed".to_string()));
    }
    
    // Decrypt data
    decrypt_xchacha20(encrypted, &key)
}

// ChaCha20-Poly1305 encryption (considered more secure than AES-GCM in some contexts)
#[allow(dead_code)]
pub fn encrypt_chacha20(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    let key = Key::from_slice(key);
    let cipher = ChaCha20Poly1305::new(key);
    let nonce = ChaCha20Poly1305::generate_nonce(&mut OsRng);
    
    let encrypted = cipher.encrypt(&nonce, data)
        .map_err(|e| EncryptionError::EncryptionFailed(e.to_string()))?;
    
    let mut result = nonce.to_vec();
    result.extend_from_slice(&encrypted);
    Ok(result)
}

// ChaCha20-Poly1305 decryption
#[allow(dead_code)]
pub fn decrypt_chacha20(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    if data.len() < 12 {
        return Err(EncryptionError::InvalidDataLength);
    }

    let key = Key::from_slice(key);
    let cipher = ChaCha20Poly1305::new(key);
    
    let nonce = Nonce::from_slice(&data[..12]);
    let ciphertext = &data[12..];
    
    cipher.decrypt(nonce, ciphertext)
        .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))
}

// Enhanced AES-GCM encryption with better key handling
#[allow(dead_code)]
pub fn encrypt_aes_gcm(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    if key.len() < 32 {
        return Err(EncryptionError::InvalidKeyLength);
    }

    let key = GenericArray::clone_from_slice(&key[..32]);
    let cipher = Aes256Gcm::new(&key);
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    
    let encrypted = cipher.encrypt(&nonce, data)
        .map_err(|e| EncryptionError::EncryptionFailed(e.to_string()))?;
    
    let mut result = nonce.to_vec();
    result.extend_from_slice(&encrypted);
    Ok(result)
}

// Enhanced AES-GCM decryption with better error handling
#[allow(dead_code)]
pub fn decrypt_aes_gcm(data: &[u8], key: &[u8]) -> Result<Vec<u8>, EncryptionError> {
    if data.len() < 12 {
        return Err(EncryptionError::InvalidDataLength);
    }
    if key.len() < 32 {
        return Err(EncryptionError::InvalidKeyLength);
    }

    let key = GenericArray::clone_from_slice(&key[..32]);
    let cipher = Aes256Gcm::new(&key);
    
    let nonce = GenericArray::from_slice(&data[..12]);
    let ciphertext = &data[12..];
    
    cipher.decrypt(nonce, ciphertext)
        .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))
}

// Secure string encryption
#[allow(dead_code)]
pub fn encrypt_string(data: &str, password: &str) -> Result<String, EncryptionError> {
    let key = derive_key(password, None)?;
    let encrypted = encrypt_chacha20(data.as_bytes(), &key)?;
    Ok(STANDARD.encode(&encrypted))
}

// Secure string decryption
#[allow(dead_code)]
pub fn decrypt_string(encrypted: &str, password: &str) -> Result<String, EncryptionError> {
    let key = derive_key(password, None)?;
    let decoded = STANDARD.decode(encrypted)
        .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))?;
    let decrypted = decrypt_chacha20(&decoded, &key)?;
    String::from_utf8(decrypted)
        .map_err(|e| EncryptionError::DecryptionFailed(e.to_string()))
}

// Secure file encryption
#[allow(dead_code)]
pub fn encrypt_file(data: &[u8], password: &str) -> Result<Vec<u8>, EncryptionError> {
    let key = derive_key(password, None)?;
    encrypt_aes_gcm(data, &key)
}

// Secure file decryption
#[allow(dead_code)]
pub fn decrypt_file(data: &[u8], password: &str) -> Result<Vec<u8>, EncryptionError> {
    let key = derive_key(password, None)?;
    decrypt_aes_gcm(data, &key)
}

// Secure memory wiping for sensitive data
#[allow(dead_code)]
pub fn secure_wipe<T: Zeroize>(mut data: T) {
    data.zeroize();
}

// XOR-based encoding with base64
pub fn z26(s: String) -> String {
    let key = b"xai_stealth_key_";
    let mut result = Vec::with_capacity(s.len());
    
    for (i, byte) in s.bytes().enumerate() {
        result.push(byte ^ key[i % key.len()]);
    }
    
    STANDARD.encode(&result)
}

// XOR-based decoding from base64
pub fn aa27(s: String) -> String {
    if let Ok(decoded) = STANDARD.decode(&s) {
        let key = b"xai_stealth_key_";
        let mut result = Vec::with_capacity(decoded.len());
        
        for (i, byte) in decoded.iter().enumerate() {
            result.push(byte ^ key[i % key.len()]);
        }
        
        String::from_utf8(result).unwrap_or_default()
    } else {
        String::new()
    }
}

// AES-GCM encryption for binary data
pub fn ad30(data: &[u8], key: &str) -> Result<Vec<u8>, anyhow::Error> {
    let key_bytes = key.as_bytes();
    let key_bytes = &key_bytes[..16.min(key_bytes.len())];
    let padded_key = if key_bytes.len() < 32 {
        let mut padded = Vec::from(key_bytes);
        padded.resize(32, 0);
        padded
    } else {
        Vec::from(&key_bytes[..32])
    };
    
    let key = GenericArray::clone_from_slice(&padded_key);
    let cipher = Aes256Gcm::new(&key);
    let nonce = Aes256Gcm::generate_nonce(&mut OsRng);
    
    let encrypted = cipher.encrypt(&nonce, data)
        .map_err(|_| anyhow::Error::msg("encryption failed"))?;
    let mut result = nonce.to_vec();
    result.extend_from_slice(&encrypted);
    
    Ok(result)
}

// AES-GCM decryption for binary data
pub fn ae31(data: &[u8], key: &str) -> Result<Vec<u8>, anyhow::Error> {
    if data.len() < 12 {
        return Err(anyhow::Error::msg("data too short"));
    }
    
    let key_bytes = key.as_bytes();
    let key_bytes = &key_bytes[..16.min(key_bytes.len())];
    let padded_key = if key_bytes.len() < 32 {
        let mut padded = Vec::from(key_bytes);
        padded.resize(32, 0);
        padded
    } else {
        Vec::from(&key_bytes[..32])
    };
    
    let key = GenericArray::clone_from_slice(&padded_key);
    let cipher = Aes256Gcm::new(&key);
    
    let nonce_bytes = &data[..12];
    let ciphertext = &data[12..];
    
    let nonce = GenericArray::from_slice(nonce_bytes);
    let decrypted = cipher.decrypt(nonce, ciphertext)
        .map_err(|_| anyhow::Error::msg("decryption failed"))?;
    
    Ok(decrypted)
}
