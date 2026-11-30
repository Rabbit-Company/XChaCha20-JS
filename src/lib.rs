use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use wasm_bindgen::prelude::*;
use zeroize::Zeroize;

pub const KEY_LENGTH: usize = 32;
pub const NONCE_LENGTH: usize = 24;

fn cipher(key: &[u8]) -> Result<XChaCha20Poly1305, String> {
	XChaCha20Poly1305::new_from_slice(key).map_err(|_| format!("key must be {KEY_LENGTH} bytes"))
}

fn nonce(nonce: &[u8]) -> Result<&XNonce, String> {
	nonce.try_into().map_err(|_| format!("nonce must be {NONCE_LENGTH} bytes"))
}

pub fn seal(key: &[u8], nonce_bytes: &[u8], plaintext: &[u8], associated_data: &[u8]) -> Result<Vec<u8>, String> {
	cipher(key)?
		.encrypt(nonce(nonce_bytes)?, Payload { msg: plaintext, aad: associated_data })
		.map_err(|_| "encryption failed".to_string())
}

pub fn open(key: &[u8], nonce_bytes: &[u8], ciphertext: &[u8], associated_data: &[u8]) -> Result<Vec<u8>, String> {
	cipher(key)?
		.decrypt(nonce(nonce_bytes)?, Payload { msg: ciphertext, aad: associated_data })
		.map_err(|_| "decryption failed".to_string())
}

fn wiped<T>(result: Result<T, String>, secrets: &mut [&mut Vec<u8>]) -> Result<T, JsValue> {
	for secret in secrets.iter_mut() {
		secret.zeroize();
	}
	result.map_err(|error| JsValue::from_str(&error))
}

#[wasm_bindgen]
pub fn xchacha20poly1305_encrypt(mut key: Vec<u8>, nonce: Vec<u8>, mut plaintext: Vec<u8>, mut associated_data: Vec<u8>) -> Result<Vec<u8>, JsValue> {
	let result = seal(&key, &nonce, &plaintext, &associated_data);
	wiped(result, &mut [&mut key, &mut plaintext, &mut associated_data])
}

#[wasm_bindgen]
pub fn xchacha20poly1305_decrypt(mut key: Vec<u8>, nonce: Vec<u8>, ciphertext: Vec<u8>, mut associated_data: Vec<u8>) -> Result<Vec<u8>, JsValue> {
	let result = open(&key, &nonce, &ciphertext, &associated_data);
	wiped(result, &mut [&mut key, &mut associated_data])
}

#[cfg(test)]
mod tests {
	use super::*;

	fn hex(value: &str) -> Vec<u8> {
		(0..value.len()).step_by(2).map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap()).collect()
	}

	const PLAINTEXT: &[u8] = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";
	const AAD: &str = "50515253c0c1c2c3c4c5c6c7";
	const KEY: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f";
	const NONCE: &str = "404142434445464748494a4b4c4d4e4f5051525354555657";
	const CIPHERTEXT: &str = "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e";
	const TAG: &str = "c0875924c1c7987947deafd8780acf49";

	#[test]
	fn matches_the_ietf_test_vector() {
		let sealed = seal(&hex(KEY), &hex(NONCE), PLAINTEXT, &hex(AAD)).unwrap();

		assert_eq!(sealed, [hex(CIPHERTEXT), hex(TAG)].concat());
		assert_eq!(open(&hex(KEY), &hex(NONCE), &sealed, &hex(AAD)).unwrap(), PLAINTEXT);
	}

	#[test]
	fn rejects_any_modification() {
		let sealed = seal(&hex(KEY), &hex(NONCE), PLAINTEXT, &hex(AAD)).unwrap();

		for index in 0..sealed.len() {
			let mut tampered = sealed.clone();
			tampered[index] ^= 1;
			assert_eq!(open(&hex(KEY), &hex(NONCE), &tampered, &hex(AAD)), Err("decryption failed".to_string()));
		}

		assert!(open(&hex(KEY), &hex(NONCE), &sealed, b"other").is_err());
		assert!(open(&hex(KEY), &hex(NONCE), &sealed[..sealed.len() - 1], &hex(AAD)).is_err());

		let mut other_key = hex(KEY);
		other_key[31] ^= 1;
		assert!(open(&other_key, &hex(NONCE), &sealed, &hex(AAD)).is_err());
	}

	#[test]
	fn rejects_wrong_lengths() {
		assert_eq!(seal(&[0; 31], &[0; 24], b"", b""), Err("key must be 32 bytes".to_string()));
		assert_eq!(seal(&[0; 32], &[0; 12], b"", b""), Err("nonce must be 24 bytes".to_string()));
		assert_eq!(open(&[0; 33], &[0; 24], &[0; 16], b""), Err("key must be 32 bytes".to_string()));
		assert!(open(&[0; 32], &[0; 24], &[0; 15], b"").is_err());
	}

	#[test]
	fn handles_empty_plaintext() {
		let sealed = seal(&[7; 32], &[9; 24], b"", b"").unwrap();

		assert_eq!(sealed.len(), 16);
		assert_eq!(open(&[7; 32], &[9; 24], &sealed, b"").unwrap(), Vec::<u8>::new());
	}
}
