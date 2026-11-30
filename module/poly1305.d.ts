/**
 * XChaCha20-Poly1305 authenticated encryption, compiled to WebAssembly from the RustCrypto `chacha20poly1305` crate.
 *
 * Any change to the ciphertext, the key or the associated data makes decryption fail. The WebAssembly module is
 * embedded and loads on first use.
 *
 * @example
 * ```ts
 * import XChaCha20Poly1305 from "@rabbit-company/xchacha20/poly1305";
 *
 * const key = XChaCha20Poly1305.generateKey();
 * const ciphertext = await XChaCha20Poly1305.encrypt("4d7f2a9c1e8b", key);
 * const plaintext = await XChaCha20Poly1305.decrypt(ciphertext, key);
 * ```
 */
export declare namespace XChaCha20Poly1305 {
	/** Key length in bytes. */
	const KEY_LENGTH = 32;
	/** Nonce length in bytes. */
	const NONCE_LENGTH = 24;
	/** Authentication tag length in bytes. */
	const TAG_LENGTH = 16;
	/**
	 * Creates a random 32 byte key with the platform's cryptographic random generator.
	 *
	 * Store it securely, for example derived from a password with Argon2id or wrapped by another key.
	 *
	 * @returns {Uint8Array} A new key.
	 *
	 * @example
	 * ```ts
	 * const key = XChaCha20Poly1305.generateKey(); // Uint8Array of 32 random bytes
	 * ```
	 */
	function generateKey(): Uint8Array;
	/**
	 * Encrypts and authenticates text with a new random nonce.
	 *
	 * @param {string} plaintext - Text to encrypt, encoded as UTF-8.
	 * @param {Uint8Array} key - A 32 byte key.
	 * @param {string} [associatedData=""] - Text that is authenticated but not encrypted. Decryption needs the same value.
	 * @returns {Promise<string>} Base64 of the nonce, the ciphertext and the tag. Rejects with `key must be 32 bytes` for a key of another length.
	 *
	 * @example
	 * ```ts
	 * const key = XChaCha20Poly1305.generateKey();
	 * const ciphertext = await XChaCha20Poly1305.encrypt("4d7f2a9c1e8b", key, "password");
	 * ```
	 */
	function encrypt(plaintext: string, key: Uint8Array, associatedData?: string): Promise<string>;
	/**
	 * Checks and decrypts text from {@link encrypt}.
	 *
	 * @param {string} ciphertext - Base64 from {@link encrypt}.
	 * @param {Uint8Array} key - The 32 byte key it was encrypted with.
	 * @param {string} [associatedData=""] - The associated data it was encrypted with.
	 * @returns {Promise<string>} The original text. Rejects with `decryption failed` when the ciphertext, the key or the associated data does not match.
	 *
	 * @example
	 * ```ts
	 * const key = XChaCha20Poly1305.generateKey();
	 * const ciphertext = await XChaCha20Poly1305.encrypt("4d7f2a9c1e8b", key, "password");
	 *
	 * try {
	 * 	const plaintext = await XChaCha20Poly1305.decrypt(ciphertext, key, "password");
	 * } catch {
	 * 	// The ciphertext was changed, or the key or associated data is wrong.
	 * }
	 * ```
	 */
	function decrypt(ciphertext: string, key: Uint8Array, associatedData?: string): Promise<string>;
}

export {
	XChaCha20Poly1305 as default,
};

export {};
