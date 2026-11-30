/**
 * XChaCha20-Poly1305 authenticated encryption, compiled to WebAssembly from the audited RustCrypto
 * `chacha20poly1305` crate.
 *
 * Every message gets a new random 24 byte nonce. Any change to the ciphertext, the key or the associated
 * data makes decryption fail, so tampering is always detected.
 *
 * @example Encrypt and decrypt text
 * ```ts
 * import XChaCha20Poly1305 from "@rabbit-company/xchacha20/poly1305";
 *
 * const key = XChaCha20Poly1305.generateKey();
 * const ciphertext = await XChaCha20Poly1305.encrypt("4d7f2a9c1e8b", key);
 * const plaintext = await XChaCha20Poly1305.decrypt(ciphertext, key); // "4d7f2a9c1e8b"
 * ```
 *
 * @example Bind a ciphertext to its purpose with associated data
 * ```ts
 * import XChaCha20Poly1305 from "@rabbit-company/xchacha20/poly1305";
 *
 * const key = XChaCha20Poly1305.generateKey();
 * const ciphertext = await XChaCha20Poly1305.encrypt("4d7f2a9c1e8b", key, "password");
 *
 * await XChaCha20Poly1305.decrypt(ciphertext, key, "password"); // "4d7f2a9c1e8b"
 * await XChaCha20Poly1305.decrypt(ciphertext, key, "username").catch((error) => error.message); // "decryption failed"
 * ```
 *
 * @module
 */

export { XChaCha20Poly1305, default } from "./xchacha20poly1305.ts";
