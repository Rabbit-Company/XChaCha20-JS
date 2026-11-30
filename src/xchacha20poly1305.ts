import init, { xchacha20poly1305_decrypt, xchacha20poly1305_encrypt } from "./xchacha20poly1305_wasm.js";
import wasm from "./xchacha20poly1305_wasm_base64.ts";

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
export namespace XChaCha20Poly1305 {
	/** Key length in bytes. */
	export const KEY_LENGTH = 32;
	/** Nonce length in bytes. */
	export const NONCE_LENGTH = 24;
	/** Authentication tag length in bytes. */
	export const TAG_LENGTH = 16;

	const encoder = new TextEncoder();
	let loading: Promise<unknown> | null = null;

	function load(): Promise<unknown> {
		loading ??= init({ module_or_path: fromBase64(wasm) }).catch((error) => {
			loading = null;
			throw error;
		});
		return loading;
	}

	function failure(error: unknown, fallback: string): Error {
		return new Error(typeof error === "string" && /^(key|nonce) must be/.test(error) ? error : fallback);
	}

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
	export function generateKey(): Uint8Array {
		return crypto.getRandomValues(new Uint8Array(KEY_LENGTH));
	}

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
	export async function encrypt(plaintext: string, key: Uint8Array, associatedData = ""): Promise<string> {
		await load();

		const nonce = crypto.getRandomValues(new Uint8Array(NONCE_LENGTH));
		const message = encoder.encode(plaintext);

		try {
			return toBase64(concat(nonce, xchacha20poly1305_encrypt(key, nonce, message, encoder.encode(associatedData))));
		} catch (error) {
			throw failure(error, "encryption failed");
		} finally {
			message.fill(0);
		}
	}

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
	export async function decrypt(ciphertext: string, key: Uint8Array, associatedData = ""): Promise<string> {
		await load();

		const bytes = decodeCiphertext(ciphertext);
		let opened: Uint8Array | null = null;

		try {
			opened = xchacha20poly1305_decrypt(key, bytes.subarray(0, NONCE_LENGTH), bytes.subarray(NONCE_LENGTH), encoder.encode(associatedData));
			return new TextDecoder("utf-8", { fatal: true }).decode(opened);
		} catch (error) {
			throw failure(error, "decryption failed");
		} finally {
			opened?.fill(0);
		}
	}

	function decodeCiphertext(ciphertext: string): Uint8Array {
		let bytes: Uint8Array;

		try {
			bytes = fromBase64(ciphertext);
		} catch {
			throw new Error("decryption failed");
		}

		if (bytes.length < NONCE_LENGTH + TAG_LENGTH) throw new Error("decryption failed");

		return bytes;
	}

	function concat(first: Uint8Array, second: Uint8Array): Uint8Array {
		const result = new Uint8Array(first.length + second.length);
		result.set(first);
		result.set(second, first.length);

		return result;
	}

	function toBase64(bytes: Uint8Array): string {
		let binary = "";
		for (let index = 0; index < bytes.length; index += 0x8000) binary += String.fromCharCode(...bytes.subarray(index, index + 0x8000));

		return btoa(binary);
	}

	function fromBase64(text: string): Uint8Array {
		if (!/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) throw new Error("invalid base64");

		return Uint8Array.from(atob(text), (character) => character.charCodeAt(0));
	}
}

export default XChaCha20Poly1305;
