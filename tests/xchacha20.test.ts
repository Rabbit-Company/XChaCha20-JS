import { describe, expect, test } from "bun:test";
import XChaCha20 from "../src/xchacha20";
import XChaCha20Poly1305 from "../src/poly1305";
import init, { xchacha20poly1305_decrypt, xchacha20poly1305_encrypt } from "../src/xchacha20poly1305_wasm.js";
import wasm from "../src/xchacha20poly1305_wasm_base64.ts";

const hex = (value: string) => Uint8Array.from(value.match(/../g) ?? [], (byte) => parseInt(byte, 16));
const fromBase64 = (value: string) => Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
const toBase64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));

describe("XChaCha20Poly1305", () => {
	test("matches the IETF test vector", async () => {
		await init({ module_or_path: fromBase64(wasm) });

		const plaintext = new TextEncoder().encode(
			"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.",
		);
		const key = hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f");
		const nonce = hex("404142434445464748494a4b4c4d4e4f5051525354555657");
		const associatedData = hex("50515253c0c1c2c3c4c5c6c7");
		const expected =
			"bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e" +
			"c0875924c1c7987947deafd8780acf49";

		const sealed = xchacha20poly1305_encrypt(key, nonce, plaintext, associatedData);

		expect(Buffer.from(sealed).toString("hex")).toBe(expected);
		expect(xchacha20poly1305_decrypt(key, nonce, sealed, associatedData)).toEqual(plaintext);
	});

	test("loads once when many calls start together", async () => {
		const key = XChaCha20Poly1305.generateKey();
		const results = await Promise.all(Array.from({ length: 50 }, (_, index) => XChaCha20Poly1305.encrypt(`value ${index}`, key)));

		expect(await Promise.all(results.map((ciphertext) => XChaCha20Poly1305.decrypt(ciphertext, key)))).toEqual(
			Array.from({ length: 50 }, (_, index) => `value ${index}`),
		);
	});

	test.each([
		["empty text", ""],
		["ascii", "ImportedSecret-56841!"],
		["unicode", "č ž 🔑 日本 Ω"],
		["markup", '<img src=x onerror="alert(1)">'],
		["null characters", "a\u0000b\u0000"],
		["a long note", "x".repeat(10_000)],
	])("round trips %s", async (_name, plaintext) => {
		const key = XChaCha20Poly1305.generateKey();

		expect(await XChaCha20Poly1305.decrypt(await XChaCha20Poly1305.encrypt(plaintext, key, "password"), key, "password")).toBe(plaintext);
	});

	test("prefixes a nonce and appends a tag", async () => {
		const key = XChaCha20Poly1305.generateKey();
		const bytes = fromBase64(await XChaCha20Poly1305.encrypt("hello", key));

		expect(bytes.length).toBe(XChaCha20Poly1305.NONCE_LENGTH + 5 + XChaCha20Poly1305.TAG_LENGTH);
	});

	test("uses a fresh nonce for every encryption", async () => {
		const key = XChaCha20Poly1305.generateKey();
		const ciphertexts = await Promise.all(Array.from({ length: 1000 }, () => XChaCha20Poly1305.encrypt("same", key)));
		const nonces = new Set(ciphertexts.map((ciphertext) => toBase64(fromBase64(ciphertext).subarray(0, XChaCha20Poly1305.NONCE_LENGTH))));

		expect(new Set(ciphertexts).size).toBe(1000);
		expect(nonces.size).toBe(1000);
	});

	test("rejects every modified byte", async () => {
		const key = XChaCha20Poly1305.generateKey();
		const bytes = fromBase64(await XChaCha20Poly1305.encrypt("ImportedSecret-56841!", key, "password"));

		for (let index = 0; index < bytes.length; index += 1) {
			const tampered = bytes.slice();
			tampered[index]! ^= 1;
			await expect(XChaCha20Poly1305.decrypt(toBase64(tampered), key, "password")).rejects.toThrow("decryption failed");
		}
	});

	test("rejects another key, other associated data and truncation", async () => {
		const key = XChaCha20Poly1305.generateKey();
		const ciphertext = await XChaCha20Poly1305.encrypt("secret", key, "password");
		const bytes = fromBase64(ciphertext);

		await expect(XChaCha20Poly1305.decrypt(ciphertext, XChaCha20Poly1305.generateKey(), "password")).rejects.toThrow("decryption failed");
		await expect(XChaCha20Poly1305.decrypt(ciphertext, key, "website")).rejects.toThrow("decryption failed");
		await expect(XChaCha20Poly1305.decrypt(ciphertext, key)).rejects.toThrow("decryption failed");
		await expect(XChaCha20Poly1305.decrypt(toBase64(bytes.subarray(0, bytes.length - 1)), key, "password")).rejects.toThrow("decryption failed");
		await expect(XChaCha20Poly1305.decrypt(toBase64(bytes.subarray(0, 39)), key, "password")).rejects.toThrow("decryption failed");
	});

	test.each([
		["empty input", ""],
		["invalid base64", "not base64 at all!"],
		["base64 with whitespace", "AAAA AAAA"],
		["missing padding", "AAAAAAA"],
		["legacy ciphertext", "SwjDvcK8w7PCl8OBw6d5VkvDvRHCt8KTTUQ2wrIPYMKnw7PCtsOsesKwGGbCgXvDisOLXhEWH3XClcKCZh7CmMOGSRE="],
	])("rejects %s", async (_name, ciphertext) => {
		await expect(XChaCha20Poly1305.decrypt(ciphertext, XChaCha20Poly1305.generateKey())).rejects.toThrow("decryption failed");
	});

	test("rejects keys of the wrong length", async () => {
		await expect(XChaCha20Poly1305.encrypt("secret", new Uint8Array(31))).rejects.toThrow("key must be 32 bytes");
		await expect(XChaCha20Poly1305.decrypt(await XChaCha20Poly1305.encrypt("secret", new Uint8Array(32)), new Uint8Array(33))).rejects.toThrow(
			"key must be 32 bytes",
		);
	});

	test("generates random keys", () => {
		const keys = new Set(Array.from({ length: 100 }, () => toBase64(XChaCha20Poly1305.generateKey())));

		expect(keys.size).toBe(100);
		expect(XChaCha20Poly1305.generateKey()).toHaveLength(32);
	});
});

describe("XChaCha20", () => {
	const key = "0123456789abcdef".repeat(8);

	test.each([
		["ImportedSecret-56841!", "SwjDvcK8w7PCl8OBw6d5VkvDvRHCt8KTTUQ2wrIPYMKnw7PCtsOsesKwGGbCgXvDisOLXhEWH3XClcKCZh7CmMOGSRE="],
		["č ž 🔑 日本", "x7RWxqXCgPCilozCvOaVlOadkcOkFgMzFcKPNMK2woHCmMOMwoPCt8ONwrvDq8O5w4VnEkI3woAZw60="],
	])("decrypts %p written by version 1.0.2", (plaintext, ciphertext) => {
		expect(XChaCha20.decrypt(ciphertext, key)).toBe(`${plaintext}\u0000`);
	});

	test.each(["", "ImportedSecret-56841!", "č ž 🔑 日本", "x".repeat(100)])("round trips %p", (plaintext) => {
		expect(XChaCha20.decrypt(XChaCha20.encrypt(plaintext, key), key)).toBe(plaintext);
	});
});

describe("package entries", () => {
	const bundle = async (entry: string) => {
		const output = await Bun.build({ entrypoints: [entry], target: "browser", format: "esm" });
		expect(output.success).toBe(true);
		return output.outputs[0]!.text();
	};

	test("the main entry is pure JavaScript without WebAssembly", async () => {
		const code = await bundle("./src/xchacha20.ts");

		expect(code).not.toContain("WebAssembly");
		expect(code).not.toContain("xchacha20poly1305");
		expect(code.length).toBeLessThan(40_000);
	});

	test("the poly1305 entry brings the WebAssembly with it", async () => {
		const code = await bundle("./src/poly1305.ts");

		expect(code).toContain("WebAssembly");
		expect(code).toContain("XChaCha20Poly1305");
	});
});

describe("XChaCha20Poly1305 errors", () => {
	test("are Error objects for wrong key lengths when encrypting and decrypting", async () => {
		const encrypting = await XChaCha20Poly1305.encrypt("secret", new Uint8Array(16)).catch((error: unknown) => error);
		expect(encrypting).toBeInstanceOf(Error);
		expect((encrypting as Error).message).toBe("key must be 32 bytes");

		const decrypting = await XChaCha20Poly1305.decrypt(await XChaCha20Poly1305.encrypt("secret", XChaCha20Poly1305.generateKey()), new Uint8Array(0)).catch(
			(error: unknown) => error,
		);
		expect(decrypting).toBeInstanceOf(Error);
		expect((decrypting as Error).message).toBe("key must be 32 bytes");
	});

	test("never reveal why authentic decryption failed", async () => {
		const key = XChaCha20Poly1305.generateKey();
		for (const ciphertext of ["", "not base64!", "AAAA", btoa("x".repeat(39)), btoa("ÿ".repeat(80))]) {
			await expect(XChaCha20Poly1305.decrypt(ciphertext, key)).rejects.toThrow(/^decryption failed$/);
		}
	});

	test("reject ciphertext that decrypts to invalid UTF-8", async () => {
		await expect(XChaCha20Poly1305.decrypt("A".repeat(64), XChaCha20Poly1305.generateKey())).rejects.toThrow("decryption failed");
	});
});
