import XChaCha20 from "./xchacha20";
import XChaCha20Poly1305 from "./poly1305";

const element = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

const aeadInput = element<HTMLTextAreaElement>("aead-input");
const aeadOutput = element<HTMLTextAreaElement>("aead-output");
const aeadKey = element<HTMLInputElement>("aead-key");
const aeadData = element<HTMLInputElement>("aead-data");
const aeadStatus = element<HTMLParagraphElement>("aead-status");

const toBase64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const fromBase64 = (text: string) => Uint8Array.from(atob(text.trim()), (character) => character.charCodeAt(0));

function key(): Uint8Array | null {
	try {
		const bytes = fromBase64(aeadKey.value);
		if (bytes.length === XChaCha20Poly1305.KEY_LENGTH) return bytes;
	} catch {}
	aeadStatus.textContent = "The key must be 32 bytes in base64. Press Generate key.";
	return null;
}

async function run(work: (key: Uint8Array) => Promise<string>, done: string): Promise<void> {
	const secret = key();
	if (!secret) return;
	try {
		aeadOutput.value = await work(secret);
		aeadStatus.textContent = done;
	} catch (error) {
		aeadOutput.value = "";
		aeadStatus.textContent = `Failed: ${error instanceof Error ? error.message : String(error)}`;
	}
}

aeadKey.value = toBase64(XChaCha20Poly1305.generateKey());

element("aead-generate").addEventListener("click", () => {
	aeadKey.value = toBase64(XChaCha20Poly1305.generateKey());
	aeadStatus.textContent = "New key generated.";
});

element("aead-encrypt").addEventListener(
	"click",
	() =>
		void run(
			(secret) => XChaCha20Poly1305.encrypt(aeadInput.value, secret, aeadData.value),
			"Encrypted. Paste the result above and press Decrypt to get the text back.",
		),
);

element("aead-decrypt").addEventListener(
	"click",
	() => void run((secret) => XChaCha20Poly1305.decrypt(aeadInput.value, secret, aeadData.value), "Decrypted and verified."),
);

element("aead-tamper").addEventListener("click", () => {
	try {
		const bytes = fromBase64(aeadOutput.value || aeadInput.value);
		const index = Math.floor(Math.random() * bytes.length);
		bytes[index]! ^= 1;
		aeadInput.value = toBase64(bytes);
		aeadStatus.textContent = `Changed one bit in byte ${index}. Press Decrypt to see it refused.`;
	} catch {
		aeadStatus.textContent = "Encrypt something first.";
	}
});

const text1Input = element<HTMLTextAreaElement>("text-1");
const text2Input = element<HTMLTextAreaElement>("text-2");
const secretKeyInput = element<HTMLInputElement>("secretKey");

element("btn-encrypt").addEventListener("click", () => {
	text2Input.value = XChaCha20.encrypt(text1Input.value, secretKeyInput.value);
});

element("btn-decrypt").addEventListener("click", () => {
	text2Input.value = XChaCha20.decrypt(text1Input.value, secretKeyInput.value);
});

function randomText(length: number): string {
	const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
	return Array.from(crypto.getRandomValues(new Uint8Array(length)), (byte) => charset.charAt(byte % charset.length)).join("");
}

async function timed(work: () => Promise<void> | void): Promise<number> {
	const started = performance.now();
	await work();
	return Math.round(performance.now() - started);
}

element("btn-start").addEventListener("click", async () => {
	const amount = Math.min(100_000, Math.max(1, parseInt(element<HTMLInputElement>("amount").value, 10) || 1));
	const perf = element<HTMLParagraphElement>("perf");
	const messages = Array.from({ length: amount }, () => randomText(30));
	const legacyKey = "lTmnm8G6X1ESDuVf1xnf2t1F4XpUZzZYfodPQQbprsx40k3n9d";
	const aead = XChaCha20Poly1305.generateKey();
	let legacy: string[] = [];
	let sealed: string[] = [];

	perf.innerText = `Encrypting and decrypting ${amount} random messages of 30 characters.\n`;
	await XChaCha20Poly1305.encrypt("", aead);

	perf.innerText += `XChaCha20-Poly1305 encrypt: ${await timed(async () => void (sealed = await Promise.all(messages.map((message) => XChaCha20Poly1305.encrypt(message, aead)))))} ms\n`;
	perf.innerText += `XChaCha20-Poly1305 decrypt: ${await timed(async () => void (await Promise.all(sealed.map((ciphertext) => XChaCha20Poly1305.decrypt(ciphertext, aead)))))} ms\n`;
	perf.innerText += `XChaCha20 encrypt: ${await timed(() => void (legacy = messages.map((message) => XChaCha20.encrypt(message, legacyKey))))} ms\n`;
	perf.innerText += `XChaCha20 decrypt: ${await timed(() => void legacy.map((ciphertext) => XChaCha20.decrypt(ciphertext, legacyKey)))} ms\n`;
});
