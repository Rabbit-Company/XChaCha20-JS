# XChaCha20-JS

XChaCha20-Poly1305 authenticated encryption and the original XChaCha20 cipher for browsers, Bun, Deno and Node.js.

```bash
npm i @rabbit-company/xchacha20
```

| Import                               | What you get                                                         | Size        |
| ------------------------------------ | -------------------------------------------------------------------- | ----------- |
| `@rabbit-company/xchacha20/poly1305` | `XChaCha20Poly1305`, authenticated encryption in WebAssembly         | about 53 kB |
| `@rabbit-company/xchacha20`          | `XChaCha20`, the original cipher in plain JavaScript, no WebAssembly | about 8 kB  |

## XChaCha20-Poly1305

Authenticated encryption built from the audited RustCrypto [`chacha20poly1305`](https://crates.io/crates/chacha20poly1305) crate and compiled to WebAssembly. Any change to the ciphertext, the key or the associated data makes decryption fail. Use it for new data.

```js
import XChaCha20Poly1305 from "@rabbit-company/xchacha20/poly1305";

const key = XChaCha20Poly1305.generateKey();
const ciphertext = await XChaCha20Poly1305.encrypt("4d7f2a9c1e8b", key, "password");
const plaintext = await XChaCha20Poly1305.decrypt(ciphertext, key, "password");
```

- The key is 32 bytes. `generateKey()` makes a random one.
- Every call uses a new random 24 byte nonce, so the same text never encrypts to the same output.
- The result is base64 of the nonce, the ciphertext and the 16 byte tag.
- The optional associated data is authenticated but not encrypted. Use it to bind a ciphertext to its purpose, such as a field name, so it can not be moved somewhere else. Decryption needs the same value.
- `decrypt` rejects with `decryption failed` for anything that is not authentic, without saying why. A key of the wrong length rejects with `key must be 32 bytes`.
- The key, plaintext and associated data are wiped from WebAssembly memory after every call.

## XChaCha20

> [!WARNING]
> `XChaCha20` does not detect changes to the ciphertext, so an attacker who can modify stored data can change the decrypted text without being noticed. It also only uses the first 32 characters of the key. Use `XChaCha20Poly1305` for new data. `XChaCha20` stays unchanged for reading data written by older versions.

```js
import XChaCha20 from "@rabbit-company/xchacha20";

const ciphertext = XChaCha20.encrypt("4d7f2a9c1e8b", secretKey);
const plaintext = XChaCha20.decrypt(ciphertext, secretKey);
```

A random nonce is generated and stored with every message.

## Building

```bash
bun run build-rust   # test the Rust code, compile it to WebAssembly and embed it
bun run build        # bundle module and dist
bun test
```

`build-rust` needs the `wasm32-unknown-unknown` Rust target.
