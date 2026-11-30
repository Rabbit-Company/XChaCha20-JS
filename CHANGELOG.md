# Changelog

## 2.4.0

### New

- `XChaCha20Poly1305` for authenticated encryption, imported from `@rabbit-company/xchacha20/poly1305`. It is built from the audited RustCrypto `chacha20poly1305` crate and compiled to WebAssembly, matches the IETF test vector, and rejects any change to the ciphertext, the key or the associated data.
- The key, plaintext and associated data are wiped from WebAssembly memory after every call.

### Changes

- The main entry `@rabbit-company/xchacha20` is unchanged and contains no WebAssembly. The new cipher lives in its own entry, so projects that only use `XChaCha20` download nothing extra.
- Added `exports`, `types` and `sideEffects` to `package.json` and removed the `typescript` peer dependency.
- The README warns that `XChaCha20` does not detect tampering.
- The demo page in `dist` now covers both ciphers, with key generation, associated data, a button that tampers with one byte, and a performance test of both.
- `build-rust` runs the Rust tests and no longer runs `cargo update`. `Cargo.lock` is committed, so builds are reproducible.
- Updated the build tools: wasm-pack 0.15, bun-plugin-dts 0.4, @rabbit-company/logger 5 and @types/bun 1.4.
- Added a test suite covering the IETF test vector, tampering, wrong keys, every byte of the ciphertext, Unicode text and data written by version 1.0.2.
