const wasm = await Bun.file("./pkg/xchacha20poly1305_wasm_bg.wasm").bytes();

const glue = await Bun.file("./pkg/xchacha20poly1305_wasm.js").text();
const typed = glue.includes("@ts-self-types") ? glue : `/* @ts-self-types="./xchacha20poly1305_wasm.d.ts" */\n${glue}`;

await Bun.write("./src/xchacha20poly1305_wasm.js", typed);
await Bun.write("./src/xchacha20poly1305_wasm.d.ts", Bun.file("./pkg/xchacha20poly1305_wasm.d.ts"));
await Bun.write("./src/xchacha20poly1305_wasm_base64.ts", `export default "${Buffer.from(wasm).toString("base64")}";\n`);
