import dts from "bun-plugin-dts";
import { Logger } from "@rabbit-company/logger";
import fs from "fs/promises";

const logger = new Logger();

await fs.rm("./module", { recursive: true, force: true });
await fs.rm("./dist", { recursive: true, force: true });

logger.info("Start building module...");
const moduleBuild = await Bun.build({
	entrypoints: ["./src/xchacha20.ts", "./src/poly1305.ts"],
	outdir: "./module",
	target: "browser",
	format: "esm",
	naming: { entry: "[name].js" },
	plugins: [dts({ output: { noBanner: true }, compilationOptions: { preferredConfigPath: "./tsconfig.build.json" } })],
});
if (!moduleBuild.success) throw new AggregateError(moduleBuild.logs, "Building the module failed");
logger.info("Building module complete");

logger.info("Start bundling dist...");
const distBuild = await Bun.build({
	entrypoints: ["./src/index.ts"],
	outdir: "./dist",
	target: "browser",
	format: "esm",
	minify: true,
	sourcemap: "none",
});
if (!distBuild.success) throw new AggregateError(distBuild.logs, "Bundling dist failed");
await fs.cp("./src/index.html", "./dist/index.html");
logger.info("Bundling dist complete");
