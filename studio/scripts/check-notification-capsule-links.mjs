import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { byteDigest } from "../src/scripts/notification-pair-verify.mjs";

if (process.argv.length !== 3) throw new Error("Pass the compiled Studio distribution root");
const root = resolve(process.argv[2]);
const pages = "notification-capsule";
const output = ["capsule.json", "capsule.sha256", "check-notification-capsule.py"];
const [html, source, blob, sidecar, script] = await Promise.all(
  [pages + "/index.html", "notification-pair-validation/index.html", ...output.map((x) => pages + "/" + x)]
    .map((path) => readFile(resolve(root, path))),
);
if (!source.toString("utf8").includes('href="../notification-capsule/"')
    || output.some((name) => !html.toString("utf8").includes('href="./' + name + '"'))
    || sidecar.toString("utf8") !== byteDigest(blob) + "  capsule.json\n"
    || !script.toString("utf8").includes("using only the standard library")) {
  throw new Error("Missing capsule route, checker, or matching digest");
}
