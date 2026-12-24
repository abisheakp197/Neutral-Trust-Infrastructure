import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, resolve } from "node:path";
import assert from "node:assert/strict";
import test from "node:test";

/**
 * The package has to work as a dependency, not only from its own source tree:
 * Node refuses to strip types under node_modules, so settling on `.ts` entry
 * points would make every `npm install` produce an unusable package.
 */
const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");

test("the packed tarball ships compiled JavaScript and points at it", () => {
  const output = execFileSync("npm", ["pack", "--dry-run", "--json"], {
    cwd: root,
    encoding: "utf8",
  });
  const [detail] = Object.values(JSON.parse(output)) as [{ files: { path: string }[] }];
  const shipped = new Set((detail?.files ?? []).map((file) => file.path));

  for (const required of ["dist/verify.js", "dist/verify.d.ts", "dist/cli.js"]) {
    assert.ok(shipped.has(required), `${required} is missing from the tarball`);
  }
  assert.ok(![...shipped].some((path) => path.endsWith(".tgz")), "the tarball contains itself");

  const manifest = JSON.parse(readFileSync(resolve(root, "package.json"), "utf8"));
  assert.equal(manifest.exports["."].default, "./dist/verify.js");
  assert.equal(manifest.exports["."].types, "./dist/verify.d.ts");
  assert.equal(manifest.bin["nti-verify"], "./dist/cli.js");
  assert.equal(manifest.main, "./dist/verify.js");
  assert.equal(manifest.scripts.prepack, "npm run build");
});
