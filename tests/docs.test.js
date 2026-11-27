import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";

test("docs/configuration.md lists every environment variable read in config.js (run `bun scripts/envtable.js` if this fails)", () => {
  const names = [...readFileSync("shield/src/config.js", "utf8").matchAll(/(?:num|str)\("([A-Z_0-9]+)"/g)].map((m) => m[1]);
  const doc = readFileSync("docs/configuration.md", "utf8");
  expect(names.length).toBeGreaterThan(30);
  for (const n of names) expect(doc).toContain(`\`${n}\``);
});

test("no source file reads process.env outside config.js", () => {
  for (const f of ["proxy", "detector", "api", "db", "ml", "metrics", "firewall", "index", "logger"]) {
    expect(readFileSync(`shield/src/${f}.js`, "utf8")).not.toContain("process.env");
  }
});
