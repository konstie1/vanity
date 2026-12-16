// Acceptance helper: opens sealed findings with static/vault.js and writes the CSV that
// static/export.js makes in the browser. Input and output are files in a private work directory.
//   node export_findings.js /static IN.json OUT.csv
"use strict";

const fs = require("node:fs");
const path = require("node:path");
const Module = require("node:module");

const [staticDir, input, output] = process.argv.slice(2);
const originalResolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  if (request === "libsodium-sumo") return path.join(staticDir, "vendor/libsodium/libsodium-sumo.js");
  return originalResolve.call(this, request, ...rest);
};
const sodium = require(path.join(staticDir, "vendor/libsodium/libsodium-wrappers-sumo.js"));
const vault = require(path.join(staticDir, "vault.js"));
const exporter = require(path.join(staticDir, "export.js"));

async function main() {
  await sodium.ready;
  const data = JSON.parse(fs.readFileSync(input, "utf8"));
  const publicKey = sodium.from_hex(data.public_key);
  const secretKey = sodium.from_hex(data.secret_key);
  const entries = data.findings.map((item) => {
    const opened = vault.openFinding(
      sodium, publicKey, secretKey, sodium.from_hex(item.sealed), item.address);
    try {
      return {
        network: item.network, format: item.format, address: item.address,
        note: "", createdAt: "", ...exporter.formatKey(sodium, item.format, opened),
      };
    } finally {
      sodium.memzero(opened.key);
    }
  });
  sodium.memzero(secretKey);
  fs.writeFileSync(output, exporter.toCsv(entries), { mode: 0o600 });
}

main();
