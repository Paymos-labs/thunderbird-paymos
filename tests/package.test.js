import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import {
  EXTENSION_FILES,
  buildDeterministicZip,
  buildXpi,
  lintPackagedSource,
  validateManifest,
  verifyZipArchive,
} from "../scripts/build-xpi.mjs";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");

describe("Thunderbird ATN manifest, zero-unsafe-API static lint, and deterministic .xpi build", () => {
  it("passes strict ATN Manifest V3 schema checks with least-privilege permissions", () => {
    const pkg = JSON.parse(readFileSync(join(rootDir, "package.json"), "utf8"));
    const manifest = JSON.parse(readFileSync(join(rootDir, "manifest.json"), "utf8"));

    expect(validateManifest(manifest, pkg.version)).toEqual([]);
    expect(manifest.manifest_version).toBe(3);
    expect(manifest.browser_specific_settings.gecko.id).toBe("paymos-payments@paymos.io");
    expect(manifest.browser_specific_settings.gecko.strict_min_version).toBe("128.0");
    expect(manifest.permissions).toEqual(["compose", "storage"]);
    expect(manifest.host_permissions).toEqual(["https://api.paymos.io/*"]);
    expect(manifest.homepage_url).toBe("https://paymos.io/docs/overview");
  });

  it("contains zero innerHTML, outerHTML, insertAdjacentHTML, eval, Function, or inline script patterns across all packaged files", () => {
    const issues = [];
    for (const relPath of EXTENSION_FILES) {
      if (relPath.endsWith(".png")) continue;
      const content = readFileSync(join(rootDir, relPath), "utf8");
      issues.push(...lintPackagedSource(relPath, content));
    }
    expect(issues).toEqual([]);
  });

  it("builds a byte-identical deterministic .xpi archive with verified PKZIP headers and CRC-32", () => {
    const pkg = JSON.parse(readFileSync(join(rootDir, "package.json"), "utf8"));
    const first = buildXpi(rootDir);
    const second = buildXpi(rootDir);

    expect(first.xpiName).toBe(`paymos-thunderbird-${pkg.version}.xpi`);
    expect(first.sha256).toBe(second.sha256);
    expect(first.byteLength).toBe(second.byteLength);

    const zipBytes = readFileSync(first.xpiPath);
    const entries = verifyZipArchive(zipBytes);
    expect(entries.map((e) => e.name).sort()).toEqual([...EXTENSION_FILES].sort());

    const manifestEntry = entries.find((e) => e.name === "manifest.json");
    expect(manifestEntry).toBeDefined();
    expect(JSON.parse(manifestEntry.data.toString("utf8")).version).toBe(pkg.version);
  });

  it("rejects tampered ZIP entry names, LFH filename mismatch, and LFH metadata parity mismatch", () => {
    const validZip = buildDeterministicZip([
      { name: "hello.txt", data: Buffer.from("hello paymos world", "utf8") },
    ]);
    expect(verifyZipArchive(validZip)).toHaveLength(1);

    // Tamper LFH filename (offset 30..39) while keeping CDH intact
    const lfhNameMismatch = Buffer.from(validZip);
    lfhNameMismatch.write("xello.txt", 30, "utf8");
    expect(() => verifyZipArchive(lfhNameMismatch)).toThrow(/Local File Header name mismatch/);

    // Tamper LFH CRC (offset 14..18) while keeping CDH intact
    const lfhCrcMismatch = Buffer.from(validZip);
    lfhCrcMismatch.writeUInt32LE(0xdeadbeef, 14);
    expect(() => verifyZipArchive(lfhCrcMismatch)).toThrow(/Local File Header metadata mismatch/);

    // Tamper CDH entry name to traversal "../bad.tx"
    const cdOffset = validZip.readUInt32LE(validZip.length - 6);
    const traversalZip = Buffer.from(validZip);
    traversalZip.write("../bad.tx", cdOffset + 46, "utf8");
    expect(() => verifyZipArchive(traversalZip)).toThrow(/Unsafe ZIP entry name/);

    // Tamper CDH entry name to Windows drive prefix "C:bad.txt"
    const driveZip = Buffer.from(validZip);
    driveZip.write("C:bad.txt", cdOffset + 46, "utf8");
    expect(() => verifyZipArchive(driveZip)).toThrow(/Unsafe ZIP entry name/);

    // Tamper CDH entry name to contain NUL byte
    const nulZip = Buffer.from(validZip);
    nulZip.write("hel\u0000o.txt", cdOffset + 46, "utf8");
    expect(() => verifyZipArchive(nulZip)).toThrow(/Unsafe ZIP entry name/);

    // Duplicate entry names in archive
    const dupZip = buildDeterministicZip([
      { name: "dup.txt", data: Buffer.from("one", "utf8") },
      { name: "dup.txt", data: Buffer.from("two", "utf8") },
    ]);
    expect(() => verifyZipArchive(dupZip)).toThrow(/Duplicate ZIP entry name/);

    // Payload overflowing into Central Directory
    const overflowZip = Buffer.from(validZip);
    overflowZip.writeUInt32LE(9999, cdOffset + 20);
    expect(() => verifyZipArchive(overflowZip)).toThrow(/overflows into Central Directory/);

    // Standalone PRIVACY.md and CHANGELOG.md exist and are non-empty
    expect(readFileSync(join(rootDir, "PRIVACY.md"), "utf8")).toContain("paymos-payments@paymos.io");
    expect(readFileSync(join(rootDir, "CHANGELOG.md"), "utf8")).toContain("[1.0.0]");
  });
});
