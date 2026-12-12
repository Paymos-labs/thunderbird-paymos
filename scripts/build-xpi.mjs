/**
 * Deterministic pure-Node `.xpi` (PKZIP) builder and ATN pre-flight verifier
 * for `thunderbird-paymos` (`paymos-payments@paymos.io`).
 * Zero external dependencies.
 */

import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateRawSync, inflateRawSync } from "node:zlib";

const __dirname = dirname(fileURLToPath(import.meta.url));
const defaultRootDir = resolve(__dirname, "..");

// Fixed DOS timestamp: 2026-01-01 00:00:00 UTC
// DOS date = ((2026 - 1980) << 9) | (1 << 5) | 1 = (46 << 9) | 32 | 1 = 0x5C21
const DETERMINISTIC_DOS_TIME = 0x0000;
const DETERMINISTIC_DOS_DATE = 0x5c21;
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

export const EXTENSION_FILES = Object.freeze([
  "LICENSE",
  "icons/paymos-128.png",
  "icons/paymos-48.png",
  "lib/client.js",
  "lib/compose.js",
  "lib/constants.js",
  "lib/errors.js",
  "lib/json.js",
  "lib/signing.js",
  "lib/storage.js",
  "lib/utf8.js",
  "lib/webhooks.js",
  "manifest.json",
  "options/options.css",
  "options/options.html",
  "options/options.js",
  "popup/compose.css",
  "popup/compose.html",
  "popup/compose.js",
]);

const FORBIDDEN_JS_PATTERNS = [
  { label: "innerHTML", re: /\binnerHTML\b/ },
  { label: "outerHTML", re: /\bouterHTML\b/ },
  { label: "insertAdjacentHTML", re: /\binsertAdjacentHTML\b/ },
  { label: "document.write", re: /\bdocument\.write(?:ln)?\s*\(/ },
  { label: "eval()", re: /\beval\s*\(/ },
  { label: "Function constructor", re: /\b(?:new\s+)?Function\s*\(/ },
];

const FORBIDDEN_HTML_PATTERNS = [
  { label: "inline <script> without src", re: /<script\b(?![^>]*\bsrc=)[^>]*>/i },
  { label: "inline on* event handler", re: /\son[a-z]+\s*=/i },
  { label: "javascript: URL", re: /javascript:/i },
];

const CRC32_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(buffer) {
  let crc = 0xffffffff;
  for (let i = 0; i < buffer.length; i += 1) {
    crc = CRC32_TABLE[(crc ^ buffer[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function validateManifest(manifest, expectedVersion) {
  const errors = [];
  if (!manifest || typeof manifest !== "object" || Array.isArray(manifest)) {
    return ["manifest.json must be a JSON object."];
  }
  if (manifest.manifest_version !== 3) {
    errors.push(`manifest_version must be 3 (got ${String(manifest.manifest_version)}).`);
  }
  if (expectedVersion && manifest.version !== expectedVersion) {
    errors.push(`manifest.version (${manifest.version}) !== package.json version (${expectedVersion}).`);
  }
  if (manifest.browser_specific_settings?.gecko?.id !== "paymos-payments@paymos.io") {
    errors.push(
      `Unexpected gecko add-on id: ${String(manifest.browser_specific_settings?.gecko?.id)}`,
    );
  }
  if (manifest.browser_specific_settings?.gecko?.strict_min_version !== "128.0") {
    errors.push(
      `MV3 Thunderbird strict_min_version must be "128.0" (got ${String(manifest.browser_specific_settings?.gecko?.strict_min_version)}).`,
    );
  }
  if (manifest.homepage_url !== "https://paymos.io/docs/overview") {
    errors.push(`Unexpected homepage_url: ${String(manifest.homepage_url)}`);
  }

  const perms = Array.isArray(manifest.permissions) ? [...manifest.permissions].sort() : [];
  if (JSON.stringify(perms) !== JSON.stringify(["compose", "storage"])) {
    errors.push(`Expected minimal permissions ["compose", "storage"], got ${JSON.stringify(perms)}.`);
  }

  const hosts = Array.isArray(manifest.host_permissions) ? manifest.host_permissions : [];
  if (JSON.stringify(hosts) !== JSON.stringify(["https://api.paymos.io/*"])) {
    errors.push(
      `Expected host_permissions ["https://api.paymos.io/*"], got ${JSON.stringify(hosts)}.`,
    );
  }

  const csp = manifest.content_security_policy?.extension_pages;
  if (
    typeof csp !== "string" ||
    !csp.includes("script-src 'self'") ||
    !csp.includes("object-src 'none'") ||
    csp.includes("unsafe-inline") ||
    csp.includes("unsafe-eval")
  ) {
    errors.push(`Invalid or unsafe content_security_policy.extension_pages: ${String(csp)}`);
  }

  if (manifest.compose_action?.default_popup !== "popup/compose.html") {
    errors.push("compose_action.default_popup must be popup/compose.html.");
  }
  if (manifest.action?.default_popup !== "popup/compose.html") {
    errors.push("action.default_popup must be popup/compose.html.");
  }
  if (manifest.options_ui?.page !== "options/options.html") {
    errors.push("options_ui.page must be options/options.html.");
  }

  return errors;
}

export function lintPackagedSource(relPath, content) {
  const issues = [];
  if (relPath.endsWith(".js")) {
    for (const rule of FORBIDDEN_JS_PATTERNS) {
      if (rule.re.test(content)) {
        issues.push(`${relPath}: forbidden pattern (${rule.label})`);
      }
    }
  }
  if (relPath.endsWith(".html")) {
    for (const rule of FORBIDDEN_HTML_PATTERNS) {
      if (rule.re.test(content)) {
        issues.push(`${relPath}: forbidden HTML pattern (${rule.label})`);
      }
    }
  }
  return issues;
}

/**
 * Builds a byte-deterministic PKZIP archive (`.xpi`) from `{ name, data }` entries.
 * Uses STORE (0) for already-compressed `.png` files and DEFLATE (8) for text files.
 */
export function buildDeterministicZip(entries) {
  const sorted = [...entries].sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of sorted) {
    if (
      typeof entry.name !== "string" ||
      entry.name.length === 0 ||
      entry.name.startsWith("/") ||
      entry.name.includes("\\") ||
      entry.name.includes("..")
    ) {
      throw new Error(`Unsafe ZIP entry name: ${String(entry.name)}`);
    }

    const nameBytes = Buffer.from(entry.name, "utf8");
    const rawData = Buffer.from(entry.data);
    const checksum = crc32(rawData);

    const storeOnly = entry.name.endsWith(".png");
    let method = 0;
    let payload = rawData;
    if (!storeOnly) {
      const deflated = deflateRawSync(rawData, { level: 9 });
      if (deflated.length < rawData.length) {
        method = 8;
        payload = deflated;
      }
    }

    // Local File Header (30 bytes + filename)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0); // signature
    lfh.writeUInt16LE(20, 4); // version needed (2.0)
    lfh.writeUInt16LE(0x0800, 6); // UTF-8 filename flag
    lfh.writeUInt16LE(method, 8);
    lfh.writeUInt16LE(DETERMINISTIC_DOS_TIME, 10);
    lfh.writeUInt16LE(DETERMINISTIC_DOS_DATE, 12);
    lfh.writeUInt32LE(checksum, 14);
    lfh.writeUInt32LE(payload.length, 18);
    lfh.writeUInt32LE(rawData.length, 22);
    lfh.writeUInt16LE(nameBytes.length, 26);
    lfh.writeUInt16LE(0, 28); // extra length

    localParts.push(lfh, nameBytes, payload);

    // Central Directory Header (46 bytes + filename)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0); // signature
    cdh.writeUInt16LE((3 << 8) | 20, 4); // version made by: Unix (3), spec 2.0
    cdh.writeUInt16LE(20, 6); // version needed
    cdh.writeUInt16LE(0x0800, 8); // UTF-8 flag
    cdh.writeUInt16LE(method, 10);
    cdh.writeUInt16LE(DETERMINISTIC_DOS_TIME, 12);
    cdh.writeUInt16LE(DETERMINISTIC_DOS_DATE, 14);
    cdh.writeUInt32LE(checksum, 16);
    cdh.writeUInt32LE(payload.length, 20);
    cdh.writeUInt32LE(rawData.length, 24);
    cdh.writeUInt16LE(nameBytes.length, 28);
    cdh.writeUInt16LE(0, 30); // extra length
    cdh.writeUInt16LE(0, 32); // comment length
    cdh.writeUInt16LE(0, 34); // disk number start
    cdh.writeUInt16LE(0, 36); // internal attrs
    cdh.writeUInt32LE((0o100644 << 16) >>> 0, 38); // regular file rw-r--r--
    cdh.writeUInt32LE(offset, 42); // relative offset of LFH

    centralParts.push(cdh, nameBytes);
    offset += lfh.length + nameBytes.length + payload.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0); // signature
  eocd.writeUInt16LE(0, 4); // disk number
  eocd.writeUInt16LE(0, 6); // start disk
  eocd.writeUInt16LE(sorted.length, 8);
  eocd.writeUInt16LE(sorted.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20); // comment length

  return Buffer.concat([...localParts, centralDir, eocd]);
}

/**
 * Parses and verifies every entry in a PKZIP `.xpi` buffer (signatures, sizes, CRC-32, inflate).
 */
export function verifyZipArchive(zipBuffer) {
  if (!Buffer.isBuffer(zipBuffer) || zipBuffer.length < 22) {
    throw new Error("ZIP archive is truncated.");
  }

  let eocdOffset = -1;
  for (let i = zipBuffer.length - 22; i >= Math.max(0, zipBuffer.length - 65557); i -= 1) {
    if (zipBuffer.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error("ZIP End of Central Directory record not found.");
  }

  const totalEntries = zipBuffer.readUInt16LE(eocdOffset + 10);
  const cdSize = zipBuffer.readUInt32LE(eocdOffset + 12);
  const cdOffset = zipBuffer.readUInt32LE(eocdOffset + 16);

  if (cdOffset + cdSize !== eocdOffset) {
    throw new Error("ZIP Central Directory bounds do not match EOCD.");
  }

  const entries = [];
  const seenNames = new Set();
  let cursor = cdOffset;
  for (let idx = 0; idx < totalEntries; idx += 1) {
    if (cursor + 46 > eocdOffset || zipBuffer.readUInt32LE(cursor) !== 0x02014b50) {
      throw new Error(`Invalid Central Directory header at offset ${cursor}.`);
    }
    const method = zipBuffer.readUInt16LE(cursor + 10);
    const expectedCrc = zipBuffer.readUInt32LE(cursor + 16);
    const compressedSize = zipBuffer.readUInt32LE(cursor + 20);
    const uncompressedSize = zipBuffer.readUInt32LE(cursor + 24);
    const nameLen = zipBuffer.readUInt16LE(cursor + 28);
    const extraLen = zipBuffer.readUInt16LE(cursor + 30);
    const commentLen = zipBuffer.readUInt16LE(cursor + 32);
    const lfhOffset = zipBuffer.readUInt32LE(cursor + 42);
    if (cursor + 46 + nameLen + extraLen + commentLen > eocdOffset) {
      throw new Error(`Truncated Central Directory entry at offset ${cursor}.`);
    }
    const name = zipBuffer.subarray(cursor + 46, cursor + 46 + nameLen).toString("utf8");
    cursor += 46 + nameLen + extraLen + commentLen;

    if (
      name.length === 0 ||
      name.startsWith("/") ||
      name.includes("\\") ||
      /^[A-Za-z]:/.test(name) ||
      /[\u0000-\u001f\u007f]/.test(name) ||
      /(?:^|\/)\.\.(?:\/|$)/.test(name)
    ) {
      throw new Error(`Unsafe ZIP entry name in archive: ${name}`);
    }
    if (seenNames.has(name)) {
      throw new Error(`Duplicate ZIP entry name in archive: ${name}`);
    }
    seenNames.add(name);

    if (lfhOffset + 30 > cdOffset || zipBuffer.readUInt32LE(lfhOffset) !== 0x04034b50) {
      throw new Error(`Invalid Local File Header for ${name}.`);
    }
    const lfhFlags = zipBuffer.readUInt16LE(lfhOffset + 6);
    const lfhMethod = zipBuffer.readUInt16LE(lfhOffset + 8);
    const lfhCrc = zipBuffer.readUInt32LE(lfhOffset + 14);
    const lfhCompressedSize = zipBuffer.readUInt32LE(lfhOffset + 18);
    const lfhUncompressedSize = zipBuffer.readUInt32LE(lfhOffset + 22);
    const lfhNameLen = zipBuffer.readUInt16LE(lfhOffset + 26);
    const lfhExtraLen = zipBuffer.readUInt16LE(lfhOffset + 28);
    const dataStart = lfhOffset + 30 + lfhNameLen + lfhExtraLen;
    if (dataStart > cdOffset || dataStart + compressedSize > cdOffset) {
      throw new Error(`ZIP entry payload overflows into Central Directory for ${name}.`);
    }
    const lfhName = zipBuffer.subarray(lfhOffset + 30, lfhOffset + 30 + lfhNameLen).toString("utf8");
    if (lfhName !== name) {
      throw new Error(`ZIP Local File Header name mismatch: ${lfhName} !== ${name}`);
    }
    if (lfhMethod !== method) {
      throw new Error(`ZIP Local File Header method mismatch for ${name}.`);
    }
    if ((lfhFlags & 0x0008) === 0) {
      if (
        lfhCrc !== expectedCrc ||
        lfhCompressedSize !== compressedSize ||
        lfhUncompressedSize !== uncompressedSize
      ) {
        throw new Error(`ZIP Local File Header metadata mismatch for ${name}.`);
      }
    }
    const compressed = zipBuffer.subarray(dataStart, dataStart + compressedSize);

    let extracted;
    if (method === 0) {
      extracted = compressed;
    } else if (method === 8) {
      extracted = inflateRawSync(compressed);
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} for ${name}.`);
    }

    if (extracted.length !== uncompressedSize) {
      throw new Error(`Uncompressed size mismatch for ${name}.`);
    }
    if (crc32(extracted) !== expectedCrc) {
      throw new Error(`CRC-32 mismatch for ${name}.`);
    }

    entries.push({
      name,
      method,
      compressedSize,
      uncompressedSize,
      crc32: expectedCrc,
      data: extracted,
    });
  }

  if (cursor !== eocdOffset) {
    throw new Error(`ZIP Central Directory trailing bytes detected (${cursor} !== ${eocdOffset}).`);
  }

  return entries;
}

export function buildXpi(rootDir = defaultRootDir) {
  const pkg = JSON.parse(readFileSync(join(rootDir, "package.json"), "utf8"));
  const manifest = JSON.parse(readFileSync(join(rootDir, "manifest.json"), "utf8"));

  const manifestErrors = validateManifest(manifest, pkg.version);
  if (manifestErrors.length > 0) {
    throw new Error(`Manifest validation failed:\n- ${manifestErrors.join("\n- ")}`);
  }

  const entries = [];
  const lintIssues = [];

  for (const relPath of EXTENSION_FILES) {
    const absPath = join(rootDir, relPath);
    const data = readFileSync(absPath);

    if (relPath.endsWith(".png")) {
      if (data.length < 8 || !data.subarray(0, 8).equals(PNG_MAGIC)) {
        throw new Error(`Invalid PNG header in ${relPath}.`);
      }
    } else {
      const text = data.toString("utf8");
      lintIssues.push(...lintPackagedSource(relPath, text));
    }

    entries.push({ name: relPath, data });
  }

  if (lintIssues.length > 0) {
    throw new Error(`ATN static lint failed:\n- ${lintIssues.join("\n- ")}`);
  }

  const zipBytes = buildDeterministicZip(entries);
  const verified = verifyZipArchive(zipBytes);
  if (verified.length !== EXTENSION_FILES.length) {
    throw new Error(`Expected ${EXTENSION_FILES.length} ZIP entries, got ${verified.length}.`);
  }

  const distDir = join(rootDir, "dist");
  mkdirSync(distDir, { recursive: true });
  const xpiName = `paymos-thunderbird-${pkg.version}.xpi`;
  const xpiPath = join(distDir, xpiName);
  writeFileSync(xpiPath, zipBytes);

  const sha256 = createHash("sha256").update(zipBytes).digest("hex");
  return {
    xpiPath,
    xpiName,
    byteLength: zipBytes.length,
    sha256,
    entries: verified.map((e) => e.name),
  };
}

const isMain =
  process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const result = buildXpi();
  console.log(`Built ${result.xpiName} (${result.byteLength} bytes, ${result.entries.length} entries)`);
  console.log(`SHA-256: ${result.sha256}`);
  for (const name of result.entries) {
    console.log(`  - ${name}`);
  }
}
