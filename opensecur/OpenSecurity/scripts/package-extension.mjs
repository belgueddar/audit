#!/usr/bin/env node
/**
 * Deterministic Chrome Web Store / Enterprise MV3 Extension Packager for AuditCraft.
 * Produces dist/auditcraft-chrome-mv3-extension-<version>.zip + .sha256 with:
 * - Strict exclusion of *.test.js, *.spec.js, dotfiles, and symlinks
 * - Pre-flight MV3 manifest and asset integrity verification
 * - Pure Node.js standard library (no external zip binary required)
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const EXT_DIR = path.join(ROOT_DIR, 'extension');
const DIST_DIR = path.join(ROOT_DIR, 'dist');

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function isExcludedFile(relPath) {
  const base = path.posix.basename(relPath);
  if (base.startsWith('.') || base === 'Thumbs.db') return true;
  if (base.endsWith('.test.js') || base.endsWith('.spec.js')) return true;
  if (base.endsWith('.map') || base.endsWith('.log') || base.endsWith('.tmp')) return true;
  return false;
}

function collectExtensionFiles(dir, relPrefix = '', out = []) {
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const relPath = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
    const absPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name.startsWith('.') || entry.name === 'node_modules') continue;
      collectExtensionFiles(absPath, relPath, out);
    } else if (entry.isFile()) {
      if (isExcludedFile(relPath)) continue;
      out.push({ relPath, data: fs.readFileSync(absPath) });
    }
  }
  return out;
}

function buildDeterministicZip(files) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  // Fixed DOS timestamp (2026-01-01 00:00:00) for reproducible builds
  const dosTime = 0x0000;
  const dosDate = ((2026 - 1980) << 9) | (1 << 5) | 1;

  for (const file of files) {
    const nameBytes = Buffer.from(file.relPath, 'utf8');
    const data = file.data;
    const crc = crc32(data);

    const localHeader = Buffer.alloc(30);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0x0800, 6); // UTF-8
    localHeader.writeUInt16LE(0, 8); // STORE
    localHeader.writeUInt16LE(dosTime, 10);
    localHeader.writeUInt16LE(dosDate, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(data.length, 18);
    localHeader.writeUInt32LE(data.length, 22);
    localHeader.writeUInt16LE(nameBytes.length, 26);
    localHeader.writeUInt16LE(0, 28);

    localParts.push(localHeader, nameBytes, data);

    const centralHeader = Buffer.alloc(46);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(0x0314, 4); // Unix + PKZIP 2.0
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0x0800, 8);
    centralHeader.writeUInt16LE(0, 10);
    centralHeader.writeUInt16LE(dosTime, 12);
    centralHeader.writeUInt16LE(dosDate, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(data.length, 20);
    centralHeader.writeUInt32LE(data.length, 24);
    centralHeader.writeUInt16LE(nameBytes.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE((0o100644 << 16) >>> 0, 38);
    centralHeader.writeUInt32LE(offset, 42);

    centralParts.push(centralHeader, nameBytes);
    offset += localHeader.length + nameBytes.length + data.length;
  }

  const centralBuf = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(files.length, 8);
  eocd.writeUInt16LE(files.length, 10);
  eocd.writeUInt32LE(centralBuf.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...localParts, centralBuf, eocd]);
}

// 1. Validate manifest.json
const manifestPath = path.join(EXT_DIR, 'manifest.json');
const manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
if (manifest.manifest_version !== 3) {
  throw new Error(`Expected manifest_version 3, got ${manifest.manifest_version}`);
}
if (!manifest.version || !/^\d+\.\d+\.\d+$/.test(manifest.version)) {
  throw new Error(`Invalid extension version: ${manifest.version}`);
}

const files = collectExtensionFiles(EXT_DIR).sort((a, b) =>
  a.relPath < b.relPath ? -1 : a.relPath > b.relPath ? 1 : 0
);
const fileSet = new Set(files.map((f) => f.relPath));

// 2. Verify all manifest-referenced files are present in archive
const requiredPaths = [
  'manifest.json',
  manifest.background?.service_worker,
  manifest.action?.default_popup,
  manifest.side_panel?.default_path,
  manifest.storage?.managed_schema,
  ...Object.values(manifest.icons || {}),
  ...Object.values(manifest.action?.default_icon || {}),
].filter(Boolean);

for (const reqPath of requiredPaths) {
  if (!fileSet.has(reqPath)) {
    throw new Error(`Manifest references missing file in extension archive: ${reqPath}`);
  }
}

for (const f of files) {
  if (f.relPath.includes('.test.') || f.relPath.includes('.spec.')) {
    throw new Error(`Test file leaked into production extension archive: ${f.relPath}`);
  }
}

// 3. Emit deterministic Chrome Web Store ZIP + SHA-256 checksum
const zipBuffer = buildDeterministicZip(files);
const zipName = `auditcraft-chrome-mv3-extension-${manifest.version}.zip`;
const outZip = path.join(DIST_DIR, zipName);
const sha256 = crypto.createHash('sha256').update(zipBuffer).digest('hex');

fs.mkdirSync(DIST_DIR, { recursive: true });
fs.writeFileSync(outZip, zipBuffer);
fs.writeFileSync(`${outZip}.sha256`, `${sha256}  ${zipName}\n`, 'utf8');

console.log(
  `Packaged ${zipName} (${files.length} files, ${zipBuffer.length} bytes, sha256=${sha256})`
);
