#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const OUTPUT_FILE = path.join(ROOT_DIR, 'public', 'release-files.json');

const VERSION = '2.1.0';
const EXCLUDED_DIRS = new Set([
  '.git',
  'target',
  'jpackage-output',
  'jpackage-input',
  'jlink-runtime',
  'dist',
  'node_modules',
  '__pycache__',
]);
const ALLOWED_DOTFILES = new Set(['.gitignore']);
const BINARY_EXTS = new Set([
  '.png',
  '.ico',
  '.icns',
  '.jpg',
  '.jpeg',
  '.webp',
  '.woff',
  '.woff2',
  '.ttf',
  '.otf',
  '.jar',
  '.zip',
  '.gz',
  '.pdf',
]);
const IGNORED_EXTS = new Set(['.pyc', '.pyo', '.class', '.log', '.tmp']);
const CRLF_EXTS = new Set(['.bat', '.cmd', '.reg', '.ps1']);

function shouldIgnoreEntry(name) {
  if (name === 'Thumbs.db' || name === '.DS_Store') return true;
  if (name.startsWith('.') && !ALLOWED_DOTFILES.has(name)) return true;
  const ext = path.extname(name).toLowerCase();
  return IGNORED_EXTS.has(ext);
}

function isBinaryBuffer(name, raw) {
  if (BINARY_EXTS.has(path.extname(name).toLowerCase())) {
    return true;
  }
  return raw.includes(0);
}

function walkFiles(sourceRoot, archivePrefix, out) {
  if (!fs.existsSync(sourceRoot)) {
    throw new Error(`Missing release source directory: ${sourceRoot}`);
  }
  const stack = [''];
  while (stack.length > 0) {
    const relDir = stack.pop();
    const absDir = relDir ? path.join(sourceRoot, relDir) : sourceRoot;
    const entries = fs.readdirSync(absDir, { withFileTypes: true });
    for (const entry of entries) {
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        if (!EXCLUDED_DIRS.has(entry.name) && !entry.name.startsWith('.')) {
          stack.push(relDir ? `${relDir}/${entry.name}` : entry.name);
        }
        continue;
      }
      if (!entry.isFile() || shouldIgnoreEntry(entry.name)) {
        continue;
      }
      const relPath = relDir ? `${relDir}/${entry.name}` : entry.name;
      const absFile = path.join(absDir, entry.name);
      const raw = fs.readFileSync(absFile);
      const isBinary = isBinaryBuffer(entry.name, raw);
      if (isBinary) {
        out.push({
          path: `${archivePrefix}/${relPath}`,
          encoding: 'base64',
          size: raw.length,
          content: raw.toString('base64'),
        });
      } else {
        const lfText = raw.toString('utf8').replace(/\r\n/g, '\n');
        const ext = path.extname(entry.name).toLowerCase();
        const normalizedText = CRLF_EXTS.has(ext) ? lfText.replace(/\n/g, '\r\n') : lfText;
        out.push({
          path: `${archivePrefix}/${relPath}`,
          encoding: 'utf8',
          size: Buffer.byteLength(normalizedText, 'utf8'),
          content: normalizedText,
        });
      }
    }
  }
}

const extensionFiles = [];
walkFiles(path.join(ROOT_DIR, 'extension'), 'extension', extensionFiles);

const javaFiles = [];
walkFiles(path.join(ROOT_DIR, 'cyber-audit'), `ormvaa-cyber-audit-v${VERSION}`, javaFiles);

const cmpPath = (a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0);
extensionFiles.sort(cmpPath);
javaFiles.sort(cmpPath);

const nextFiles = [...extensionFiles, ...javaFiles];
const checkOnly = process.argv.includes('--check');

let existing = null;
if (fs.existsSync(OUTPUT_FILE)) {
  existing = JSON.parse(fs.readFileSync(OUTPUT_FILE, 'utf8'));
}

const filesMatch =
  existing &&
  existing.version === VERSION &&
  existing.javaCount === javaFiles.length &&
  existing.extensionCount === extensionFiles.length &&
  JSON.stringify(existing.files) === JSON.stringify(nextFiles);

if (checkOnly) {
  if (!filesMatch) {
    console.error(
      `ERROR: public/release-files.json is out of sync with live cyber-audit/ & extension/ sources. Run: npm run sync:release`
    );
    process.exit(1);
  }
  console.log(
    `OK: public/release-files.json is in sync (${extensionFiles.length} extension, ${javaFiles.length} cyber-audit files).`
  );
  process.exit(0);
}

const payload = {
  version: VERSION,
  generatedAt: filesMatch && existing?.generatedAt ? existing.generatedAt : new Date().toISOString(),
  javaCount: javaFiles.length,
  extensionCount: extensionFiles.length,
  files: nextFiles,
};

fs.mkdirSync(path.dirname(OUTPUT_FILE), { recursive: true });
fs.writeFileSync(OUTPUT_FILE, JSON.stringify(payload, null, 2) + '\n', 'utf8');
console.log(
  `Synced public/release-files.json (${extensionFiles.length} extension + ${javaFiles.length} cyber-audit = ${nextFiles.length} files).`
);
