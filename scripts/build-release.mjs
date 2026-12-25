#!/usr/bin/env node
/**
 * Deterministic, reproducible release bundler for `submate-agy-plugin`.
 *
 * Produces byte-for-byte identical `.tar.gz` archives across Windows/macOS/Linux
 * (sorted POSIX paths, normalized LF line endings, mtime=0, uid=0, gid=0, gzip mtime=0)
 * and emits `dist/SHA256SUMS.txt` for mandatory fail-closed installer verification.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import zlib from "node:zlib";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const INCLUDE_PATHS = [
  "LICENSE",
  "PRIVACY.md",
  "README.md",
  "THIRD_PARTY_NOTICES.md",
  "hooks.json",
  "package.json",
  "plugin.json",
  "bin",
  "rules",
  "src",
  "skills",
  "scripts/install.ps1",
  "scripts/install.sh",
];

function collectFiles(rootDir) {
  const results = [];
  function walk(relPath) {
    const full = path.join(rootDir, relPath);
    if (!fs.existsSync(full)) return;
    const st = fs.statSync(full);
    if (st.isDirectory()) {
      for (const entry of fs.readdirSync(full).sort()) {
        walk(path.posix.join(relPath.replace(/\\/g, "/"), entry));
      }
    } else if (st.isFile()) {
      results.push(relPath.replace(/\\/g, "/"));
    }
  }
  for (const item of INCLUDE_PATHS) {
    walk(item);
  }
  return Array.from(new Set(results)).sort();
}

function buildUstarHeader(name, size, mode) {
  if (Buffer.byteLength(name, "utf8") > 99) {
    throw new Error(`Archive path exceeds ustar 99-byte limit: ${name}`);
  }
  const header = Buffer.alloc(512, 0);
  header.write(name, 0, 100, "utf8");
  header.write(`${mode.toString(8).padStart(7, "0")}\0`, 100, 8, "ascii");
  header.write("0000000\0", 108, 8, "ascii"); // uid 0
  header.write("0000000\0", 116, 8, "ascii"); // gid 0
  header.write(`${size.toString(8).padStart(11, "0")}\0`, 124, 12, "ascii");
  header.write("00000000000\0", 136, 12, "ascii"); // mtime 0 (reproducible!)
  header.fill(0x20, 148, 156); // checksum placeholder spaces
  header.write("0", 156, 1, "ascii"); // regular file
  header.write("ustar\0", 257, 6, "ascii");
  header.write("00", 263, 2, "ascii");

  let sum = 0;
  for (let i = 0; i < 512; i += 1) sum += header[i];
  header.write(`${sum.toString(8).padStart(6, "0")}\0 `, 148, 8, "ascii");
  return header;
}

export function buildDeterministicRelease({ rootDir = ROOT, outDir = path.join(ROOT, "dist") } = {}) {
  const pkg = JSON.parse(fs.readFileSync(path.join(rootDir, "package.json"), "utf8"));
  const version = String(pkg.version || "0.0.0");
  const archiveName = `submate-agy-plugin-${version}.tar.gz`;
  const files = collectFiles(rootDir);

  const tarChunks = [];
  const fileChecksums = [];

  for (const rel of files) {
    const raw = fs.readFileSync(path.join(rootDir, rel));
    // Normalize CRLF -> LF on text files for cross-OS deterministic SHA-256 reproducibility
    const normalized = Buffer.from(raw.toString("utf8").replace(/\r\n/g, "\n"), "utf8");
    const fileSha = crypto.createHash("sha256").update(normalized).digest("hex");
    fileChecksums.push(`${fileSha}  ${rel}`);

    const isExec = rel.startsWith("bin/") || rel.endsWith(".sh");
    const mode = isExec ? 0o755 : 0o644;
    tarChunks.push(buildUstarHeader(rel, normalized.length, mode));
    tarChunks.push(normalized);
    const padLen = (512 - (normalized.length % 512)) % 512;
    if (padLen > 0) {
      tarChunks.push(Buffer.alloc(padLen, 0));
    }
  }
  tarChunks.push(Buffer.alloc(1024, 0)); // end-of-archive zero blocks

  const tarBuffer = Buffer.concat(tarChunks);
  const gzBuffer = zlib.gzipSync(tarBuffer, { level: 9 });
  // Zero gzip header mtime (bytes 4..7) & OS byte (byte 9 = 3 Unix) for 100% deterministic output
  gzBuffer[4] = 0;
  gzBuffer[5] = 0;
  gzBuffer[6] = 0;
  gzBuffer[7] = 0;
  gzBuffer[9] = 3;

  fs.mkdirSync(outDir, { recursive: true });
  const archivePath = path.join(outDir, archiveName);
  fs.writeFileSync(archivePath, gzBuffer);

  const archiveSha = crypto.createHash("sha256").update(gzBuffer).digest("hex");
  const checksumsContent = [`${archiveSha}  ${archiveName}`, ...fileChecksums].join("\n") + "\n";
  const checksumsPath = path.join(outDir, "SHA256SUMS.txt");
  fs.writeFileSync(checksumsPath, checksumsContent, "utf8");

  return {
    version,
    archiveName,
    archivePath,
    archiveSha,
    checksumsPath,
    fileCount: files.length,
  };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const res = buildDeterministicRelease();
  console.log(JSON.stringify(res, null, 2));
}
