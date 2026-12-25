/**
 * Pure TypeScript PKZIP archive builder (CRC-32 verified, UTF-8 safe).
 * Supports both UTF-8 text sources and base64-encoded binary assets (PNG/ICO).
 */

export interface ZipInputEntry {
  path: string;
  encoding: 'utf8' | 'base64';
  content: string;
}

const CRC_TABLE = (() => {
  const table = new Uint32Array(256);
  for (let i = 0; i < 256; i++) {
    let c = i;
    for (let k = 0; k < 8; k++) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    table[i] = c >>> 0;
  }
  return table;
})();

export function crc32(bytes: Uint8Array): number {
  let crc = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) {
    crc = CRC_TABLE[(crc ^ bytes[i]) & 0xff] ^ (crc >>> 8);
  }
  return (crc ^ 0xffffffff) >>> 0;
}

export function decodeBase64ToBytes(b64: string): Uint8Array {
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(b64, 'base64'));
  }
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function buildZipArchive(entries: ZipInputEntry[]): Uint8Array {
  if (entries.length > 0xffff) {
    throw new Error(`ZIP archive exceeds maximum entry count (65535): ${entries.length}`);
  }
  const encoder = new TextEncoder();
  const localChunks: Uint8Array[] = [];
  const centralChunks: Uint8Array[] = [];
  const seenPaths = new Set<string>();
  let offset = 0;

  for (const entry of entries) {
    const cleanPath = entry.path
      .replace(/\\/g, '/')
      .split('/')
      .filter((seg) => seg.length > 0 && seg !== '.' && seg !== '..')
      .join('/');
    if (!cleanPath) {
      throw new Error(`Invalid ZIP entry path: "${entry.path}"`);
    }
    if (seenPaths.has(cleanPath)) {
      throw new Error(`Duplicate ZIP entry path: "${cleanPath}"`);
    }
    seenPaths.add(cleanPath);
    const nameBytes = encoder.encode(cleanPath);
    if (nameBytes.length > 0xffff) {
      throw new Error(`ZIP entry filename exceeds 65535 bytes: "${cleanPath.slice(0, 64)}..."`);
    }
    const dataBytes =
      entry.encoding === 'base64'
        ? decodeBase64ToBytes(entry.content)
        : encoder.encode(entry.content);
    if (dataBytes.length > 0xffffffff) {
      throw new Error(`ZIP entry exceeds 4 GiB PKZIP 2.0 limit: "${cleanPath}"`);
    }
    const checksum = crc32(dataBytes);

    // Local File Header (30 bytes + filename)
    const localHeader = new Uint8Array(30 + nameBytes.length);
    const lv = new DataView(localHeader.buffer);
    lv.setUint32(0, 0x04034b50, true); // Local file header signature
    lv.setUint16(4, 20, true);         // Version needed (2.0)
    lv.setUint16(6, 0x0800, true);     // Bit 11: UTF-8 filename encoding
    lv.setUint16(8, 0, true);          // Compression: 0 (store)
    lv.setUint16(10, 0, true);         // Mod time
    lv.setUint16(12, 0x5421, true);    // Mod date
    lv.setUint32(14, checksum, true);  // CRC-32
    lv.setUint32(18, dataBytes.length, true); // Compressed size
    lv.setUint32(22, dataBytes.length, true); // Uncompressed size
    lv.setUint16(26, nameBytes.length, true); // Filename length
    lv.setUint16(28, 0, true);         // Extra field length
    localHeader.set(nameBytes, 30);

    localChunks.push(localHeader, dataBytes);

    // Central Directory File Header (46 bytes + filename)
    const centralHeader = new Uint8Array(46 + nameBytes.length);
    const cv = new DataView(centralHeader.buffer);
    cv.setUint32(0, 0x02014b50, true); // Central dir signature
    cv.setUint16(4, 0x0314, true);     // Version made by: Unix (3) + ZIP 2.0 (20) so POSIX mode bits are honored
    cv.setUint16(6, 20, true);         // Version needed
    cv.setUint16(8, 0x0800, true);     // UTF-8 flag
    cv.setUint16(10, 0, true);         // Store
    cv.setUint16(12, 0, true);         // Mod time
    cv.setUint16(14, 0x5421, true);    // Mod date
    cv.setUint32(16, checksum, true);  // CRC-32
    cv.setUint32(20, dataBytes.length, true);
    cv.setUint32(24, dataBytes.length, true);
    cv.setUint16(28, nameBytes.length, true);
    cv.setUint16(30, 0, true);
    cv.setUint16(32, 0, true);
    cv.setUint16(34, 0, true);
    cv.setUint16(36, 0, true);
    const isExecutable =
      cleanPath.endsWith('.sh') ||
      cleanPath.endsWith('/opencyber_decision_host.py') ||
      cleanPath === 'opencyber_decision_host.py';
    cv.setUint32(38, ((isExecutable ? 0o100755 : 0o100644) << 16) >>> 0, true);
    cv.setUint32(42, offset, true);    // Relative offset of local header
    centralHeader.set(nameBytes, 46);

    centralChunks.push(centralHeader);
    offset += localHeader.length + dataBytes.length;
  }

  let centralSize = 0;
  for (const chunk of centralChunks) {
    centralSize += chunk.length;
  }

  const totalSize = offset + centralSize + 22;
  if (offset > 0xffffffff || centralSize > 0xffffffff || totalSize > 0xffffffff) {
    throw new Error(`ZIP archive exceeds 4 GiB PKZIP 2.0 limit (${totalSize} bytes)`);
  }

  const eocd = new Uint8Array(22);
  const ev = new DataView(eocd.buffer);
  ev.setUint32(0, 0x06054b50, true);   // EOCD signature
  ev.setUint16(4, 0, true);            // Disk number
  ev.setUint16(6, 0, true);            // Start disk
  ev.setUint16(8, entries.length, true);
  ev.setUint16(10, entries.length, true);
  ev.setUint32(12, centralSize, true);
  ev.setUint32(16, offset, true);      // Offset of central directory
  ev.setUint16(20, 0, true);           // Comment length

  const result = new Uint8Array(totalSize);
  let cursor = 0;
  for (const chunk of localChunks) {
    result.set(chunk, cursor);
    cursor += chunk.length;
  }
  for (const chunk of centralChunks) {
    result.set(chunk, cursor);
    cursor += chunk.length;
  }
  result.set(eocd, cursor);
  return result;
}
