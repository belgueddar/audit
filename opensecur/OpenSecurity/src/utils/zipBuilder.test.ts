import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { buildZipArchive, crc32 } from './zipBuilder.ts';

describe('zipBuilder', () => {
  it('computes standard IEEE 802.3 CRC-32', () => {
    const bytes = new TextEncoder().encode('123456789');
    assert.equal(crc32(bytes), 0xcbf43926);
  });

  it('builds a valid PKZIP archive containing UTF-8 and base64 binary entries', () => {
    const sampleText = 'ORMVAA Cyber Audit v2.1.0 — UTF-8 ✓';
    const pngHeaderB64 = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).toString('base64');

    const zip = buildZipArchive([
      { path: 'ormvaa-cyber-audit-v2.1.0/README.txt', encoding: 'utf8', content: sampleText },
      { path: 'extension/icons/icon16.png', encoding: 'base64', content: pngHeaderB64 },
    ]);

    const view = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
    // First local header signature PK\x03\x04
    assert.equal(view.getUint32(0, true), 0x04034b50);
    // EOCD at zip.length - 22
    const eocdOffset = zip.length - 22;
    assert.equal(view.getUint32(eocdOffset, true), 0x06054b50);
    assert.equal(view.getUint16(eocdOffset + 8, true), 2);
    assert.equal(view.getUint16(eocdOffset + 10, true), 2);

    const centralOffset = view.getUint32(eocdOffset + 16, true);
    assert.equal(view.getUint32(centralOffset, true), 0x02014b50);

    // Ensure UTF-8 text bytes are preserved intact inside archive
    const textBytes = new TextEncoder().encode(sampleText);
    const haystack = Buffer.from(zip);
    assert.ok(haystack.includes(Buffer.from(textBytes)));
    assert.ok(haystack.includes(Buffer.from([0x89, 0x50, 0x4e, 0x47])));
  });

  it('sets Unix version-made-by (0x0314) for .sh and opencyber_decision_host.py executable permissions and strips traversal segments', () => {
    const zip = buildZipArchive([
      { path: '../scripts\\install.sh', encoding: 'utf8', content: '#!/usr/bin/env bash\necho ok\n' },
      { path: 'scripts/python/opencyber_decision_host.py', encoding: 'utf8', content: '#!/usr/bin/env python3\n' },
    ]);
    const view = new DataView(zip.buffer, zip.byteOffset, zip.byteLength);
    const eocdOffset = zip.length - 22;
    const centralOffset = view.getUint32(eocdOffset + 16, true);

    assert.equal(view.getUint16(centralOffset + 4, true), 0x0314);
    assert.equal(view.getUint32(centralOffset + 38, true), (0o100755 << 16) >>> 0);
    const nameLen = view.getUint16(centralOffset + 28, true);
    const storedName = new TextDecoder().decode(zip.slice(centralOffset + 46, centralOffset + 46 + nameLen));
    assert.equal(storedName, 'scripts/install.sh');

    const secondCentralOffset = centralOffset + 46 + nameLen;
    assert.equal(view.getUint32(secondCentralOffset + 38, true), (0o100755 << 16) >>> 0);
  });

  it('rejects duplicate normalized ZIP entry paths and empty paths', () => {
    assert.throws(
      () =>
        buildZipArchive([
          { path: 'extension/manifest.json', encoding: 'utf8', content: '{}' },
          { path: './extension\\manifest.json', encoding: 'utf8', content: '{}' },
        ]),
      /Duplicate ZIP entry path/
    );
    assert.throws(
      () => buildZipArchive([{ path: '../../', encoding: 'utf8', content: 'x' }]),
      /Invalid ZIP entry path/
    );
    assert.throws(
      () => buildZipArchive([{ path: 'a'.repeat(65536), encoding: 'utf8', content: 'x' }]),
      /exceeds 65535 bytes/
    );
  });
});

