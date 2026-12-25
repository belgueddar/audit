import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  ALLOWLISTED_COMMANDS,
  buildScenarioReport,
  computeRiskLevelFromScore,
  decodeNativeFrame,
  dispatchSimulatedNativeRequest,
  encodeNativeFrame,
  generateSarif21Report,
} from './nativeProtocolSim.ts';

describe('nativeProtocolSim', () => {
  it('encodes and decodes Chrome 4-byte little-endian frames with UTF-8 payloads', () => {
    const payload = { action: 'PING', note: 'ORMVAA — Contrôle DGSSI ✓' };
    const frame = encodeNativeFrame(payload);

    const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
    const headerLen = view.getUint32(0, true);
    assert.equal(headerLen, frame.length - 4);

    const decoded = decodeNativeFrame(frame);
    assert.equal(decoded.length, headerLen);
    assert.deepEqual(decoded.payload, payload);
  });

  it('prevents R03 false-PASS on Docker open hosts and flags stale APT cache on v2.1.0 across all 15 rules', () => {
    const dockerReport = buildScenarioReport('linux-docker-open');
    assert.equal(dockerReport.evaluations.length, 15);
    const r03 = dockerReport.evaluations.find((e) => e.id === 'R03');
    assert.ok(r03);
    assert.equal(r03.v20Status, 'PASS');
    assert.equal(r03.status, 'FAIL');
    assert.ok(dockerReport.globalScore < dockerReport.v20Score);

    const staleAptReport = buildScenarioReport('linux-stale-apt-sudo');
    const r06 = staleAptReport.evaluations.find((e) => e.id === 'R06');
    assert.ok(r06);
    assert.equal(r06.v20Status, 'PASS');
    assert.equal(r06.status, 'FAIL');

    const hardened = buildScenarioReport('linux-hardened');
    assert.equal(hardened.riskLevel, 'EXCELLENT');
    assert.equal(dockerReport.riskLevel, computeRiskLevelFromScore(dockerReport.globalScore));
    assert.equal(staleAptReport.riskLevel, computeRiskLevelFromScore(staleAptReport.globalScore));
    const winReport = buildScenarioReport('win11-clm-entra');
    assert.equal(winReport.riskLevel, computeRiskLevelFromScore(winReport.globalScore));

    const sarifStr = generateSarif21Report(dockerReport, 'fr', true);
    const sarif = JSON.parse(sarifStr);
    assert.equal(sarif.version, '2.1.0');
    assert.equal(sarif.runs[0].results.length, 15);
    assert.equal(sarif.runs[0].properties.isSimulated, true);
    const sarifR01 = sarif.runs[0].results.find((r: { ruleId: string }) => r.ruleId === 'R01');
    const sarifR03 = sarif.runs[0].results.find((r: { ruleId: string }) => r.ruleId === 'R03');
    assert.equal(sarifR01.kind, 'pass');
    assert.equal(sarifR01.level, 'none');
    assert.equal(sarifR03.kind, 'fail');
    assert.equal(sarifR03.level, 'error');
    assert.ok(sarifR03.locations[0].physicalLocation.artifactLocation.uri.startsWith('endpoints/'));
  });

  it('dispatches valid Native Messaging RPCs and rejects unknown actions fail-closed', () => {
    const ping = dispatchSimulatedNativeRequest('win11-clm-entra', { action: 'PING' });
    assert.equal(ping.responseBody.ok, true);
    assert.equal((ping.responseBody.payload as Record<string, unknown>).status, 'PONG');
    assert.equal((ping.responseBody.payload as Record<string, unknown>).appVersion, '2.1.0');

    const bad = dispatchSimulatedNativeRequest('linux-hardened', { action: 'ARBITRARY_SHELL_EXEC' });
    assert.equal(bad.responseBody.ok, false);
  });

  it('aligns rule weights and allowlisted command IDs with Java AuditRuleCatalog and OsCommandCatalog', () => {
    const report = buildScenarioReport('linux-hardened');
    const weights = report.evaluations.map((e) => e.weight);
    assert.deepEqual(weights, [8, 10, 8, 8, 5, 8, 6, 7, 6, 5, 7, 6, 6, 5, 5]);
    assert.equal(weights.reduce((acc, w) => acc + w, 0), 100);

    assert.equal(ALLOWLISTED_COMMANDS.length, 20);
    assert.equal(ALLOWLISTED_COMMANDS.find((c) => c.id === 'CMD_07')?.cisRef, 'CIS 4.4');
    assert.equal(ALLOWLISTED_COMMANDS.find((c) => c.id === 'CMD_15')?.cisRef, 'CIS 7.1');
    assert.equal(ALLOWLISTED_COMMANDS.find((c) => c.id === 'CMD_20')?.cisRef, 'CIS 9.1 / 9.5');
  });
});


