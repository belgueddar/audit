import { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  Play,
  RotateCcw,
  Search,
  ShieldAlert,
  Trash2,
  X,
} from 'lucide-react';
import {
  buildScenarioReport,
  computeRiskLevelFromScore,
  computeWeightedScore,
  generateSarif21Report,
  type RuleCategoryId,
  type RuleStatus,
  type ScenarioId,
  type SimulatedAuditReport,
  type SimulatedRuleEval,
} from '../utils/nativeProtocolSim';

interface DesktopGuiSimViewProps {
  lang: 'en' | 'fr';
  scenarioId: ScenarioId;
  onSelectScenario: (scenario: ScenarioId) => void;
  selectedRuleId: string;
  onSelectRuleId: (ruleId: string) => void;
}

interface ScanHistoryRecord {
  id: string;
  timestamp: string;
  scenarioId: ScenarioId;
  simulated: boolean;
  score: number;
  delta: number | null;
  riskLevel: SimulatedAuditReport['riskLevel'];
  durationMs: number;
  passed: number;
  warned: number;
  failed: number;
  errors: number;
  snapshot: SimulatedAuditReport;
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function formatDateStamp(date: Date): string {
  return date.toISOString().slice(0, 10).replaceAll('-', '');
}

function formatTimestamp(date: Date): string {
  return date.toISOString().replace('T', ' ').slice(0, 19);
}

const CATEGORIES: Array<{
  id: RuleCategoryId;
  labelEn: string;
  labelFr: string;
}> = [
  { id: 'IDENTITY_ACCESS', labelEn: 'Identity & Access', labelFr: 'Identité & Accès' },
  { id: 'DATA_PROTECTION', labelEn: 'Data Protection', labelFr: 'Protection Données' },
  { id: 'NETWORK_PERIMETER', labelEn: 'Network & Perimeter', labelFr: 'Réseau & Périmètre' },
  { id: 'ENDPOINT_HARDENING', labelEn: 'Endpoint Hardening', labelFr: 'Durcissement Poste' },
  { id: 'PATCH_APPLICATIONS', labelEn: 'Patch & Apps', labelFr: 'Correctifs & Apps' },
  { id: 'LOGGING_MONITORING', labelEn: 'Logging & Audit', labelFr: 'Journaux & Audit' },
];

const OVERRIDE_PRESETS_EN = [
  'Compensating perimeter firewall verified',
  'Isolated air-gapped VLAN segment',
  'Temporary exception approved by RSSI',
];

const OVERRIDE_PRESETS_FR = [
  'Pare-feu périmétrique compensatoire vérifié',
  'VLAN isolé hors réseau externe',
  'Dérogation temporaire validée par le RSSI',
];

function applyManualOverrides(
  baseEvaluations: SimulatedRuleEval[],
  overrideMap: Record<string, { status: RuleStatus; reason: string }>
): SimulatedRuleEval[] {
  return baseEvaluations.map((ev) => {
    const ov = overrideMap[ev.id];
    if (!ov) return ev;
    return {
      ...ev,
      status: ov.status,
      manualOverride: true,
      overrideReason: ov.reason,
      messageEn: `[MANUAL OVERRIDE] ${ov.reason}`,
      messageFr: `[FORÇAGE MANUEL] ${ov.reason}`,
      evidence: `Auditor Override: ${ov.reason}\nOriginal probe status: ${ev.probeStatus}\n\n${ev.evidence}`,
    };
  });
}

export function DesktopGuiSimView({
  lang,
  scenarioId,
  onSelectScenario,
  selectedRuleId,
  onSelectRuleId,
}: DesktopGuiSimViewProps) {
  const [subView, setSubView] = useState<'matrix' | 'diff' | 'history' | 'endpoint'>('matrix');
  const [density, setDensity] = useState<'compact' | 'comfortable'>('compact');
  const [selectedCategory, setSelectedCategory] = useState<RuleCategoryId | null>(null);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [nicSearchQuery, setNicSearchQuery] = useState<string>('');
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'PASS' | 'WARN' | 'FAIL_ERR'>('ALL');
  const [overrideStatus, setOverrideStatus] = useState<'PASS' | 'WARN' | 'FAIL'>('PASS');
  const [overrideReason, setOverrideReason] = useState<string>('');
  const [overridesByScenario, setOverridesByScenario] = useState<
    Record<string, Record<string, { status: RuleStatus; reason: string }>>
  >({});
  const [copiedSeal, setCopiedSeal] = useState<boolean>(false);
  const [copiedEvidence, setCopiedEvidence] = useState<boolean>(false);
  const [copiedCmdHint, setCopiedCmdHint] = useState<boolean>(false);
  const [scanningProgress, setScanningProgress] = useState<number>(15);
  const [isScanning, setIsScanning] = useState<boolean>(false);

  const baseReport = useMemo(() => buildScenarioReport(scenarioId), [scenarioId]);
  const activeOverrides = overridesByScenario[scenarioId] ?? {};
  const hasManualOverrides = Object.keys(activeOverrides).length > 0;

  const evaluations: SimulatedRuleEval[] = useMemo(
    () => applyManualOverrides(baseReport.evaluations, activeOverrides),
    [baseReport.evaluations, activeOverrides]
  );

  const globalScore = useMemo(() => computeWeightedScore(evaluations, false), [evaluations]);
  const riskLevel = useMemo(() => computeRiskLevelFromScore(globalScore), [globalScore]);
  const totalDurationMs = useMemo(
    () => evaluations.reduce((acc, r) => acc + r.durationMs, 0),
    [evaluations]
  );

  const effectiveReport: SimulatedAuditReport = useMemo(
    () => ({
      ...baseReport,
      globalScore,
      riskLevel,
      evaluations,
    }),
    [baseReport, globalScore, riskLevel, evaluations]
  );

  const nextHistorySeqRef = useRef<number>(2);
  const [history, setHistory] = useState<ScanHistoryRecord[]>(() => {
    const initial = buildScenarioReport('linux-docker-open');
    const now = new Date();
    return [
      {
        id: `AUDITCRAFT-${formatDateStamp(now)}-01`,
        timestamp: formatTimestamp(now),
        scenarioId: 'linux-docker-open',
        simulated: false,
        score: initial.globalScore,
        delta: null,
        riskLevel: initial.riskLevel,
        durationMs: 412,
        passed: initial.evaluations.filter((e) => e.status === 'PASS').length,
        warned: initial.evaluations.filter((e) => e.status === 'WARN').length,
        failed: initial.evaluations.filter((e) => e.status === 'FAIL').length,
        errors: initial.evaluations.filter((e) => e.status === 'ERROR').length,
        snapshot: initial,
      },
    ];
  });

  const counts = useMemo(() => {
    let pass = 0;
    let warn = 0;
    let fail = 0;
    let err = 0;
    for (const ev of evaluations) {
      if (ev.status === 'PASS') pass++;
      else if (ev.status === 'WARN') warn++;
      else if (ev.status === 'FAIL') fail++;
      else err++;
    }
    return { pass, warn, fail, err };
  }, [evaluations]);

  const categoryStats = useMemo(() => {
    const map: Record<RuleCategoryId, { score: number; passed: number; total: number }> = {
      IDENTITY_ACCESS: { score: 100, passed: 0, total: 0 },
      DATA_PROTECTION: { score: 100, passed: 0, total: 0 },
      NETWORK_PERIMETER: { score: 100, passed: 0, total: 0 },
      ENDPOINT_HARDENING: { score: 100, passed: 0, total: 0 },
      PATCH_APPLICATIONS: { score: 100, passed: 0, total: 0 },
      LOGGING_MONITORING: { score: 100, passed: 0, total: 0 },
    };
    for (const cat of CATEGORIES) {
      const subset = evaluations.filter((e) => e.category === cat.id);
      map[cat.id] = {
        score: computeWeightedScore(subset, false),
        passed: subset.filter((e) => e.status === 'PASS').length,
        total: subset.length,
      };
    }
    return map;
  }, [evaluations]);

  const filteredEvaluations = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return evaluations.filter((ev) => {
      if (selectedCategory && ev.category !== selectedCategory) return false;
      if (statusFilter === 'PASS' && ev.status !== 'PASS') return false;
      if (statusFilter === 'WARN' && ev.status !== 'WARN') return false;
      if (statusFilter === 'FAIL_ERR' && ev.status !== 'FAIL' && ev.status !== 'ERROR') {
        return false;
      }
      if (!q) return true;
      const title = (lang === 'fr' ? ev.titleFr : ev.titleEn).toLowerCase();
      const msg = (lang === 'fr' ? ev.messageFr : ev.messageEn).toLowerCase();
      return (
        ev.id.toLowerCase().includes(q) ||
        title.includes(q) ||
        ev.cisRef.toLowerCase().includes(q) ||
        msg.includes(q)
      );
    });
  }, [evaluations, selectedCategory, statusFilter, searchQuery, lang]);

  const filteredNics = useMemo(() => {
    const nics = effectiveReport.endpoint.networkInterfaces ?? [];
    const q = nicSearchQuery.trim().toLowerCase();
    if (!q) return nics;
    return nics.filter(
      (n) =>
        n.name.toLowerCase().includes(q) ||
        n.displayName.toLowerCase().includes(q) ||
        n.macAddress.toLowerCase().includes(q) ||
        n.ipv4.toLowerCase().includes(q) ||
        n.ipv6.toLowerCase().includes(q) ||
        n.state.toLowerCase().includes(q)
    );
  }, [effectiveReport.endpoint.networkInterfaces, nicSearchQuery]);

  const selectedEvaluation = useMemo(
    () => evaluations.find((e) => e.id === selectedRuleId) ?? evaluations[0],
    [evaluations, selectedRuleId]
  );

  // Desktop keyboard navigation (j/k or ArrowUp/ArrowDown when not focused in an input)
  useEffect(() => {
    if (subView !== 'matrix') return;
    const handleKey = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement | null)?.tagName;
      if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA') return;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === 'j' || e.key === 'ArrowDown') {
        e.preventDefault();
        const idx = filteredEvaluations.findIndex((r) => r.id === selectedEvaluation?.id);
        if (idx >= 0 && idx + 1 < filteredEvaluations.length) {
          onSelectRuleId(filteredEvaluations[idx + 1].id);
        }
      } else if (e.key === 'k' || e.key === 'ArrowUp') {
        e.preventDefault();
        const idx = filteredEvaluations.findIndex((r) => r.id === selectedEvaluation?.id);
        if (idx > 0) {
          onSelectRuleId(filteredEvaluations[idx - 1].id);
        }
      }
    };
    window.addEventListener('keydown', handleKey);
    return () => window.removeEventListener('keydown', handleKey);
  }, [subView, filteredEvaluations, selectedEvaluation, onSelectRuleId]);

  const recordHistorySnapshot = (
    nextScenario: ScenarioId,
    nextEvals: SimulatedRuleEval[],
    simulatedFlag: boolean
  ) => {
    const nextScore = computeWeightedScore(nextEvals, false);
    const nextRisk = computeRiskLevelFromScore(nextScore);
    const snapshotReport: SimulatedAuditReport = {
      ...buildScenarioReport(nextScenario),
      globalScore: nextScore,
      riskLevel: nextRisk,
      evaluations: nextEvals,
    };
    const seq = nextHistorySeqRef.current++;
    setHistory((prev) => {
      const prevScore = prev.length > 0 ? prev[0].score : null;
      const delta = prevScore === null ? null : nextScore - prevScore;
      const now = new Date();
      const entry: ScanHistoryRecord = {
        id: `AUDITCRAFT-${formatDateStamp(now)}-${String(seq).padStart(2, '0')}`,
        timestamp: formatTimestamp(now),
        scenarioId: nextScenario,
        simulated: simulatedFlag,
        score: nextScore,
        delta,
        riskLevel: nextRisk,
        durationMs: 365 + ((seq * 29) % 140),
        passed: nextEvals.filter((e) => e.status === 'PASS').length,
        warned: nextEvals.filter((e) => e.status === 'WARN').length,
        failed: nextEvals.filter((e) => e.status === 'FAIL').length,
        errors: nextEvals.filter((e) => e.status === 'ERROR').length,
        snapshot: snapshotReport,
      };
      return [entry, ...prev].slice(0, 50);
    });
  };

  const handleRunScan = (targetScenario: ScenarioId = scenarioId) => {
    onSelectScenario(targetScenario);
    setIsScanning(true);
    setScanningProgress(4);
    setTimeout(() => setScanningProgress(10), 80);
    setTimeout(() => {
      setScanningProgress(15);
      setIsScanning(false);
    }, 180);

    const fresh = buildScenarioReport(targetScenario);
    const ovMap = overridesByScenario[targetScenario] ?? {};
    const merged = applyManualOverrides(fresh.evaluations, ovMap);
    recordHistorySnapshot(targetScenario, merged, Object.keys(ovMap).length > 0);
  };

  const handleApplyOverride = () => {
    if (!selectedEvaluation) return;
    const defaultReason =
      lang === 'fr'
        ? "Vérifié manuellement par l'auditeur sécurité"
        : 'Verified externally by security auditor';
    const reasonText = overrideReason.trim() || defaultReason;

    const nextScenarioOverrides = {
      ...(overridesByScenario[scenarioId] ?? {}),
      [selectedEvaluation.id]: {
        status: overrideStatus,
        reason: reasonText,
      },
    };
    setOverridesByScenario((prev) => ({
      ...prev,
      [scenarioId]: nextScenarioOverrides,
    }));

    const nextEvals = applyManualOverrides(baseReport.evaluations, nextScenarioOverrides);
    recordHistorySnapshot(scenarioId, nextEvals, true);
  };

  const handleResetOverrides = () => {
    setOverridesByScenario((prev) => {
      const copy = { ...prev };
      delete copy[scenarioId];
      return copy;
    });
  };

  const downloadReportFile = (
    format: 'html' | 'json' | 'sarif',
    reportOverride?: SimulatedAuditReport,
    simulatedOverride?: boolean
  ) => {
    const reportToExport = reportOverride ?? effectiveReport;
    const isSimulated = simulatedOverride ?? hasManualOverrides;
    const ext = format === 'sarif' ? 'sarif.json' : format;
    const safeHost = reportToExport.endpoint.hostname.replace(/[^A-Za-z0-9._-]/g, '_');
    const filename = `auditcraft-audit-${safeHost}.${ext}`;
    const escapedHost = escapeHtml(reportToExport.endpoint.hostname);
    const escapedOs = escapeHtml(`${reportToExport.endpoint.osName} (${reportToExport.endpoint.osVersion})`);
    const escapedRisk = escapeHtml(reportToExport.riskLevel);
    const escapedFp = escapeHtml(reportToExport.endpoint.hardwareFingerprintSha256);
    const ruleRowsHtml = reportToExport.evaluations
      .map((ev) => {
        const title = escapeHtml(lang === 'fr' ? ev.titleFr : ev.titleEn);
        const finding = escapeHtml(lang === 'fr' ? ev.messageFr : ev.messageEn);
        const evidence = escapeHtml(ev.evidence);
        const rem = escapeHtml((lang === 'fr' ? ev.remediationFr : ev.remediationEn) ?? '');
        const st = escapeHtml(ev.status);
        return `<tr><td><strong>${escapeHtml(ev.id)}</strong><br>${title}</td><td>${ev.weight}%</td><td>${escapeHtml(ev.cisRef)}</td><td><span class="badge badge-${st}">${st}</span></td><td>${finding}<pre>${evidence}</pre></td><td>${rem}</td></tr>`;
      })
      .join('\n');
    const nicRowsHtml = (reportToExport.endpoint.networkInterfaces ?? [])
      .map(
        (nic) =>
          `<tr><td><strong>${escapeHtml(nic.name)}</strong><br>${escapeHtml(nic.displayName)}</td><td>${escapeHtml(nic.macAddress)}</td><td>${escapeHtml(nic.ipv4)}</td><td>${escapeHtml(nic.ipv6)}</td><td>${nic.mtu}</td><td>${escapeHtml(nic.state)}</td></tr>`
      )
      .join('\n');
    const content =
      format === 'sarif'
        ? generateSarif21Report(reportToExport, lang, isSimulated)
        : format === 'json'
          ? JSON.stringify({ ...reportToExport, simulated: isSimulated }, null, 2)
          : [
              `<!DOCTYPE html>`,
              `<html lang="${escapeHtml(lang)}">`,
              `<head><meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;"><title>AuditCraft - ${escapedHost}</title>`,
              `<style>body{font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;margin:0;padding:24px;background:#f8fafc;color:#0f172a}.container{max-width:1180px;margin:0 auto}.header{background:#0f172a;color:#f8fafc;padding:20px 24px;border-radius:10px;margin-bottom:16px}.sim-banner{background:#fef3c7;border:2px solid #d97706;color:#92400e;padding:12px 16px;border-radius:8px;font-weight:700;margin-bottom:16px}table{width:100%;border-collapse:collapse;background:#fff;border:1px solid #e2e8f0;margin-bottom:18px}th,td{text-align:left;padding:10px 12px;border-bottom:1px solid #e2e8f0;vertical-align:top;font-size:13px}th{background:#f1f5f9}.badge{display:inline-block;padding:2px 8px;border-radius:4px;font-size:11px;font-weight:700}.badge-PASS{background:#dcfce7;color:#166534}.badge-WARN{background:#fef3c7;color:#92400e}.badge-FAIL{background:#fee2e2;color:#991b1b}.badge-ERROR{background:#e2e8f0;color:#334155}pre{margin:4px 0 0;white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,monospace;font-size:11px;background:#f8fafc;padding:6px;border-radius:4px;border:1px solid #e2e8f0}.seal{font-family:ui-monospace,monospace;font-size:12px;color:#475569;word-break:break-all;background:#fff;border:1px solid #e2e8f0;border-radius:8px;padding:14px}</style>`,
              `</head><body><div class="container">`,
              `<div class="header"><h1>${lang === 'fr' ? "Rapport d'Audit Cyber-Hygiène Poste Client AuditCraft" : 'AuditCraft Endpoint Cyber-Hygiene Audit Report'}</h1><p>Host: <strong>${escapedHost}</strong> · OS: ${escapedOs} · Score: <strong>${reportToExport.globalScore}/100</strong> (${escapedRisk})</p></div>`,
              isSimulated
                ? `<div class="sim-banner">${lang === 'fr' ? "SIMULATION / FORÇAGE MANUEL — CE N'EST PAS UN SCAN RÉEL" : 'SIMULATION / MANUAL OVERRIDE — NOT A LIVE SCAN'}</div>`
                : '',
              `<table><thead><tr><th>Rule</th><th>Weight</th><th>Standards</th><th>Status</th><th>Finding &amp; Evidence</th><th>Remediation</th></tr></thead><tbody>${ruleRowsHtml}</tbody></table>`,
              nicRowsHtml
                ? `<table><thead><tr><th>Interface</th><th>MAC</th><th>IPv4</th><th>IPv6</th><th>MTU</th><th>State</th></tr></thead><tbody>${nicRowsHtml}</tbody></table>`
                : '',
              `<div class="seal"><strong>Hardware Fingerprint (SHA-256):</strong> ${escapedFp}</div>`,
              `</div></body></html>`,
            ]
              .filter(Boolean)
              .join('\n');

    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const statusTextColor = (st: RuleStatus) => {
    if (st === 'PASS') return 'text-emerald-700 dark:text-emerald-400';
    if (st === 'WARN') return 'text-amber-700 dark:text-amber-400';
    if (st === 'FAIL') return 'text-red-700 dark:text-red-400';
    return 'text-slate-600 dark:text-slate-400';
  };

  const activeCommandHint = useMemo(() => {
    if (!selectedEvaluation) return '';
    return effectiveReport.endpoint.platform === 'WINDOWS'
      ? (selectedEvaluation.windowsCommandHint ?? '')
      : (selectedEvaluation.linuxCommandHint ?? '');
  }, [selectedEvaluation, effectiveReport.endpoint.platform]);

  const showPrivilegeWarning = useMemo(() => {
    if (!selectedEvaluation) return false;
    return (
      (!effectiveReport.endpoint.elevated && Boolean(selectedEvaluation.requiresElevation)) ||
      selectedEvaluation.probeStatus === 'INSUFFICIENT_PRIVILEGES'
    );
  }, [selectedEvaluation, effectiveReport.endpoint.elevated]);

  return (
    <div className="space-y-5">
      {/* Simulation Watermark Banner (only visible when manual override is active) */}
      {hasManualOverrides && (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber-300 bg-amber-50/90 px-4 py-2.5 text-xs font-medium text-amber-900 dark:border-amber-800 dark:bg-amber-950/50 dark:text-amber-200">
          <div className="flex items-center gap-2.5">
            <ShieldAlert className="h-4 w-4 shrink-0 text-amber-700 dark:text-amber-400" />
            <span>
              {lang === 'fr'
                ? 'SIMULATION / FORÇAGE MANUEL — Les rapports exportés (HTML, JSON, SARIF 2.1) incluent le filigrane de simulation.'
                : 'SIMULATION / MANUAL OVERRIDE — Exported reports (HTML, JSON, SARIF 2.1) include the simulation watermark.'}
            </span>
          </div>
          <button
            type="button"
            onClick={handleResetOverrides}
            className="inline-flex items-center gap-1.5 rounded-md border border-amber-400 bg-white px-3 py-1 text-xs font-semibold text-amber-900 transition-colors hover:bg-amber-100 whitespace-nowrap shrink-0 dark:border-amber-700 dark:bg-slate-900 dark:text-amber-200 dark:hover:bg-slate-800"
          >
            <RotateCcw className="h-3.5 w-3.5" />
            <span>{lang === 'fr' ? 'Réinitialiser' : 'Reset Overrides'}</span>
          </button>
        </div>
      )}

      {/* Desktop App Toolbar: Preset / Target Selector + Loom Scan Trigger + Progress + Export */}
      <div className="space-y-2.5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div className="flex flex-wrap items-center gap-3">
            <select
              aria-label="Endpoint target"
              value={scenarioId}
              onChange={(e) => handleRunScan(e.target.value as ScenarioId)}
              className="rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-medium text-slate-900 focus:border-teal-700 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            >
              <option value="linux-docker-open">
                ws-dev-docker-04.ormvaa.ma · Ubuntu 26.04 LTS (Docker Host)
              </option>
              <option value="linux-stale-apt-sudo">
                station-sig-09.ormvaa.ma · Debian 13 (SUDO_USER Session)
              </option>
              <option value="win11-clm-entra">
                ORMVAA-ENTRA-114 · Windows 11 25H2 (WDAC CLM + Entra ID)
              </option>
              <option value="linux-hardened">
                sec-bastion-01.ormvaa.ma · Ubuntu 26.04 Hardened
              </option>
            </select>

            <button
              type="button"
              onClick={() => handleRunScan(scenarioId)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-teal-700 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-teal-800 whitespace-nowrap shrink-0 dark:bg-teal-600 dark:hover:bg-teal-500"
            >
              <Play className="h-3.5 w-3.5" />
              <span>
                {isScanning
                  ? lang === 'fr'
                    ? 'Scan en cours...'
                    : 'Scanning...'
                  : lang === 'fr'
                    ? 'Lancer Scan (Loom)'
                    : 'Run Loom Scan'}
              </span>
            </button>

            {/* Clean unboxed desktop telemetry metadata */}
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
              <span
                className={`font-mono font-semibold ${
                  effectiveReport.endpoint.elevated
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-amber-700 dark:text-amber-400'
                }`}
              >
                {effectiveReport.endpoint.elevated ? 'ADMIN / ROOT' : 'STANDARD USER'}
              </span>
              <span aria-hidden="true">·</span>
              <span className="font-mono">{effectiveReport.javaRuntime}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">
                {scanningProgress}/15 rules ({totalDurationMs} ms)
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <span className="mr-1 text-xs font-medium text-slate-500 dark:text-slate-400">
              {lang === 'fr' ? 'Exporter :' : 'Export:'}
            </span>
            {(['html', 'json', 'sarif'] as const).map((fmt) => (
              <button
                key={fmt}
                type="button"
                onClick={() => downloadReportFile(fmt)}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-3 py-1.5 font-mono text-xs font-medium text-slate-700 transition-colors hover:bg-slate-50 whitespace-nowrap shrink-0 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300 dark:hover:bg-slate-800"
              >
                <Download className="h-3 w-3 text-slate-400" />
                <span>{fmt === 'sarif' ? 'SARIF 2.1' : fmt.toUpperCase()}</span>
              </button>
            ))}
          </div>
        </div>

        {/* Thin Virtual-Thread Scan Progress Bar mirroring AuditDashboardFrame.scanProgressBar */}
        <div
          role="progressbar"
          aria-valuenow={scanningProgress}
          aria-valuemin={0}
          aria-valuemax={15}
          aria-label="Virtual thread scan progress"
          className="h-1 w-full overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800"
        >
          <div
            className="h-full bg-teal-600 transition-all duration-150 dark:bg-teal-400"
            style={{ width: `${Math.round((scanningProgress / 15) * 100)}%` }}
          />
        </div>
      </div>

      {/* KPI Scoreboard + 6 Clickable Category Cards with Progress Bars */}
      <div className="grid grid-cols-1 gap-3 lg:grid-cols-12">
        <div className="flex flex-col justify-between rounded-xl border border-slate-200 bg-white p-4 lg:col-span-3 dark:border-slate-800 dark:bg-slate-900">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-500 dark:text-slate-400">
              {lang === 'fr' ? 'Score de Conformité' : 'Compliance Score'}
            </span>
            <span className="font-mono font-semibold text-slate-700 dark:text-slate-300">
              {effectiveReport.riskLevel}
            </span>
          </div>
          <div className="my-2 flex items-baseline gap-2">
            <span className="font-mono text-3xl font-bold tracking-tight text-slate-900 tabular-nums dark:text-slate-100">
              {effectiveReport.globalScore}
            </span>
            <span className="font-mono text-sm text-slate-400">/ 100</span>
            {effectiveReport.v20Score !== effectiveReport.globalScore && (
              <span className="ml-auto font-mono text-xs text-slate-500 tabular-nums dark:text-slate-400">
                v2.0: {effectiveReport.v20Score}
              </span>
            )}
          </div>
          <div className="flex items-center gap-2 font-mono text-xs text-slate-500 tabular-nums dark:text-slate-400">
            <span>{counts.pass} PASS</span>
            <span aria-hidden="true">·</span>
            <span>{counts.warn} WARN</span>
            <span aria-hidden="true">·</span>
            <span>{counts.fail + counts.err} FAIL</span>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:col-span-9 lg:grid-cols-6">
          {CATEGORIES.map((cat) => {
            const active = selectedCategory === cat.id;
            const stat = categoryStats[cat.id];
            return (
              <button
                key={cat.id}
                type="button"
                onClick={() => {
                  setSubView('matrix');
                  setSelectedCategory((prev) => (prev === cat.id ? null : cat.id));
                }}
                className={`flex flex-col justify-between rounded-xl border p-3.5 text-left transition-colors ${
                  active
                    ? 'border-teal-700 bg-teal-50/50 dark:border-teal-500 dark:bg-teal-950/40'
                    : 'border-slate-200 bg-white hover:border-slate-300 dark:border-slate-800 dark:bg-slate-900 dark:hover:border-slate-700'
                }`}
              >
                <span className="truncate text-xs font-medium text-slate-500 dark:text-slate-400">
                  {lang === 'fr' ? cat.labelFr : cat.labelEn}
                </span>
                <div className="mt-2 flex items-baseline justify-between">
                  <span className="font-mono text-xl font-bold text-slate-900 tabular-nums dark:text-slate-100">
                    {stat.score}%
                  </span>
                  <span className="font-mono text-[11px] text-slate-400 tabular-nums">
                    {stat.passed}/{stat.total}
                  </span>
                </div>
                <div className="mt-2 h-1 w-full overflow-hidden rounded-full bg-slate-100 dark:bg-slate-800">
                  <div
                    className={`h-full transition-all ${
                      stat.score >= 85
                        ? 'bg-emerald-600 dark:bg-emerald-400'
                        : stat.score >= 65
                          ? 'bg-amber-500'
                          : 'bg-red-600'
                    }`}
                    style={{ width: `${stat.score}%` }}
                  />
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Interactive Segmented Sub-Navigation + Filter & Density Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-3 dark:border-slate-800">
        <div className="flex items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-900">
          {(
            [
              {
                id: 'matrix',
                labelEn: '15-Rule Matrix',
                labelFr: 'Matrice 15 Règles',
              },
              {
                id: 'diff',
                labelEn: 'v2.0 vs v2.1 Calibration',
                labelFr: 'Calibration v2.0 vs v2.1',
              },
              {
                id: 'history',
                labelEn: `Scan History (${history.length})`,
                labelFr: `Historique (${history.length})`,
              },
              {
                id: 'endpoint',
                labelEn: 'Endpoint & Network Profile',
                labelFr: 'Profil Poste & Réseau',
              },
            ] as const
          ).map((tab) => {
            const active = subView === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setSubView(tab.id)}
                className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                  active
                    ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                    : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                }`}
              >
                {lang === 'fr' ? tab.labelFr : tab.labelEn}
              </button>
            );
          })}
        </div>

        {subView === 'matrix' && (
          <div className="flex flex-wrap items-center gap-2">
            {selectedCategory && (
              <button
                type="button"
                onClick={() => setSelectedCategory(null)}
                className="rounded-md border border-teal-300 bg-teal-50 px-2.5 py-1.5 font-mono text-xs font-medium text-teal-800 whitespace-nowrap shrink-0 dark:border-teal-800 dark:bg-teal-950/60 dark:text-teal-300"
              >
                {selectedCategory} ×
              </button>
            )}

            <div className="relative">
              <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-400" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={lang === 'fr' ? 'Filtrer les règles...' : 'Filter rules...'}
                aria-label={lang === 'fr' ? 'Filtrer les règles' : 'Filter rules'}
                className="rounded-lg border border-slate-200 bg-white py-1.5 pr-7 pl-8 text-xs text-slate-800 focus:border-teal-700 focus:outline-none dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200"
              />
              {searchQuery && (
                <button
                  type="button"
                  onClick={() => setSearchQuery('')}
                  aria-label="Clear rule search"
                  className="absolute top-2 right-2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                >
                  <X className="h-3.5 w-3.5" />
                </button>
              )}
            </div>

            <select
              aria-label="Rule status filter"
              value={statusFilter}
              onChange={(e) =>
                setStatusFilter(e.target.value as 'ALL' | 'PASS' | 'WARN' | 'FAIL_ERR')
              }
              className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs text-slate-700 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300"
            >
              <option value="ALL">{lang === 'fr' ? 'Tous (15)' : 'All (15)'}</option>
              <option value="PASS">PASS</option>
              <option value="WARN">WARN</option>
              <option value="FAIL_ERR">FAIL / ERROR</option>
            </select>

            {/* Desktop Row Density Toggle */}
            <div className="flex items-center gap-0.5 rounded-lg bg-slate-100 p-0.5 dark:bg-slate-900">
              {(['compact', 'comfortable'] as const).map((mode) => (
                <button
                  key={mode}
                  type="button"
                  onClick={() => setDensity(mode)}
                  className={`rounded-md px-2 py-1 text-[11px] font-medium transition-colors whitespace-nowrap shrink-0 ${
                    density === mode
                      ? 'bg-white text-slate-900 shadow-2xs dark:bg-slate-800 dark:text-slate-100'
                      : 'text-slate-500 hover:text-slate-800 dark:text-slate-400 dark:hover:text-slate-200'
                  }`}
                >
                  {mode === 'compact'
                    ? lang === 'fr'
                      ? 'Compact'
                      : 'Compact'
                    : lang === 'fr'
                      ? 'Confort'
                      : 'Spacious'}
                </button>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* VIEW 1: 15-RULE MATRIX & DEEP DESKTOP INSPECTOR */}
      {subView === 'matrix' && (
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white lg:col-span-7 dark:border-slate-800 dark:bg-slate-900">
            <table className="w-full border-collapse text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                <tr>
                  <th className="px-3.5 py-2.5">ID</th>
                  <th className="px-3.5 py-2.5">{lang === 'fr' ? 'Contrôle' : 'Control'}</th>
                  <th className="px-3.5 py-2.5">CIS / DGSSI</th>
                  <th className="px-3.5 py-2.5 text-right">
                    {lang === 'fr' ? 'Poids' : 'Weight'}
                  </th>
                  <th className="px-3.5 py-2.5 text-right">
                    {lang === 'fr' ? 'Durée' : 'Time'}
                  </th>
                  <th className="px-3.5 py-2.5 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredEvaluations.length === 0 ? (
                  <tr>
                    <td
                      colSpan={6}
                      className="px-4 py-8 text-center text-xs text-slate-500 dark:text-slate-400"
                    >
                      {lang === 'fr'
                        ? 'Aucune règle ne correspond aux filtres actifs.'
                        : 'No audit rules match the active filters.'}
                    </td>
                  </tr>
                ) : (
                  filteredEvaluations.map((ev) => {
                    const selected = selectedEvaluation?.id === ev.id;
                    const cellPad = density === 'compact' ? 'py-2' : 'py-3';
                    return (
                      <tr
                        key={ev.id}
                        onClick={() => onSelectRuleId(ev.id)}
                        className={`cursor-pointer transition-colors ${
                          selected
                            ? 'bg-teal-50/70 dark:bg-teal-950/40'
                            : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                        }`}
                      >
                        <td
                          className={`px-3.5 ${cellPad} font-mono font-semibold text-teal-800 dark:text-teal-400`}
                        >
                          {ev.id}
                        </td>
                        <td
                          className={`px-3.5 ${cellPad} font-medium text-slate-900 dark:text-slate-100`}
                        >
                          <span>{lang === 'fr' ? ev.titleFr : ev.titleEn}</span>
                          {ev.manualOverride && (
                            <span className="ml-2 font-mono text-[11px] font-semibold text-amber-700 dark:text-amber-400">
                              · {lang === 'fr' ? 'Forcé' : 'Override'}
                            </span>
                          )}
                        </td>
                        <td
                          className={`px-3.5 ${cellPad} font-mono text-[11px] text-slate-500 dark:text-slate-400`}
                        >
                          {ev.cisRef}
                        </td>
                        <td
                          className={`px-3.5 ${cellPad} text-right font-mono text-slate-600 tabular-nums dark:text-slate-400`}
                        >
                          {ev.weight}%
                        </td>
                        <td
                          className={`px-3.5 ${cellPad} text-right font-mono text-[11px] text-slate-400 tabular-nums`}
                        >
                          {ev.durationMs}ms
                        </td>
                        <td className={`px-3.5 ${cellPad} text-right`}>
                          <span
                            className={`font-mono text-xs font-bold ${statusTextColor(
                              ev.status
                            )}`}
                          >
                            {ev.status}
                          </span>
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>

          {selectedEvaluation && (
            <div className="flex flex-col justify-between rounded-xl border border-slate-200 bg-white p-5 lg:col-span-5 dark:border-slate-800 dark:bg-slate-900">
              <div className="space-y-4">
                <div className="flex items-start justify-between gap-2 border-b border-slate-100 pb-3.5 dark:border-slate-800">
                  <div>
                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <span className="font-mono font-bold text-teal-700 dark:text-teal-400">
                        {selectedEvaluation.id}
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono">{selectedEvaluation.cisRef}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">
                        {selectedEvaluation.weight}% weight
                      </span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">
                        {selectedEvaluation.durationMs} ms
                      </span>
                    </div>
                    <h2 className="mt-1 text-base font-bold text-slate-900 dark:text-slate-100">
                      {lang === 'fr'
                        ? selectedEvaluation.titleFr
                        : selectedEvaluation.titleEn}
                    </h2>
                  </div>
                  <span
                    className={`font-mono text-xs font-bold ${statusTextColor(
                      selectedEvaluation.status
                    )}`}
                  >
                    {selectedEvaluation.status}
                  </span>
                </div>

                {/* Privilege Warning Banner mirroring RuleDetailPanel.privWarningLabel */}
                {showPrivilegeWarning && (
                  <div className="flex items-center gap-2 rounded-lg bg-amber-50 px-3 py-2 text-xs font-medium text-amber-900 dark:bg-amber-950/60 dark:text-amber-200">
                    <ShieldAlert className="h-4 w-4 shrink-0 text-amber-700 dark:text-amber-400" />
                    <span>
                      {lang === 'fr'
                        ? 'Cette sonde nécessite des privilèges élevés (Administrateur / root) pour une visibilité complète.'
                        : 'This probe requires elevated OS privileges (Administrator / root) for full visibility.'}
                    </span>
                  </div>
                )}

                {/* Technical Evidence Terminal + Copy */}
                <div>
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                      {lang === 'fr'
                        ? 'Preuves Techniques & Sortie de Sonde'
                        : 'Technical Evidence & Probe Output'}
                    </span>
                    <button
                      type="button"
                      onClick={async () => {
                        if (!navigator.clipboard?.writeText) return;
                        try {
                          await navigator.clipboard.writeText(
                            `${lang === 'fr' ? selectedEvaluation.messageFr : selectedEvaluation.messageEn}\n\n${selectedEvaluation.evidence}`
                          );
                          setCopiedEvidence(true);
                          setTimeout(() => setCopiedEvidence(false), 1500);
                        } catch {
                          // Clipboard API unavailable
                        }
                      }}
                      className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 hover:text-teal-800 dark:text-teal-400"
                    >
                      {copiedEvidence ? (
                        <Check className="h-3 w-3" />
                      ) : (
                        <Copy className="h-3 w-3" />
                      )}
                      <span>{copiedEvidence ? 'Copied' : 'Copy Evidence'}</span>
                    </button>
                  </div>
                  <p className="mt-1 text-xs leading-relaxed text-slate-700 dark:text-slate-300">
                    {lang === 'fr'
                      ? selectedEvaluation.messageFr
                      : selectedEvaluation.messageEn}
                  </p>
                  <pre className="mt-2 whitespace-pre-wrap break-words rounded-lg border border-slate-200 bg-slate-950 p-3 font-mono text-[11px] leading-relaxed text-slate-100 dark:border-slate-800">
                    {selectedEvaluation.evidence}
                  </pre>
                </div>

                {/* Remediation Guidance + OS-Specific Command Hint Bar mirroring RuleDetailPanel.java */}
                <div className="border-t border-slate-100 pt-3.5 dark:border-slate-800">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-500 dark:text-slate-400">
                      {lang === 'fr'
                        ? 'Remédiation & Commande de Vérification'
                        : 'Remediation & Verification Command'}
                    </span>
                    {activeCommandHint && (
                      <button
                        type="button"
                        onClick={async () => {
                          if (!navigator.clipboard?.writeText) return;
                          try {
                            await navigator.clipboard.writeText(activeCommandHint);
                            setCopiedCmdHint(true);
                            setTimeout(() => setCopiedCmdHint(false), 1500);
                          } catch {
                            // Clipboard API unavailable
                          }
                        }}
                        className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 hover:text-teal-800 dark:text-teal-400"
                      >
                        {copiedCmdHint ? (
                          <Check className="h-3 w-3" />
                        ) : (
                          <Copy className="h-3 w-3" />
                        )}
                        <span>
                          {copiedCmdHint
                            ? 'Copied'
                            : lang === 'fr'
                              ? 'Copier Commande'
                              : 'Copy Command'}
                        </span>
                      </button>
                    )}
                  </div>
                  {(selectedEvaluation.remediationEn || selectedEvaluation.remediationFr) && (
                    <p className="mt-1 text-xs leading-relaxed text-slate-600 dark:text-slate-400">
                      {lang === 'fr'
                        ? selectedEvaluation.remediationFr
                        : selectedEvaluation.remediationEn}
                    </p>
                  )}
                  {activeCommandHint && (
                    <div className="mt-2 rounded-lg bg-slate-100 px-3 py-2 font-mono text-[11px] text-slate-800 dark:bg-slate-950 dark:text-teal-300">
                      $ {activeCommandHint}
                    </div>
                  )}
                </div>
              </div>

              {/* Clean Manual Override Section with Quick Auditor Templates */}
              <div className="mt-5 border-t border-slate-200 pt-4 dark:border-slate-800">
                <div className="mb-2 flex items-center justify-between text-xs">
                  <span className="font-semibold text-slate-700 dark:text-slate-300">
                    {lang === 'fr' ? 'Forçage Manuel Auditeur' : 'Manual Auditor Override'}
                  </span>
                  <span className="text-slate-400">
                    {lang === 'fr' ? 'Naviguer : ↑/↓ ou J/K' : 'Navigate: ↑/↓ or J/K'}
                  </span>
                </div>

                {/* Quick Justification Templates */}
                <div className="mb-2.5 flex flex-wrap items-center gap-1.5">
                  {(lang === 'fr' ? OVERRIDE_PRESETS_FR : OVERRIDE_PRESETS_EN).map((preset) => (
                    <button
                      key={preset}
                      type="button"
                      onClick={() => setOverrideReason(preset)}
                      className="rounded-md bg-slate-100 px-2 py-1 text-[11px] text-slate-600 transition-colors hover:bg-slate-200 hover:text-slate-900 dark:bg-slate-800 dark:text-slate-300 dark:hover:bg-slate-700"
                    >
                      {preset}
                    </button>
                  ))}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <select
                    aria-label="Override status"
                    value={overrideStatus}
                    onChange={(e) =>
                      setOverrideStatus(e.target.value as 'PASS' | 'WARN' | 'FAIL')
                    }
                    className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 font-mono text-xs font-semibold text-slate-800 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                  >
                    <option value="PASS">PASS</option>
                    <option value="WARN">WARN</option>
                    <option value="FAIL">FAIL</option>
                  </select>

                  <input
                    type="text"
                    aria-label="Auditor override reason"
                    value={overrideReason}
                    onChange={(e) => setOverrideReason(e.target.value)}
                    placeholder={
                      lang === 'fr'
                        ? 'Justification auditeur...'
                        : 'Auditor justification...'
                    }
                    className="min-w-0 flex-1 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-800 focus:border-teal-700 focus:outline-none dark:border-slate-700 dark:bg-slate-950 dark:text-slate-200"
                  />

                  <button
                    type="button"
                    onClick={handleApplyOverride}
                    className="rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white transition-colors hover:bg-slate-800 whitespace-nowrap shrink-0 dark:bg-teal-600 dark:hover:bg-teal-500"
                  >
                    {lang === 'fr' ? 'Appliquer' : 'Apply'}
                  </button>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* VIEW 2: v2.0 vs v2.1 CALIBRATION DIFF */}
      {subView === 'diff' && (
        <div className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
            <div>
              <h2 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                {lang === 'fr'
                  ? 'Comparaison des Sondes v2.0.0 vs v2.1.0 (Correction des Faux Positifs)'
                  : 'v2.0.0 vs v2.1.0 Probe Calibration & False-Positive Elimination'}
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                {lang === 'fr'
                  ? 'Différences de résultats entre le moteur legacy v2.0 et les sondes durcies v2.1.0 sur cet hôte.'
                  : 'Evaluation deltas between legacy v2.0 probes and hardened v2.1.0 probes on the active endpoint.'}
              </p>
            </div>
            <div className="font-mono text-xs text-slate-600 tabular-nums dark:text-slate-300">
              v2.0 Score: <strong>{effectiveReport.v20Score}/100</strong> → v2.1 Score:{' '}
              <strong className="text-teal-700 dark:text-teal-400">
                {effectiveReport.globalScore}/100
              </strong>
            </div>
          </div>

          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5">Rule</th>
                <th className="px-4 py-2.5">{lang === 'fr' ? 'Contrôle' : 'Control'}</th>
                <th className="px-4 py-2.5">v2.0 Legacy</th>
                <th className="px-4 py-2.5">v2.1 Hardened</th>
                <th className="px-4 py-2.5">
                  {lang === 'fr' ? 'Diagnostic & Preuve' : 'Calibration Evidence'}
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {evaluations.map((ev) => {
                const changed = ev.v20Status !== ev.status;
                return (
                  <tr
                    key={ev.id}
                    className={
                      changed
                        ? 'bg-teal-50/40 dark:bg-teal-950/20'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }
                  >
                    <td className="px-4 py-2.5 font-mono font-semibold text-teal-800 dark:text-teal-400">
                      {ev.id}
                    </td>
                    <td className="px-4 py-2.5 font-medium text-slate-900 dark:text-slate-100">
                      {lang === 'fr' ? ev.titleFr : ev.titleEn}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-500 dark:text-slate-400">
                      {ev.v20Status}
                    </td>
                    <td className="px-4 py-2.5">
                      <span className={`font-mono font-bold ${statusTextColor(ev.status)}`}>
                        {ev.status}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-slate-600 dark:text-slate-300">
                      {lang === 'fr' ? ev.messageFr : ev.messageEn}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {/* VIEW 3: SCAN HISTORY & SCORE DELTA (with Load, Export & Clear matching AuditDashboardFrame.java) */}
      {subView === 'history' && (
        <div className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
            <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
              {lang === 'fr'
                ? 'Historique des Scans & Évolution du Score'
                : 'Scan History & Posture Score Delta'}
            </span>
            {history.length > 0 && (
              <button
                type="button"
                onClick={() => setHistory([])}
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1 text-xs font-medium text-slate-600 hover:bg-slate-50 hover:text-red-700 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-400 dark:hover:text-red-400"
              >
                <Trash2 className="h-3.5 w-3.5" />
                <span>{lang === 'fr' ? "Effacer l'Historique" : 'Clear History'}</span>
              </button>
            )}
          </div>

          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
              <tr>
                <th className="px-4 py-2.5">{lang === 'fr' ? 'Horodatage' : 'Timestamp'}</th>
                <th className="px-4 py-2.5">Report ID</th>
                <th className="px-4 py-2.5">Mode</th>
                <th className="px-4 py-2.5 text-right">Score</th>
                <th className="px-4 py-2.5 text-right">Delta</th>
                <th className="px-4 py-2.5">Risk</th>
                <th className="px-4 py-2.5 font-mono">PASS / WARN / FAIL</th>
                <th className="px-4 py-2.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {history.length === 0 ? (
                <tr>
                  <td
                    colSpan={8}
                    className="px-4 py-8 text-center text-xs text-slate-500 dark:text-slate-400"
                  >
                    {lang === 'fr'
                      ? 'Aucun historique de scan. Lancez un scan pour enregistrer un instantané.'
                      : 'Scan history is empty. Run a scan to record a posture snapshot.'}
                  </td>
                </tr>
              ) : (
                history.map((h) => (
                  <tr key={h.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/50">
                    <td className="px-4 py-2.5 font-mono text-slate-500 dark:text-slate-400">
                      {h.timestamp}
                    </td>
                    <td className="px-4 py-2.5 font-mono font-semibold text-slate-900 dark:text-slate-100">
                      {h.id}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-xs">
                      <span
                        className={
                          h.simulated
                            ? 'font-semibold text-amber-700 dark:text-amber-400'
                            : 'font-semibold text-emerald-700 dark:text-emerald-400'
                        }
                      >
                        {h.simulated ? 'SIMULATED' : 'LIVE'}
                      </span>
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono font-bold text-slate-900 tabular-nums dark:text-slate-100">
                      {h.score}/100
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono font-semibold tabular-nums">
                      {h.delta === null ? (
                        '—'
                      ) : (
                        <span
                          className={
                            h.delta >= 0
                              ? 'text-emerald-700 dark:text-emerald-400'
                              : 'text-red-700 dark:text-red-400'
                          }
                        >
                          {h.delta >= 0 ? `+${h.delta}` : h.delta}
                        </span>
                      )}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300">
                      {h.riskLevel}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-600 tabular-nums dark:text-slate-400">
                      {h.passed} / {h.warned} / {h.failed + h.errors}
                    </td>
                    <td className="px-4 py-2.5 text-right">
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => {
                            const restoredOverrides: Record<
                              string,
                              { status: RuleStatus; reason: string }
                            > = {};
                            for (const ev of h.snapshot.evaluations) {
                              if (ev.manualOverride) {
                                restoredOverrides[ev.id] = {
                                  status: ev.status,
                                  reason:
                                    ev.overrideReason ??
                                    (lang === 'fr'
                                      ? "Vérifié manuellement par l'auditeur sécurité"
                                      : 'Verified externally by security auditor'),
                                };
                              }
                            }
                            setOverridesByScenario((prev) => ({
                              ...prev,
                              [h.scenarioId]: restoredOverrides,
                            }));
                            onSelectScenario(h.scenarioId);
                            setSubView('matrix');
                          }}
                          className="font-medium text-teal-700 hover:underline dark:text-teal-400"
                        >
                          {lang === 'fr' ? 'Charger' : 'Load'}
                        </button>
                        <button
                          type="button"
                          onClick={() => downloadReportFile('json', h.snapshot, h.simulated)}
                          className="font-mono text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                        >
                          JSON
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      )}

      {/* VIEW 4: ENDPOINT & NETWORK PROFILE (3 Hardware Cards + Searchable NIC Table matching AuditDashboardFrame.buildEndpointTab) */}
      {subView === 'endpoint' && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
              <div className="text-xs font-semibold text-teal-700 dark:text-teal-400">
                {lang === 'fr' ? 'Hôte & Système' : 'Host & Operating System'}
              </div>
              <div className="mt-1.5 font-mono text-base font-bold text-slate-900 dark:text-slate-100">
                {effectiveReport.endpoint.hostname}
              </div>
              <div className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">
                {effectiveReport.endpoint.osName} ({effectiveReport.endpoint.osVersion})
              </div>
              <div className="mt-1 font-mono text-xs text-slate-500 dark:text-slate-400">
                {effectiveReport.endpoint.sudoUserResolved ?? 'Standard Desktop Session'}
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
              <div className="text-xs font-semibold text-teal-700 dark:text-teal-400">
                {lang === 'fr' ? 'Matériel & Privilèges (OSHI FFM)' : 'Hardware & Privilege (OSHI FFM)'}
              </div>
              <div className="mt-1.5 font-mono text-base font-bold text-slate-900 dark:text-slate-100">
                {effectiveReport.endpoint.cpuModel}
              </div>
              <div className="mt-1 font-mono text-xs text-slate-500 tabular-nums dark:text-slate-400">
                {effectiveReport.endpoint.manufacturer} {effectiveReport.endpoint.model} ·{' '}
                {effectiveReport.endpoint.logicalCores ?? 16} cores ·{' '}
                {effectiveReport.endpoint.ramTotalGb} GB RAM
              </div>
            </div>

            <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
              <div className="flex items-center justify-between">
                <span className="text-xs font-semibold text-teal-700 dark:text-teal-400">
                  {lang === 'fr' ? 'Empreinte Matérielle SHA-256' : 'Hardware SHA-256 Fingerprint'}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    navigator.clipboard
                      ?.writeText(effectiveReport.endpoint.hardwareFingerprintSha256)
                      .then(() => {
                        setCopiedSeal(true);
                        setTimeout(() => setCopiedSeal(false), 1500);
                      })
                      .catch(() => {
                        setCopiedSeal(false);
                      });
                  }}
                  className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 hover:text-teal-800 dark:text-teal-400"
                >
                  {copiedSeal ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                  <span>{copiedSeal ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <code className="mt-2 block break-all font-mono text-xs text-slate-700 dark:text-slate-300">
                {effectiveReport.endpoint.hardwareFingerprintSha256}
              </code>
            </div>
          </div>

          {/* Network Interfaces Table matching AuditDashboardFrame.nicTable */}
          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 px-4 py-3 dark:border-slate-800">
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                {lang === 'fr'
                  ? 'Interfaces Réseau Actives (OSHI NetworkIF)'
                  : 'Network Interfaces Inventory (OSHI NetworkIF)'}
              </span>
              <div className="relative">
                <Search className="pointer-events-none absolute top-2 left-2.5 h-3.5 w-3.5 text-slate-400" />
                <input
                  type="text"
                  value={nicSearchQuery}
                  onChange={(e) => setNicSearchQuery(e.target.value)}
                  placeholder={
                    lang === 'fr'
                      ? 'Filtrer eth0, IPv4, MAC...'
                      : 'Filter eth0, IPv4, MAC...'
                  }
                  aria-label="Filter network interfaces"
                  className="rounded-lg border border-slate-200 bg-white py-1 pr-3 pl-8 font-mono text-xs text-slate-800 focus:border-teal-700 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-slate-200"
                />
              </div>
            </div>

            <table className="w-full border-collapse text-left text-xs">
              <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
                <tr>
                  <th className="px-4 py-2.5">Interface</th>
                  <th className="px-4 py-2.5">Display Name</th>
                  <th className="px-4 py-2.5">MAC Address</th>
                  <th className="px-4 py-2.5">IPv4</th>
                  <th className="px-4 py-2.5">IPv6</th>
                  <th className="px-4 py-2.5 text-right">MTU</th>
                  <th className="px-4 py-2.5 text-right">Speed</th>
                  <th className="px-4 py-2.5 text-right">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                {filteredNics.map((nic) => (
                  <tr key={nic.name} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="px-4 py-2.5 font-mono font-semibold text-teal-800 dark:text-teal-400">
                      {nic.name}
                    </td>
                    <td className="px-4 py-2.5 text-slate-900 dark:text-slate-100">
                      {nic.displayName}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-500 dark:text-slate-400">
                      {nic.macAddress}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300">
                      {nic.ipv4}
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {nic.ipv6}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-slate-600 tabular-nums dark:text-slate-400">
                      {nic.mtu}
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono text-slate-600 tabular-nums dark:text-slate-400">
                      {nic.speedMbps} Mbps
                    </td>
                    <td className="px-4 py-2.5 text-right font-mono font-semibold">
                      <span
                        className={
                          nic.state === 'UP'
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-slate-400'
                        }
                      >
                        {nic.state}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
