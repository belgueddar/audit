import { useMemo, useState } from 'react';
import { Check, Copy, Play, Search, Terminal } from 'lucide-react';
import {
  ALLOWLISTED_COMMANDS,
  buildScenarioReport,
  dispatchSimulatedNativeRequest,
  type ScenarioId,
} from '../utils/nativeProtocolSim';

interface DiagnosticsViewProps {
  lang: 'en' | 'fr';
  scenarioId: ScenarioId;
  onSelectScenario: (scenario: ScenarioId) => void;
  selectedCmdId: string;
  onSelectCmdId: (cmdId: string) => void;
}

export function DiagnosticsView({
  lang,
  scenarioId,
  onSelectScenario,
  selectedCmdId,
  onSelectCmdId,
}: DiagnosticsViewProps) {
  const [burstCompleted, setBurstCompleted] = useState<boolean>(false);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [privFilter, setPrivFilter] = useState<'ALL' | 'ADMIN' | 'USER'>('ALL');
  const [copiedCmd, setCopiedCmd] = useState<boolean>(false);

  const report = useMemo(() => buildScenarioReport(scenarioId), [scenarioId]);
  const selectedCmd = useMemo(
    () => ALLOWLISTED_COMMANDS.find((c) => c.id === selectedCmdId) ?? ALLOWLISTED_COMMANDS[0],
    [selectedCmdId]
  );

  const filteredCommands = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return ALLOWLISTED_COMMANDS.filter((cmd) => {
      if (privFilter === 'ADMIN' && !cmd.requiresElevation) return false;
      if (privFilter === 'USER' && cmd.requiresElevation) return false;
      if (!q) return true;
      const desc = (lang === 'fr' ? cmd.descriptionFr : cmd.descriptionEn).toLowerCase();
      return (
        cmd.id.toLowerCase().includes(q) ||
        cmd.cisRef.toLowerCase().includes(q) ||
        desc.includes(q) ||
        cmd.commandLine.toLowerCase().includes(q)
      );
    });
  }, [searchQuery, privFilter, lang]);

  const executionResult = useMemo(() => {
    const res = dispatchSimulatedNativeRequest(scenarioId, {
      action: 'RUN_COMMAND',
      commandId: selectedCmd.id,
    });
    return res.responseBody.payload as {
      commandId: string;
      executedCommand: string;
      exitCode: number;
      durationMs: number;
      detectedAnomalies: string[];
      stdout: string;
      stderr: string;
    };
  }, [scenarioId, selectedCmd]);

  const handleCopyTerminal = async () => {
    if (!navigator.clipboard?.writeText) return;
    const text = `$ ${selectedCmd.commandLine}\n${executionResult.stdout || executionResult.stderr}`;
    try {
      await navigator.clipboard.writeText(text);
      setCopiedCmd(true);
      setTimeout(() => setCopiedCmd(false), 1500);
    } catch {
      // Clipboard API unavailable
    }
  };

  return (
    <div className="space-y-6">
      {/* Header & Burst Action */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4 dark:border-slate-800">
        <div>
          <h1 className="text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100">
            {lang === 'fr'
              ? 'Hub Diagnostic — 20 Commandes OS Autorisées'
              : '20-Command Allowlisted OS Diagnostic Hub'}
          </h1>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            {lang === 'fr'
              ? 'Catalogue strict CMD_01 à CMD_20 exécuté via Virtual Threads Java 25 sans interpolation shell.'
              : 'Strict allowlist (CMD_01 .. CMD_20) executed via Java 25 Virtual Threads with zero shell interpolation.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div className="relative">
            <Search className="pointer-events-none absolute top-2.5 left-2.5 h-3.5 w-3.5 text-slate-400" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={lang === 'fr' ? 'Filtrer CMD_01..20...' : 'Filter CMD_01..20...'}
              aria-label={lang === 'fr' ? 'Filtrer les commandes' : 'Filter commands'}
              className="rounded-lg border border-slate-300 bg-white py-1.5 pr-3 pl-8 text-xs text-slate-900 focus:border-teal-700 focus:outline-none dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
            />
          </div>

          <select
            aria-label="Privilege filter"
            value={privFilter}
            onChange={(e) => setPrivFilter(e.target.value as 'ALL' | 'ADMIN' | 'USER')}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            <option value="ALL">{lang === 'fr' ? 'Tous Privilèges' : 'All Privileges'}</option>
            <option value="ADMIN">ADMIN / ROOT</option>
            <option value="USER">STANDARD USER</option>
          </select>

          <select
            aria-label="Diagnostic target endpoint"
            value={scenarioId}
            onChange={(e) => onSelectScenario(e.target.value as ScenarioId)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            <option value="linux-docker-open">Ubuntu 26.04 LTS (Docker Host)</option>
            <option value="linux-stale-apt-sudo">Debian 13 (SUDO_USER Session)</option>
            <option value="win11-clm-entra">Windows 11 25H2 (WDAC CLM)</option>
            <option value="linux-hardened">Ubuntu 26.04 Hardened</option>
          </select>

          <button
            type="button"
            onClick={() => setBurstCompleted(true)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-teal-700 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-teal-800 whitespace-nowrap shrink-0 dark:bg-teal-600 dark:hover:bg-teal-500"
          >
            <Play className="h-3.5 w-3.5" />
            <span>
              {lang === 'fr' ? 'Exécuter les 20 (Loom)' : 'Run All 20 (Loom Burst)'}
            </span>
          </button>
        </div>
      </div>

      {/* Master-Detail: 20 Commands Table (7 cols) + Output Terminal & Browser Surface (5 cols) */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-12">
        <div className="overflow-hidden rounded-xl border border-slate-200 bg-white lg:col-span-7 dark:border-slate-800 dark:bg-slate-900">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="border-b border-slate-200 bg-slate-50 text-[11px] font-semibold text-slate-500 dark:border-slate-800 dark:bg-slate-950/60 dark:text-slate-400">
              <tr>
                <th className="px-3.5 py-2.5">ID</th>
                <th className="px-3.5 py-2.5">CIS</th>
                <th className="px-3.5 py-2.5">{lang === 'fr' ? 'Inspection' : 'Inspection'}</th>
                <th className="px-3.5 py-2.5 text-center">Privilege</th>
                <th className="px-3.5 py-2.5 text-right">State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
              {filteredCommands.map((cmd) => {
                const active = cmd.id === selectedCmdId;
                const rowExitCode = cmd.requiresElevation && !report.endpoint.elevated ? 5 : 0;
                return (
                  <tr
                    key={cmd.id}
                    onClick={() => onSelectCmdId(cmd.id)}
                    className={`cursor-pointer transition-colors ${
                      active
                        ? 'bg-teal-50/70 font-medium dark:bg-teal-950/40'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                    }`}
                  >
                    <td className="px-3.5 py-2 font-mono font-semibold text-teal-800 dark:text-teal-400">
                      {cmd.id}
                    </td>
                    <td className="px-3.5 py-2 font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {cmd.cisRef}
                    </td>
                    <td className="px-3.5 py-2 text-slate-900 dark:text-slate-100">
                      {lang === 'fr' ? cmd.descriptionFr : cmd.descriptionEn}
                    </td>
                    <td className="px-3.5 py-2 text-center font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {cmd.requiresElevation ? 'ADMIN' : 'USER'}
                    </td>
                    <td
                      className={`px-3.5 py-2 text-right font-mono text-[11px] tabular-nums ${
                        (burstCompleted || active) && rowExitCode !== 0
                          ? 'text-amber-700 dark:text-amber-400'
                          : 'text-emerald-700 dark:text-emerald-400'
                      }`}
                    >
                      {burstCompleted || active
                        ? rowExitCode === 0
                          ? '0 (27ms)'
                          : `EXIT ${rowExitCode} (27ms)`
                        : 'READY'}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <div className="space-y-4 lg:col-span-5">
          {/* Command Execution Output */}
          <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
            <div className="mb-3 flex items-center justify-between">
              <div className="flex items-center gap-2 text-xs">
                <Terminal className="h-4 w-4 text-teal-700 dark:text-teal-400" />
                <span className="font-mono font-bold text-slate-900 dark:text-slate-100">
                  {selectedCmd.id}
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                  ·
                </span>
                <span className="font-mono text-slate-500 dark:text-slate-400">
                  {selectedCmd.cisRef}
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                  ·
                </span>
                <span
                  className={`font-mono font-semibold ${
                    executionResult.exitCode === 0
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : 'text-amber-700 dark:text-amber-400'
                  }`}
                >
                  EXIT {executionResult.exitCode} ({executionResult.durationMs}ms)
                </span>
              </div>

              <button
                type="button"
                onClick={handleCopyTerminal}
                className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 hover:text-teal-800 dark:text-teal-400"
              >
                {copiedCmd ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                <span>{copiedCmd ? 'Copied' : 'Copy'}</span>
              </button>
            </div>

            <div className="rounded-lg border border-slate-200 bg-slate-950 p-3 font-mono text-xs text-slate-100 dark:border-slate-800">
              <div className="text-teal-400">$ {selectedCmd.commandLine}</div>
              <div className="mt-2 whitespace-pre-wrap break-words text-[11px] leading-relaxed text-slate-300">
                {executionResult.stdout || executionResult.stderr}
              </div>
            </div>

            {executionResult.detectedAnomalies.length > 0 && (
              <div className="mt-3 rounded-lg border border-red-200 bg-red-50 px-3 py-2 font-mono text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-300">
                Flagged: {executionResult.detectedAnomalies.join(', ')}
              </div>
            )}
          </div>

          {/* Browser Extension Surface Summary (CMD_20 / R15) */}
          <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
            <div className="mb-2 flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-700 dark:text-slate-300">
                {lang === 'fr'
                  ? 'Surface Extensions Navigateur (CMD_20 / R15)'
                  : 'Browser Extension Surface (CMD_20 / R15)'}
              </span>
              <span className="font-mono text-xs text-slate-500 tabular-nums dark:text-slate-400">
                {report.browserSummary.profilesScanned} profiles ·{' '}
                {report.browserSummary.totalExtensions} extensions
              </span>
            </div>

            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {report.browserSummary.findings.map((ext) => (
                <div key={ext.id} className="flex items-center justify-between py-2.5 text-xs">
                  <div>
                    <div className="font-medium text-slate-900 dark:text-slate-100">{ext.name}</div>
                    <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400">
                      {ext.browser} ({ext.profile}) · v{ext.version}
                    </div>
                  </div>
                  <span
                    className={`font-mono text-xs font-semibold ${
                      ext.sideloaded
                        ? 'text-red-700 dark:text-red-400'
                        : 'text-slate-600 dark:text-slate-400'
                    }`}
                  >
                    {ext.sideloaded ? 'SIDELOADED' : ext.severity}
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
