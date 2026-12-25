import { useMemo, useState } from 'react';
import { Check, Copy, Play, RefreshCw } from 'lucide-react';
import {
  ALLOWLISTED_COMMANDS,
  buildScenarioReport,
  dispatchSimulatedNativeRequest,
  type ScenarioId,
} from '../utils/nativeProtocolSim';

interface NativeBridgeViewProps {
  lang: 'en' | 'fr';
  scenarioId: ScenarioId;
  onSelectScenario: (scenario: ScenarioId) => void;
}

type NativeActionType =
  | 'PING'
  | 'RUN_AUDIT'
  | 'RUN_BROWSER_AUDIT'
  | 'GET_HARDWARE_FINGERPRINT'
  | 'LIST_COMMANDS'
  | 'RUN_COMMAND';

const ACTIONS: Array<{
  id: NativeActionType;
  labelEn: string;
  labelFr: string;
  descEn: string;
  descFr: string;
}> = [
  {
    id: 'PING',
    labelEn: 'PING Host Handshake',
    labelFr: 'Handshake Hôte PING',
    descEn: 'Verify Java 25 NativeMessagingHost version, OS platform, and privilege token.',
    descFr: 'Vérifier la version Java 25 NativeMessagingHost, la plateforme OS et le privilège.',
  },
  {
    id: 'RUN_AUDIT',
    labelEn: 'RUN_AUDIT (15-Rule Matrix)',
    labelFr: 'RUN_AUDIT (Matrice 15 Règles)',
    descEn: 'Execute all 15 CIS/DGSSI rules in parallel via Virtual Threads and return JSON report.',
    descFr: 'Exécuter les 15 règles CIS/DGSSI en parallèle via Virtual Threads.',
  },
  {
    id: 'RUN_BROWSER_AUDIT',
    labelEn: 'RUN_BROWSER_AUDIT (MV3 Surface)',
    labelFr: 'RUN_BROWSER_AUDIT (Surface MV3)',
    descEn: 'Scan Chrome, Edge, Brave, and Firefox profile directories for sideloaded extensions.',
    descFr: 'Scanner les profils Chrome, Edge, Brave et Firefox pour détecter les extensions non signées.',
  },
  {
    id: 'GET_HARDWARE_FINGERPRINT',
    labelEn: 'GET_HARDWARE_FINGERPRINT',
    labelFr: 'GET_HARDWARE_FINGERPRINT',
    descEn: 'Query OSHI FFM hardware telemetry and compute SHA-256 SMBIOS endpoint seal.',
    descFr: 'Interroger la télémétrie OSHI FFM et calculer le sceau matériel SHA-256.',
  },
  {
    id: 'LIST_COMMANDS',
    labelEn: 'LIST_COMMANDS (Allowlist)',
    labelFr: 'LIST_COMMANDS (Catalogue)',
    descEn: 'Retrieve the immutable 20-command OS diagnostic allowlist metadata.',
    descFr: 'Récupérer le catalogue immuable des 20 commandes OS autorisées.',
  },
  {
    id: 'RUN_COMMAND',
    labelEn: 'RUN_COMMAND (Single Probe)',
    labelFr: 'RUN_COMMAND (Sonde Unique)',
    descEn: 'Dispatch an allowlisted command ID (CMD_01..CMD_20) over native stdio.',
    descFr: 'Exécuter une commande autorisée (CMD_01..CMD_20) via le canal natif stdio.',
  },
];

export function NativeBridgeView({
  lang,
  scenarioId,
  onSelectScenario,
}: NativeBridgeViewProps) {
  const [selectedAction, setSelectedAction] = useState<NativeActionType>('RUN_AUDIT');
  const [selectedCmdId, setSelectedCmdId] = useState<string>('CMD_07');
  const [copiedResponse, setCopiedResponse] = useState(false);
  const [dispatchCount, setDispatchCount] = useState(1);

  const report = useMemo(() => buildScenarioReport(scenarioId), [scenarioId]);

  const exchange = useMemo(() => {
    const req =
      selectedAction === 'RUN_COMMAND'
        ? { action: selectedAction, commandId: selectedCmdId }
        : { action: selectedAction };
    return dispatchSimulatedNativeRequest(scenarioId, req);
  }, [scenarioId, selectedAction, selectedCmdId]);

  const handleCopyJson = async () => {
    if (!navigator.clipboard?.writeText) return;
    try {
      await navigator.clipboard.writeText(JSON.stringify(exchange.responseBody, null, 2));
      setCopiedResponse(true);
      setTimeout(() => setCopiedResponse(false), 1500);
    } catch {
      // Clipboard API unavailable
    }
  };

  return (
    <div className="space-y-6">
      {/* Header & Target Controls */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4 dark:border-slate-800">
        <div>
          <h1 className="text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100">
            {lang === 'fr'
              ? 'Pont Chrome MV3 Native Messaging & Sidepanel'
              : 'Chrome MV3 Native Messaging Bridge & Sidepanel'}
          </h1>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            {lang === 'fr'
              ? 'Protocole binaire Little-Endian 32 bits (1 Mio max) entre le Service Worker Chrome MV3 et Java 25.'
              : '32-bit Little-Endian length-prefixed stdio protocol (1 MiB cap) between Chrome MV3 Service Worker and Java 25.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
            aria-label={lang === 'fr' ? 'Cible du pont natif' : 'Native bridge target endpoint'}
            value={scenarioId}
            onChange={(e) => onSelectScenario(e.target.value as ScenarioId)}
            className="rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs font-medium text-slate-900 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-100"
          >
            <option value="linux-docker-open">ws-dev-docker-04.ormvaa.ma · Ubuntu 26.04 LTS</option>
            <option value="linux-stale-apt-sudo">station-sig-09.ormvaa.ma · Debian 13</option>
            <option value="win11-clm-entra">ORMVAA-ENTRA-114 · Windows 11 25H2</option>
            <option value="linux-hardened">sec-bastion-01.ormvaa.ma · Ubuntu 26.04 Hardened</option>
          </select>

          <button
            type="button"
            onClick={() => setDispatchCount((c) => c + 1)}
            className="inline-flex items-center gap-1.5 rounded-lg bg-teal-700 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-teal-800 whitespace-nowrap shrink-0 dark:bg-teal-600 dark:hover:bg-teal-500"
          >
            <Play className="h-3.5 w-3.5" />
            <span>{lang === 'fr' ? 'Émettre Trame' : 'Dispatch Frame'}</span>
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* Left Column: Protocol Action Selector & Chrome MV3 Sidepanel Live Mirror */}
        <div className="space-y-5 lg:col-span-5">
          <div className="overflow-hidden rounded-xl border border-slate-200 bg-white dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between border-b border-slate-100 px-4 py-3 dark:border-slate-800">
              <span className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                {lang === 'fr' ? 'Actions Native Host' : 'Native Host RPC Actions'}
              </span>
              <span className="font-mono text-xs text-slate-500 dark:text-slate-400">
                ma.ormvaa.cyberaudit.host
              </span>
            </div>

            <div className="divide-y divide-slate-100 dark:divide-slate-800">
              {ACTIONS.map((act) => {
                const active = selectedAction === act.id;
                return (
                  <button
                    key={act.id}
                    type="button"
                    onClick={() => {
                      setSelectedAction(act.id);
                      setDispatchCount((c) => c + 1);
                    }}
                    className={`w-full px-4 py-3 text-left transition-colors ${
                      active
                        ? 'bg-teal-50/60 dark:bg-teal-950/40'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-bold text-slate-900 dark:text-slate-100">
                        {lang === 'fr' ? act.labelFr : act.labelEn}
                      </span>
                      <span className="font-mono text-[11px] text-teal-700 dark:text-teal-400">
                        {act.id}
                      </span>
                    </div>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                      {lang === 'fr' ? act.descFr : act.descEn}
                    </p>
                  </button>
                );
              })}
            </div>

            {selectedAction === 'RUN_COMMAND' && (
              <div className="border-t border-slate-100 p-4 dark:border-slate-800">
                <label className="block text-xs font-medium text-slate-600 dark:text-slate-400">
                  {lang === 'fr' ? 'ID Commande Autorisée' : 'Allowlisted Command ID'}
                  <select
                    value={selectedCmdId}
                    onChange={(e) => setSelectedCmdId(e.target.value)}
                    className="mt-1.5 w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 dark:border-slate-700 dark:bg-slate-950 dark:text-slate-100"
                  >
                    {ALLOWLISTED_COMMANDS.map((c) => (
                      <option key={c.id} value={c.id}>
                        {c.id} · {c.cisRef} · {lang === 'fr' ? c.descriptionFr : c.descriptionEn}
                      </option>
                    ))}
                  </select>
                </label>
              </div>
            )}
          </div>

          {/* Chrome MV3 Sidepanel Companion Preview */}
          <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex items-center justify-between border-b border-slate-100 pb-3 dark:border-slate-800">
              <div>
                <h2 className="text-xs font-semibold text-slate-900 dark:text-slate-100">
                  {lang === 'fr'
                    ? 'Aperçu Sidepanel Chrome MV3'
                    : 'Chrome MV3 Sidepanel Companion State'}
                </h2>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  extension/sidepanel/sidepanel.html · chrome.runtime.connectNative
                </p>
              </div>
              <span className="font-mono text-xs font-semibold text-emerald-700 dark:text-emerald-400">
                CONNECTED
              </span>
            </div>

            <div className="mt-3 flex items-baseline justify-between border-b border-slate-100 pb-3 dark:border-slate-800">
              <div>
                <div className="text-xs text-slate-500 dark:text-slate-400">
                  {report.endpoint.hostname}
                </div>
                <div className="mt-0.5 font-mono text-2xl font-bold text-slate-900 tabular-nums dark:text-slate-100">
                  {report.globalScore} / 100
                </div>
              </div>
              <div className="text-right font-mono text-xs text-slate-600 dark:text-slate-400">
                <div>{report.riskLevel}</div>
                <div className="mt-0.5">
                  {report.browserSummary.profilesScanned} profiles ·{' '}
                  {report.browserSummary.totalExtensions} ext
                </div>
              </div>
            </div>

            <div className="mt-3 space-y-2">
              {report.browserSummary.findings.map((ext) => (
                <div
                  key={ext.id}
                  className="flex items-center justify-between text-xs text-slate-700 dark:text-slate-300"
                >
                  <div className="min-w-0">
                    <div className="truncate font-medium text-slate-900 dark:text-slate-100">
                      {ext.name}
                    </div>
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

        {/* Right Column: Wire Frame Inspector (Request & Response) */}
        <div className="space-y-5 lg:col-span-7">
          {/* Outbound Request Frame */}
          <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2 text-xs">
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  {lang === 'fr' ? 'Trame Sortante (Chrome -> Java)' : 'Outbound Frame (Chrome -> Java)'}
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                  ·
                </span>
                <span className="font-mono text-slate-500 tabular-nums dark:text-slate-400">
                  {exchange.reqPacket.payloadLengthBytes} bytes
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                  ·
                </span>
                <span className="font-mono text-teal-700 dark:text-teal-400">
                  LE Header [{exchange.reqPacket.headerBytesHex}]
                </span>
              </div>
              <span className="font-mono text-xs text-slate-400 tabular-nums">
                Seq #{dispatchCount}
              </span>
            </div>

            <div className="mt-3 rounded-lg border border-slate-200 bg-slate-950 p-3 font-mono text-xs text-slate-200 dark:border-slate-800">
              <div className="text-[11px] text-teal-400">{exchange.reqPacket.hexPreview}</div>
              <pre className="mt-2 overflow-x-auto text-xs text-slate-100">
                {JSON.stringify(exchange.reqPacket.jsonBody, null, 2)}
              </pre>
            </div>
          </div>

          {/* Inbound Response Frame */}
          <div className="rounded-xl border border-slate-200 bg-white p-4 dark:border-slate-800 dark:bg-slate-900">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-100 pb-3 dark:border-slate-800">
              <div className="flex items-center gap-2 text-xs">
                <span className="font-semibold text-slate-900 dark:text-slate-100">
                  {lang === 'fr' ? 'Trame Entrante (Java -> Chrome)' : 'Inbound Frame (Java -> Chrome)'}
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                  ·
                </span>
                <span className="font-mono text-slate-500 tabular-nums dark:text-slate-400">
                  {exchange.resPacket.payloadLengthBytes} bytes
                </span>
                <span aria-hidden="true" className="text-slate-300 dark:text-slate-700">
                  ·
                </span>
                <span className="font-mono text-teal-700 dark:text-teal-400">
                  LE Header [{exchange.resPacket.headerBytesHex}]
                </span>
              </div>

              <div className="flex items-center gap-3">
                <button
                  type="button"
                  onClick={() => setDispatchCount((c) => c + 1)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100"
                >
                  <RefreshCw className="h-3 w-3" />
                  <span>{lang === 'fr' ? 'Actualiser' : 'Re-send'}</span>
                </button>
                <button
                  type="button"
                  onClick={handleCopyJson}
                  className="inline-flex items-center gap-1 text-xs font-medium text-teal-700 hover:text-teal-800 dark:text-teal-400"
                >
                  {copiedResponse ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                  <span>{copiedResponse ? 'Copied' : 'Copy JSON'}</span>
                </button>
              </div>
            </div>

            <div className="mt-3 rounded-lg border border-slate-200 bg-slate-950 p-3 font-mono text-xs text-slate-200 dark:border-slate-800">
              <div className="text-[11px] text-emerald-400">{exchange.resPacket.hexPreview}</div>
              <pre className="mt-2 max-h-[360px] overflow-auto text-xs leading-relaxed text-slate-100">
                {JSON.stringify(exchange.responseBody, null, 2)}
              </pre>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
