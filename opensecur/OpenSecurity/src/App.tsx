import { useEffect, useState } from 'react';
import { Moon, Search, Sun } from 'lucide-react';
import { TopBar, type ActiveTab } from './components/TopBar';
import { DesktopGuiSimView } from './components/DesktopGuiSimView';
import { DiagnosticsView } from './components/DiagnosticsView';
import { NativeBridgeView } from './components/NativeBridgeView';
import {
  ReleaseCodebaseView,
  type ReleaseFileRecord,
} from './components/ReleaseCodebaseView';
import { CommandPaletteModal } from './components/CommandPaletteModal';
import { buildZipArchive } from './utils/zipBuilder';
import type { ScenarioId } from './utils/nativeProtocolSim';

interface ReleaseBundlePayload {
  version: string;
  generatedAt: string;
  javaCount: number;
  extensionCount: number;
  files: ReleaseFileRecord[];
}

export default function App() {
  const [activeTab, setActiveTab] = useState<ActiveTab>('audit');
  const [lang, setLang] = useState<'en' | 'fr'>('en');
  const [darkMode, setDarkMode] = useState<boolean>(false);
  const [paletteOpen, setPaletteOpen] = useState<boolean>(false);
  const [scenarioId, setScenarioId] = useState<ScenarioId>('linux-docker-open');
  const [selectedRuleId, setSelectedRuleId] = useState<string>('R03');
  const [selectedCmdId, setSelectedCmdId] = useState<string>('CMD_01');
  const [bundle, setBundle] = useState<ReleaseBundlePayload | null>(null);
  const [bundleError, setBundleError] = useState<string | null>(null);
  const [selectedFilePath, setSelectedFilePath] = useState<string>(
    'ormvaa-cyber-audit-v2.1.0/src/main/java/ma/ormvaa/cyberaudit/Main.java'
  );
  const [downloading, setDownloading] = useState(false);

  useEffect(() => {
    const root = document.documentElement;
    if (darkMode) {
      root.classList.add('dark');
    } else {
      root.classList.remove('dark');
    }
  }, [darkMode]);

  useEffect(() => {
    const handleGlobalKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((prev) => !prev);
      }
    };
    window.addEventListener('keydown', handleGlobalKey);
    return () => window.removeEventListener('keydown', handleGlobalKey);
  }, []);

  useEffect(() => {
    let active = true;
    fetch(`${import.meta.env.BASE_URL}release-files.json`)
      .then((res) => {
        if (!res.ok) {
          throw new Error(`HTTP ${res.status}`);
        }
        return res.json();
      })
      .then((data: ReleaseBundlePayload) => {
        if (active) {
          setBundle(data);
          setBundleError(null);
        }
      })
      .catch((err: unknown) => {
        if (active) {
          setBundleError(
            err instanceof Error ? err.message : 'Unable to load release bundle.'
          );
        }
      });
    return () => {
      active = false;
    };
  }, []);

  const triggerDownload = (filename: string, entries: ReleaseFileRecord[]) => {
    if (entries.length === 0) return;
    setDownloading(true);
    try {
      const zipBytes = buildZipArchive(entries);
      const blob = new Blob([zipBytes.buffer as ArrayBuffer], {
        type: 'application/zip',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } finally {
      setDownloading(false);
    }
  };

  const handleDownloadFullZip = () => {
    if (!bundle) return;
    triggerDownload('auditcraft-v2.1.0-complete.zip', bundle.files);
  };

  const handleDownloadExtensionZip = () => {
    if (!bundle) return;
    const extOnly = bundle.files
      .filter(
        (f) =>
          f.path.startsWith('extension/') &&
          !f.path.endsWith('.test.js') &&
          !f.path.endsWith('.spec.js')
      )
      .map((f) => ({
        ...f,
        path: f.path.replace(/^extension\//, ''),
      }));
    triggerDownload('auditcraft-chrome-mv3-extension-2.1.0.zip', extOnly);
  };

  const toggleLang = () => setLang((prev) => (prev === 'en' ? 'fr' : 'en'));
  const toggleTheme = () => setDarkMode((prev) => !prev);

  return (
    <div
      id="top"
      className="min-h-screen bg-[#F8FAFC] text-[#0F172A] transition-colors dark:bg-[#0B0F19] dark:text-[#F1F5F9]"
    >
      <TopBar
        activeTab={activeTab}
        onSelectTab={setActiveTab}
        onDownloadFullZip={handleDownloadFullZip}
        downloading={downloading}
        lang={lang}
      />

      {/* Workspace Command & Context Bar (below <header>) */}
      <div className="border-b border-slate-200/80 bg-slate-50/70 dark:border-slate-800/80 dark:bg-slate-900/50">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-5 py-2.5 sm:px-8">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <span className="font-semibold text-slate-800 dark:text-slate-200">
              AuditCraft Desktop Workbench
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono">v2.1.0</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-teal-700 dark:text-teal-400">auditcraft.dev</span>
            <span aria-hidden="true">·</span>
            <span>CIS Controls v8 &amp; DGSSI</span>
          </div>

          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => setPaletteOpen(true)}
              aria-label={
                lang === 'fr' ? 'Ouvrir la palette de commandes' : 'Open command palette'
              }
              className="inline-flex items-center gap-2 rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-xs font-medium text-slate-600 transition-colors hover:border-slate-300 hover:text-slate-900 whitespace-nowrap shrink-0 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-300 dark:hover:border-slate-700 dark:hover:text-slate-100"
            >
              <Search className="h-3.5 w-3.5 text-slate-400" />
              <span>{lang === 'fr' ? 'Accès rapide...' : 'Quick Jump...'}</span>
              <kbd className="ml-2 font-mono text-[11px] text-slate-400">⌘K</kbd>
            </button>

            <button
              type="button"
              onClick={toggleTheme}
              aria-label={
                darkMode
                  ? lang === 'fr'
                    ? 'Activer le mode clair'
                    : 'Switch to light mode'
                  : lang === 'fr'
                    ? 'Activer le mode sombre'
                    : 'Switch to dark mode'
              }
              className="inline-flex items-center gap-1.5 rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 transition-colors hover:bg-slate-100 whitespace-nowrap shrink-0 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              {darkMode ? <Sun className="h-3.5 w-3.5" /> : <Moon className="h-3.5 w-3.5" />}
              <span>{darkMode ? 'Light' : 'Dark'}</span>
            </button>

            <button
              type="button"
              onClick={toggleLang}
              aria-label={lang === 'fr' ? 'Basculer en Anglais' : 'Switch to French'}
              className="rounded-lg border border-slate-200 bg-white px-2.5 py-1.5 font-mono text-xs font-semibold text-slate-700 transition-colors hover:bg-slate-100 whitespace-nowrap shrink-0 dark:border-slate-800 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
            >
              {lang.toUpperCase()}
            </button>
          </div>
        </div>
      </div>

      <main className="mx-auto max-w-[1440px] px-5 py-6 sm:px-8">
        {activeTab === 'audit' && (
          <DesktopGuiSimView
            lang={lang}
            scenarioId={scenarioId}
            onSelectScenario={setScenarioId}
            selectedRuleId={selectedRuleId}
            onSelectRuleId={setSelectedRuleId}
          />
        )}

        {activeTab === 'diagnostics' && (
          <DiagnosticsView
            lang={lang}
            scenarioId={scenarioId}
            onSelectScenario={setScenarioId}
            selectedCmdId={selectedCmdId}
            onSelectCmdId={setSelectedCmdId}
          />
        )}

        {activeTab === 'bridge' && (
          <NativeBridgeView
            lang={lang}
            scenarioId={scenarioId}
            onSelectScenario={setScenarioId}
          />
        )}

        {activeTab === 'release' && (
          <div className="space-y-4">
            {bundleError && (
              <div
                role="alert"
                className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-xs text-red-800 dark:border-red-900/60 dark:bg-red-950/40 dark:text-red-200"
              >
                {lang === 'fr'
                  ? `Impossible de charger l'archive de code source (${bundleError}).`
                  : `Unable to load release bundle (${bundleError}).`}
              </div>
            )}
            <ReleaseCodebaseView
              lang={lang}
              files={bundle?.files ?? []}
              selectedPath={selectedFilePath}
              onSelectPath={setSelectedFilePath}
              onDownloadFullZip={handleDownloadFullZip}
              onDownloadExtensionZip={handleDownloadExtensionZip}
              downloading={downloading}
            />
          </div>
        )}
      </main>

      <CommandPaletteModal
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        lang={lang}
        scenarioId={scenarioId}
        onSelectScenario={setScenarioId}
        onNavigateTab={setActiveTab}
        onSelectRule={setSelectedRuleId}
        onSelectCommand={setSelectedCmdId}
        onToggleTheme={toggleTheme}
        onToggleLang={toggleLang}
        darkMode={darkMode}
      />
    </div>
  );
}
