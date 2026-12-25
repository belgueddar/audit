import { useEffect, useMemo, useRef, useState } from 'react';
import { CornerDownLeft, Search, X } from 'lucide-react';
import {
  ALLOWLISTED_COMMANDS,
  buildScenarioReport,
  type ScenarioId,
} from '../utils/nativeProtocolSim';
import type { ActiveTab } from './TopBar';

interface CommandPaletteModalProps {
  open: boolean;
  onClose: () => void;
  lang: 'en' | 'fr';
  scenarioId: ScenarioId;
  onSelectScenario: (scenario: ScenarioId) => void;
  onNavigateTab: (tab: ActiveTab) => void;
  onSelectRule: (ruleId: string) => void;
  onSelectCommand: (cmdId: string) => void;
  onToggleTheme: () => void;
  onToggleLang: () => void;
  darkMode: boolean;
}

interface PaletteActionItem {
  id: string;
  group: string;
  title: string;
  subtitle: string;
  meta: string;
  run: () => void;
}

export function CommandPaletteModal({
  open,
  onClose,
  lang,
  scenarioId,
  onSelectScenario,
  onNavigateTab,
  onSelectRule,
  onSelectCommand,
  onToggleTheme,
  onToggleLang,
  darkMode,
}: CommandPaletteModalProps) {
  const [query, setQuery] = useState('');
  const [activeIndex, setActiveIndex] = useState(0);
  const listRef = useRef<HTMLDivElement | null>(null);
  const inputRef = useRef<HTMLInputElement | null>(null);

  const report = useMemo(() => buildScenarioReport(scenarioId), [scenarioId]);

  const items: PaletteActionItem[] = useMemo(() => {
    const list: PaletteActionItem[] = [
      {
        id: 'act-theme',
        group: lang === 'fr' ? 'Préférences Bureau' : 'Desktop Preferences',
        title:
          lang === 'fr'
            ? darkMode
              ? 'Passer au thème Clair (Daylight SOC)'
              : 'Passer au thème Sombre (Midnight SOC)'
            : darkMode
              ? 'Switch to Daylight Light Theme'
              : 'Switch to Midnight Dark Theme',
        subtitle: lang === 'fr' ? 'Apparence de surface' : 'Workspace appearance',
        meta: darkMode ? 'LIGHT' : 'DARK',
        run: () => {
          onToggleTheme();
          onClose();
        },
      },
      {
        id: 'act-lang',
        group: lang === 'fr' ? 'Préférences Bureau' : 'Desktop Preferences',
        title:
          lang === 'fr'
            ? 'Basculer la langue en Anglais (EN)'
            : 'Switch interface language to French (FR)',
        subtitle: 'I18n ResourceBundle & MV3 Locale',
        meta: lang === 'fr' ? 'EN' : 'FR',
        run: () => {
          onToggleLang();
          onClose();
        },
      },
      {
        id: 'nav-audit',
        group: lang === 'fr' ? 'Navigation' : 'Workspace Views',
        title: lang === 'fr' ? 'Ouvrir Posture Audit (15 Règles)' : 'Open Audit Posture (15-Rule Matrix)',
        subtitle: 'CIS Controls v8 & DGSSI Directive',
        meta: 'VIEW',
        run: () => {
          onNavigateTab('audit');
          onClose();
        },
      },
      {
        id: 'nav-diagnostics',
        group: lang === 'fr' ? 'Navigation' : 'Workspace Views',
        title: lang === 'fr' ? 'Ouvrir Hub 20 Commandes OS' : 'Open 20-Command OS Diagnostic Hub',
        subtitle: 'Java 25 Virtual Threads (Project Loom)',
        meta: 'VIEW',
        run: () => {
          onNavigateTab('diagnostics');
          onClose();
        },
      },
      {
        id: 'nav-bridge',
        group: lang === 'fr' ? 'Navigation' : 'Workspace Views',
        title: lang === 'fr' ? 'Ouvrir Pont Native Messaging MV3' : 'Open Chrome MV3 Native Messaging Bridge',
        subtitle: '4-Byte Little-Endian Frame Inspector',
        meta: 'VIEW',
        run: () => {
          onNavigateTab('bridge');
          onClose();
        },
      },
      {
        id: 'nav-release',
        group: lang === 'fr' ? 'Navigation' : 'Workspace Views',
        title: lang === 'fr' ? 'Explorer Code Source & Archives ZIP' : 'Browse Source Code & Release ZIPs',
        subtitle: 'Java 25 + Chrome MV3 Extension',
        meta: 'VIEW',
        run: () => {
          onNavigateTab('release');
          onClose();
        },
      },
      {
        id: 'ep-docker',
        group: lang === 'fr' ? 'Cibles Poste' : 'Endpoint Targets',
        title: 'ws-dev-docker-04.ormvaa.ma · Ubuntu 26.04 LTS',
        subtitle: 'Docker Host (INPUT ACCEPT vs DOCKER chains)',
        meta: 'LINUX',
        run: () => {
          onSelectScenario('linux-docker-open');
          onNavigateTab('audit');
          onClose();
        },
      },
      {
        id: 'ep-debian',
        group: lang === 'fr' ? 'Cibles Poste' : 'Endpoint Targets',
        title: 'station-sig-09.ormvaa.ma · Debian 13 (Trixie)',
        subtitle: 'SUDO_USER Desktop Session + Stale APT Cache',
        meta: 'LINUX',
        run: () => {
          onSelectScenario('linux-stale-apt-sudo');
          onNavigateTab('audit');
          onClose();
        },
      },
      {
        id: 'ep-win11',
        group: lang === 'fr' ? 'Cibles Poste' : 'Endpoint Targets',
        title: 'ORMVAA-ENTRA-114 · Windows 11 Enterprise 25H2',
        subtitle: 'WDAC Constrained Language Mode + Entra ID',
        meta: 'WINDOWS',
        run: () => {
          onSelectScenario('win11-clm-entra');
          onNavigateTab('audit');
          onClose();
        },
      },
      {
        id: 'ep-hardened',
        group: lang === 'fr' ? 'Cibles Poste' : 'Endpoint Targets',
        title: 'sec-bastion-01.ormvaa.ma · Ubuntu 26.04 Hardened',
        subtitle: 'Zero-Trust CIS v8 / DGSSI Compliant Baseline',
        meta: 'LINUX',
        run: () => {
          onSelectScenario('linux-hardened');
          onNavigateTab('audit');
          onClose();
        },
      },
    ];

    for (const ev of report.evaluations) {
      list.push({
        id: `rule-${ev.id}`,
        group: lang === 'fr' ? 'Règles Audit (R01–R15)' : 'Audit Controls (R01–R15)',
        title: `${ev.id} · ${lang === 'fr' ? ev.titleFr : ev.titleEn}`,
        subtitle: `${ev.cisRef} · ${lang === 'fr' ? ev.messageFr : ev.messageEn}`,
        meta: ev.status,
        run: () => {
          onSelectRule(ev.id);
          onNavigateTab('audit');
          onClose();
        },
      });
    }

    for (const cmd of ALLOWLISTED_COMMANDS) {
      list.push({
        id: `cmd-${cmd.id}`,
        group: lang === 'fr' ? 'Commandes OS (CMD_01–CMD_20)' : 'OS Commands (CMD_01–CMD_20)',
        title: `${cmd.id} · ${lang === 'fr' ? cmd.descriptionFr : cmd.descriptionEn}`,
        subtitle: `$ ${cmd.commandLine}`,
        meta: cmd.cisRef,
        run: () => {
          onSelectCommand(cmd.id);
          onNavigateTab('diagnostics');
          onClose();
        },
      });
    }

    return list;
  }, [
    lang,
    darkMode,
    report.evaluations,
    onToggleTheme,
    onToggleLang,
    onNavigateTab,
    onSelectScenario,
    onSelectRule,
    onSelectCommand,
    onClose,
  ]);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return items.slice(0, 14);
    return items.filter(
      (item) =>
        item.title.toLowerCase().includes(q) ||
        item.subtitle.toLowerCase().includes(q) ||
        item.group.toLowerCase().includes(q) ||
        item.meta.toLowerCase().includes(q)
    );
  }, [items, query]);

  useEffect(() => {
    setActiveIndex(0);
  }, [query, open]);

  useEffect(() => {
    if (!open) return;
    const activeEl = listRef.current?.querySelector<HTMLElement>(
      `[data-palette-idx="${activeIndex}"]`
    );
    activeEl?.scrollIntoView({ block: 'nearest' });
  }, [activeIndex, open]);

  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        e.preventDefault();
        onClose();
      } else if (e.key === 'Tab') {
        e.preventDefault();
        inputRef.current?.focus();
      } else if (e.key === 'ArrowDown') {
        e.preventDefault();
        setActiveIndex((prev) => (filtered.length === 0 ? 0 : (prev + 1) % filtered.length));
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        setActiveIndex((prev) =>
          filtered.length === 0 ? 0 : (prev - 1 + filtered.length) % filtered.length
        );
      } else if (e.key === 'Enter' && filtered[activeIndex]) {
        e.preventDefault();
        filtered[activeIndex].run();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, filtered, activeIndex, onClose]);

  if (!open) return null;

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={lang === 'fr' ? 'Palette de commandes' : 'Command palette'}
      className="fixed inset-0 z-50 flex items-start justify-center bg-slate-950/60 px-4 pt-20 backdrop-blur-xs"
      onClick={onClose}
    >
      <div
        className="w-full max-w-2xl overflow-hidden rounded-xl border border-slate-200 bg-white shadow-2xl dark:border-slate-800 dark:bg-slate-900"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-3 border-b border-slate-200 px-4 py-3.5 dark:border-slate-800">
          <Search className="h-4 w-4 shrink-0 text-slate-400" />
          <input
            ref={inputRef}
            type="text"
            autoFocus
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder={
              lang === 'fr'
                ? 'Rechercher une règle (R03), commande (CMD_15), hôte ou action...'
                : 'Jump to rule (R03), command (CMD_15), endpoint, or workspace action...'
            }
            aria-label={lang === 'fr' ? 'Rechercher une commande' : 'Search command palette'}
            className="w-full bg-transparent text-sm text-slate-900 placeholder:text-slate-400 focus:outline-none dark:text-slate-100"
          />
          <button
            type="button"
            onClick={onClose}
            aria-label={lang === 'fr' ? 'Fermer la palette' : 'Close command palette'}
            className="rounded p-1 text-slate-400 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div
          ref={listRef}
          className="max-h-[420px] divide-y divide-slate-100 overflow-y-auto dark:divide-slate-800/70"
        >
          {filtered.length === 0 ? (
            <div className="px-4 py-10 text-center text-xs text-slate-500 dark:text-slate-400">
              {lang === 'fr'
                ? 'Aucun résultat correspondant à votre recherche.'
                : 'No matching rules, commands, or actions found.'}
            </div>
          ) : (
            filtered.map((item, idx) => {
              const active = idx === activeIndex;
              return (
                <button
                  key={item.id}
                  type="button"
                  data-palette-idx={idx}
                  onMouseEnter={() => setActiveIndex(idx)}
                  onClick={item.run}
                  className={`flex w-full items-center justify-between gap-4 px-4 py-3 text-left transition-colors ${
                    active
                      ? 'bg-teal-50/80 dark:bg-teal-950/50'
                      : 'hover:bg-slate-50 dark:hover:bg-slate-800/50'
                  }`}
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <span>{item.group}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono font-semibold text-teal-700 dark:text-teal-400">
                        {item.meta}
                      </span>
                    </div>
                    <div className="mt-0.5 truncate text-sm font-semibold text-slate-900 dark:text-slate-100">
                      {item.title}
                    </div>
                    <div className="truncate font-mono text-xs text-slate-500 dark:text-slate-400">
                      {item.subtitle}
                    </div>
                  </div>
                  <CornerDownLeft
                    className={`h-4 w-4 shrink-0 ${
                      active ? 'text-teal-700 dark:text-teal-400' : 'text-slate-300 dark:text-slate-600'
                    }`}
                  />
                </button>
              );
            })
          )}
        </div>

        <div className="flex items-center justify-between border-t border-slate-200 bg-slate-50 px-4 py-2.5 text-xs text-slate-500 dark:border-slate-800 dark:bg-slate-950 dark:text-slate-400">
          <span>
            {lang === 'fr'
              ? 'Utilisez ↑↓ pour naviguer · Entrée pour exécuter · Échap pour fermer'
              : 'Use ↑↓ arrows to navigate · Enter to execute · Esc to dismiss'}
          </span>
          <span className="font-mono tabular-nums">{filtered.length} items</span>
        </div>
      </div>
    </div>
  );
}
