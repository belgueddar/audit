import { Download } from 'lucide-react';

export type ActiveTab = 'audit' | 'diagnostics' | 'bridge' | 'release';

interface TopBarProps {
  activeTab: ActiveTab;
  onSelectTab: (tab: ActiveTab) => void;
  onDownloadFullZip: () => void;
  downloading: boolean;
  lang: 'en' | 'fr';
}

export function TopBar({
  activeTab,
  onSelectTab,
  onDownloadFullZip,
  downloading,
  lang,
}: TopBarProps) {
  const navItems: Array<{ id: ActiveTab; labelEn: string; labelFr: string }> = [
    { id: 'audit', labelEn: 'Audit Posture', labelFr: 'Posture Audit' },
    { id: 'diagnostics', labelEn: 'Command Hub', labelFr: 'Hub Commandes' },
    { id: 'bridge', labelEn: 'Native Bridge', labelFr: 'Pont Natif' },
    { id: 'release', labelEn: 'Source & Builds', labelFr: 'Sources & ZIP' },
  ];

  return (
    <header className="sticky top-0 z-30 border-b border-slate-200 bg-white/95 backdrop-blur-md dark:border-slate-800 dark:bg-slate-950/95">
      <div className="mx-auto flex h-14 max-w-[1440px] items-center justify-between gap-8 px-5 sm:px-8">
        {/* Zone 1: Single text element wordmark */}
        <a
          href="#top"
          onClick={(e) => {
            e.preventDefault();
            onSelectTab('audit');
          }}
          className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap shrink-0 dark:text-slate-100"
        >
          AuditCraft
        </a>

        {/* Zone 2: 4 concise single-line text navigation links */}
        <nav
          aria-label="Workspace navigation"
          className="flex h-full items-center gap-6 overflow-x-auto text-sm font-medium text-slate-600 dark:text-slate-400"
        >
          {navItems.map((item) => {
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => onSelectTab(item.id)}
                className={`relative flex h-full items-center whitespace-nowrap shrink-0 transition-colors focus-visible:outline-none ${
                  active
                    ? 'font-semibold text-teal-700 dark:text-teal-400'
                    : 'hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {lang === 'fr' ? item.labelFr : item.labelEn}
                {active && (
                  <span className="absolute right-0 bottom-0 left-0 h-0.5 bg-teal-700 dark:bg-teal-400" />
                )}
              </button>
            );
          })}
        </nav>

        {/* Zone 3: 1 primary action */}
        <div className="flex items-center shrink-0">
          <button
            type="button"
            onClick={onDownloadFullZip}
            disabled={downloading}
            className="inline-flex items-center gap-2 rounded-lg bg-teal-700 px-4 py-2 text-xs font-semibold text-white transition-colors hover:bg-teal-800 focus-visible:ring-2 focus-visible:ring-teal-500 focus-visible:outline-none disabled:opacity-60 whitespace-nowrap shrink-0 dark:bg-teal-600 dark:hover:bg-teal-500"
          >
            <Download className="h-3.5 w-3.5" />
            <span>
              {downloading
                ? lang === 'fr'
                  ? 'Préparation...'
                  : 'Packing ZIP...'
                : lang === 'fr'
                  ? 'Télécharger Release ZIP'
                  : 'Download Release ZIP'}
            </span>
          </button>
        </div>
      </div>
    </header>
  );
}
