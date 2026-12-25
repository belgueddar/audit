import { useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode2, FolderOpen, Search } from 'lucide-react';

export interface ReleaseFileRecord {
  path: string;
  encoding: 'utf8' | 'base64';
  size: number;
  content: string;
}

interface ReleaseCodebaseViewProps {
  lang: 'en' | 'fr';
  files: ReleaseFileRecord[];
  selectedPath: string;
  onSelectPath: (path: string) => void;
  onDownloadFullZip: () => void;
  onDownloadExtensionZip: () => void;
  downloading: boolean;
}

type ScopeFilter = 'all' | 'java' | 'extension';

export function ReleaseCodebaseView({
  lang,
  files,
  selectedPath,
  onSelectPath,
  onDownloadFullZip,
  onDownloadExtensionZip,
  downloading,
}: ReleaseCodebaseViewProps) {
  const [scope, setScope] = useState<ScopeFilter>('all');
  const [query, setQuery] = useState('');
  const [copiedPath, setCopiedPath] = useState(false);

  const filteredFiles = useMemo(() => {
    const q = query.trim().toLowerCase();
    return files.filter((f) => {
      if (scope === 'java' && !f.path.startsWith('ormvaa-cyber-audit-v2.1.0/')) return false;
      if (scope === 'extension' && !f.path.startsWith('extension/')) return false;
      if (!q) return true;
      return f.path.toLowerCase().includes(q);
    });
  }, [files, scope, query]);

  const activeFile = useMemo(
    () =>
      files.find((f) => f.path === selectedPath) ??
      filteredFiles[0] ??
      files[0],
    [files, filteredFiles, selectedPath]
  );

  const handleCopyContent = async () => {
    if (!activeFile || activeFile.encoding !== 'utf8' || !navigator.clipboard?.writeText) return;
    try {
      await navigator.clipboard.writeText(activeFile.content);
      setCopiedPath(true);
      setTimeout(() => setCopiedPath(false), 1500);
    } catch {
      // Clipboard API unavailable in restricted/non-focused frames
    }
  };

  return (
    <div className="space-y-6">
      {/* Header & Download Actions */}
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-200 pb-4 dark:border-slate-800">
        <div>
          <h1 className="text-lg font-bold tracking-tight text-slate-900 dark:text-slate-100">
            {lang === 'fr'
              ? 'Code Source AuditCraft v2.1.0 & Extension Chrome MV3'
              : 'AuditCraft v2.1.0 Source Code & Chrome MV3 Extension'}
          </h1>
          <p className="mt-0.5 text-xs text-slate-500 dark:text-slate-400">
            {lang === 'fr'
              ? 'Parcourez les fichiers sources et téléchargez les archives ZIP prêtes à compiler.'
              : 'Browse the project files and download ready-to-build ZIP archives.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            onClick={onDownloadExtensionZip}
            disabled={downloading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-xs font-semibold text-slate-800 transition-colors hover:bg-slate-50 disabled:opacity-60 whitespace-nowrap shrink-0 dark:border-slate-700 dark:bg-slate-900 dark:text-slate-200 dark:hover:bg-slate-800"
          >
            <Download className="h-3.5 w-3.5" />
            <span>Chrome MV3 Extension ZIP</span>
          </button>
          <button
            type="button"
            onClick={onDownloadFullZip}
            disabled={downloading}
            className="inline-flex items-center gap-1.5 rounded-lg bg-teal-700 px-3.5 py-2 text-xs font-semibold text-white transition-colors hover:bg-teal-800 disabled:opacity-60 whitespace-nowrap shrink-0 dark:bg-teal-600 dark:hover:bg-teal-500"
          >
            <Download className="h-3.5 w-3.5" />
            <span>AuditCraft Full ZIP</span>
          </button>
        </div>
      </div>

      {/* File Tree + Code Viewer */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-12">
        {/* File Tree */}
        <div className="flex flex-col overflow-hidden rounded-xl border border-slate-200 bg-white lg:col-span-4 dark:border-slate-800 dark:bg-slate-900">
          <div className="space-y-2.5 border-b border-slate-200 p-3 dark:border-slate-800">
            <div className="flex items-center gap-1 rounded-lg bg-slate-100 p-1 dark:bg-slate-950">
              {(
                [
                  ['all', `All (${files.length})`],
                  ['java', 'Java 25'],
                  ['extension', 'MV3 Ext'],
                ] as Array<[ScopeFilter, string]>
              ).map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  onClick={() => setScope(id)}
                  className={`flex-1 rounded-md px-2.5 py-1 text-xs font-medium transition-colors whitespace-nowrap shrink-0 ${
                    scope === id
                      ? 'bg-white text-slate-900 shadow-xs dark:bg-slate-800 dark:text-slate-100'
                      : 'text-slate-600 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
            <div className="relative">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 h-3.5 w-3.5 -translate-y-1/2 text-slate-400" />
              <input
                type="text"
                value={query}
                onChange={(e) => setQuery(e.target.value)}
                placeholder={lang === 'fr' ? 'Rechercher un fichier...' : 'Search path...'}
                aria-label={lang === 'fr' ? 'Rechercher un fichier' : 'Search file path'}
                className="w-full rounded-lg border border-slate-200 bg-white py-1.5 pr-3 pl-8 font-mono text-xs text-slate-900 focus:border-teal-700 focus:outline-none dark:border-slate-800 dark:bg-slate-950 dark:text-slate-100"
              />
            </div>
          </div>

          <div className="max-h-[540px] divide-y divide-slate-100 overflow-y-auto dark:divide-slate-800/70">
            {filteredFiles.map((f) => {
              const active = activeFile?.path === f.path;
              return (
                <button
                  key={f.path}
                  type="button"
                  onClick={() => onSelectPath(f.path)}
                  className={`flex w-full items-center justify-between gap-2 px-3 py-2 text-left font-mono text-[11px] transition-colors ${
                    active
                      ? 'bg-teal-50/80 font-semibold text-teal-900 dark:bg-teal-950/50 dark:text-teal-300'
                      : 'text-slate-700 hover:bg-slate-50 dark:text-slate-300 dark:hover:bg-slate-800/50'
                  }`}
                >
                  <span className="inline-flex min-w-0 items-center gap-1.5 truncate">
                    <FileCode2 className="h-3.5 w-3.5 shrink-0 text-slate-400" />
                    <span className="truncate">{f.path}</span>
                  </span>
                  <span className="shrink-0 tabular-nums text-[10px] text-slate-400">
                    {f.size < 1024 ? `${f.size}B` : `${(f.size / 1024).toFixed(1)}K`}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        {/* File Viewer */}
        <div className="flex flex-col overflow-hidden rounded-xl border border-slate-200 bg-slate-950 text-slate-100 lg:col-span-8 dark:border-slate-800">
          <div className="flex items-center justify-between border-b border-slate-800 px-4 py-3">
            <div className="flex min-w-0 items-center gap-2 font-mono text-xs text-slate-200">
              <FolderOpen className="h-4 w-4 shrink-0 text-teal-400" />
              <span className="truncate">{activeFile?.path || '—'}</span>
            </div>
            {activeFile?.encoding === 'utf8' && (
              <button
                type="button"
                onClick={handleCopyContent}
                className="inline-flex shrink-0 items-center gap-1.5 rounded-md border border-slate-700 bg-slate-800 px-2.5 py-1 font-mono text-[11px] text-slate-200 hover:bg-slate-700"
              >
                {copiedPath ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                <span>{copiedPath ? 'Copied' : 'Copy'}</span>
              </button>
            )}
          </div>

          <div className="max-h-[560px] flex-1 overflow-auto p-4">
            {activeFile?.encoding === 'base64' ? (
              <div className="flex flex-col items-center justify-center gap-4 py-12 text-center">
                {activeFile.path.endsWith('.png') ? (
                  <img
                    src={`data:image/png;base64,${activeFile.content}`}
                    alt={activeFile.path}
                    referrerPolicy="no-referrer"
                    className="h-32 w-32 rounded-lg border border-slate-700 bg-slate-900 p-2"
                  />
                ) : (
                  <div className="rounded-lg border border-slate-700 bg-slate-900 px-4 py-3 font-mono text-xs text-slate-300">
                    Binary Icon Asset (.ico)
                  </div>
                )}
                <div className="font-mono text-xs text-slate-400">
                  {activeFile.path} · {activeFile.size} bytes · valid binary asset included in ZIP export
                </div>
              </div>
            ) : (
              <pre className="font-mono text-xs leading-relaxed text-slate-200">
                {activeFile?.content || 'Loading release archive...'}
              </pre>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
