import { useEffect, useMemo, useState } from 'react';
import { Check, Copy, Download, FileCode2, Search } from 'lucide-react';
import type { ProjectFileMeta } from '../types';
import { formatCompactBytes } from '../utils/jwt';

const CATEGORIES = ['All', 'Security', 'Config & Build', 'Service', 'Controllers', 'Models', 'Tests', 'CI & Scripts', 'Docs'];

export function ProjectExplorerView() {
  const [files, setFiles] = useState<ProjectFileMeta[]>([]);
  const [selectedPath, setSelectedPath] = useState<string>('pom.xml');
  const [content, setContent] = useState<string>('');
  const [filterText, setFilterText] = useState('');
  const [activeCategory, setActiveCategory] = useState('All');
  const [loadingContent, setLoadingContent] = useState(false);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    void (async () => {
      const res = await fetch('/api/project/files');
      if (!res.ok) return;
      const json = (await res.json()) as { files: ProjectFileMeta[] };
      setFiles(json.files);
      if (json.files.length > 0 && !json.files.some((f) => f.path === selectedPath)) {
        setSelectedPath(json.files[0].path);
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    if (!selectedPath) return;
    setLoadingContent(true);
    void (async () => {
      try {
        const res = await fetch(`/api/project/file?path=${encodeURIComponent(selectedPath)}`);
        if (!res.ok) {
          setContent('Unable to read selected file.');
          return;
        }
        const json = (await res.json()) as { content: string };
        setContent(json.content);
      } finally {
        setLoadingContent(false);
      }
    })();
  }, [selectedPath]);

  const filteredFiles = useMemo(() => {
    const q = filterText.trim().toLowerCase();
    return files.filter((f) => {
      const matchesCat = activeCategory === 'All' || f.category === activeCategory;
      const matchesText = !q || f.path.toLowerCase().includes(q) || f.category.toLowerCase().includes(q);
      return matchesCat && matchesText;
    });
  }, [files, filterText, activeCategory]);

  const handleCopy = async () => {
    await navigator.clipboard.writeText(content);
    setCopied(true);
    setTimeout(() => setCopied(false), 1600);
  };

  const handleDownloadSingle = () => {
    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = selectedPath.split('/').pop() || 'file.txt';
    link.click();
    URL.revokeObjectURL(url);
  };

  const lines = useMemo(() => content.split('\n'), [content]);

  return (
    <div className="space-y-5">
      <div className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between border-b border-slate-200 pb-5">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900">
            Java 21 Spring Boot Project Files
          </h2>
          <p className="mt-1 text-sm text-slate-600">
            {files.length} production files · Maven pom.xml · Spring Security 6 · JJWT 0.12.6 · JUnit 5 + MockMvc · GitHub Actions CI
          </p>
        </div>
        <a
          href="/api/project/download"
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap self-start"
        >
          <Download className="w-4 h-4" />
          Download ZIP Archive
        </a>
      </div>

      {/* Category tabs */}
      <div className="flex flex-wrap items-center gap-1 bg-slate-100 p-1 rounded-lg">
        {CATEGORIES.map((cat) => (
          <button
            key={cat}
            type="button"
            onClick={() => setActiveCategory(cat)}
            className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
              activeCategory === cat
                ? 'bg-white text-slate-900 shadow-xs'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            {cat}
          </button>
        ))}
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* File list */}
        <div className="xl:col-span-4 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="p-3 border-b border-slate-200">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={filterText}
                onChange={(e) => setFilterText(e.target.value)}
                placeholder="Filter project files..."
                className="w-full h-9 pl-8 pr-3 text-xs bg-slate-50 border border-slate-200 rounded-md focus:bg-white focus:border-blue-700 focus:outline-none"
              />
            </div>
          </div>
          <div className="max-h-[620px] overflow-y-auto divide-y divide-slate-100">
            {filteredFiles.map((file) => {
              const active = file.path === selectedPath;
              const name = file.path.split('/').pop() || file.path;
              return (
                <button
                  key={file.path}
                  type="button"
                  onClick={() => setSelectedPath(file.path)}
                  className={`w-full text-left px-3.5 py-2.5 transition-colors cursor-pointer ${
                    active ? 'bg-blue-50/80 text-blue-950' : 'hover:bg-slate-50 text-slate-800'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-2 text-xs font-medium truncate">
                      <FileCode2 className={`w-3.5 h-3.5 shrink-0 ${active ? 'text-blue-700' : 'text-slate-400'}`} />
                      <span className="truncate font-mono">{name}</span>
                    </span>
                    <span className="text-[11px] font-mono text-slate-400 tabular-nums shrink-0">
                      {formatCompactBytes(file.sizeBytes)}
                    </span>
                  </div>
                  <div className="mt-0.5 pl-5.5 text-[11px] text-slate-500 truncate">{file.path}</div>
                </button>
              );
            })}
            {filteredFiles.length === 0 && (
              <div className="p-6 text-center text-xs text-slate-500">No matching files.</div>
            )}
          </div>
        </div>

        {/* Source viewer */}
        <div className="xl:col-span-8 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 bg-slate-50 flex flex-wrap items-center justify-between gap-3">
            <div className="font-mono text-xs text-slate-800 truncate">{selectedPath}</div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => void handleCopy()}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-100 rounded-md cursor-pointer"
              >
                {copied ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
                {copied ? 'Copied' : 'Copy'}
              </button>
              <button
                type="button"
                onClick={handleDownloadSingle}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 hover:bg-slate-100 rounded-md cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" /> Save file
              </button>
            </div>
          </div>

          <div className="bg-slate-950 text-slate-100 max-h-[620px] overflow-auto p-4 font-mono text-xs leading-5">
            {loadingContent ? (
              <div className="text-slate-400 py-8 text-center">Loading file contents...</div>
            ) : (
              <table className="w-full border-collapse">
                <tbody>
                  {lines.map((line, idx) => (
                    <tr key={idx}>
                      <td className="select-none pr-4 text-right text-slate-600 tabular-nums align-top w-10">
                        {idx + 1}
                      </td>
                      <td className="whitespace-pre text-slate-100">{line || ' '}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
