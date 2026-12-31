import { useEffect, useMemo, useState } from 'react';
import { ChevronLeft, ChevronRight, RefreshCw, Search } from 'lucide-react';
import type { HealthInfo, IssuedTokenResponse, LedgerQueryResponse } from '../types';
import { formatUsd } from '../utils/jwt';

interface OverviewLedgerViewProps {
  health: HealthInfo | null;
  activeToken: IssuedTokenResponse | null;
  onSelectTokenRole: (role: 'ROLE_USER' | 'ROLE_AUDITOR' | 'ROLE_ADMIN') => Promise<IssuedTokenResponse | null>;
}

export function OverviewLedgerView({ health, activeToken, onSelectTokenRole }: OverviewLedgerViewProps) {
  const [queryText, setQueryText] = useState('');
  const [category, setCategory] = useState('ALL');
  const [txType, setTxType] = useState('ALL');
  const [reconciledOnly, setReconciledOnly] = useState(false);
  const [page, setPage] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<LedgerQueryResponse | null>(null);

  const runQuery = async (targetPage = page, tokenOverride?: string) => {
    const bearer = tokenOverride ?? activeToken?.accessToken;
    if (!bearer) {
      setError('Issue a session token from the role selector or JWT Lab before querying.');
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await fetch('/api/v1/ledger/query', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${bearer}`,
        },
        body: JSON.stringify({
          query: queryText,
          category,
          type: txType,
          reconciledOnly,
          page: targetPage,
          pageSize: 15,
        }),
      });
      const json = (await res.json()) as LedgerQueryResponse & { message?: string };
      if (!res.ok) {
        setError(`HTTP ${res.status}: ${json.message || 'Request rejected by security filter chain.'}`);
        setData(null);
      } else {
        setData(json);
      }
    } catch {
      setError('Network error while querying ledger endpoint.');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (activeToken?.accessToken) {
      void runQuery(0, activeToken.accessToken);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [activeToken?.accessToken]);

  const categoryRows = useMemo(() => {
    if (!data) return [];
    const entries = Object.entries(data.byCategory).sort((a, b) => b[1].totalCents - a[1].totalCents);
    const maxVal = entries[0]?.[1].totalCents || 1;
    return entries.map(([name, agg]) => ({
      name,
      count: agg.count,
      totalCents: agg.totalCents,
      pct: Math.max(4, Math.round((agg.totalCents / maxVal) * 100)),
    }));
  }, [data]);

  const injectDirtySample = () => {
    setQueryText('  Harbor\u0000\u0007   Residential   ');
    setCategory('HOUSING');
    setTxType('DEBIT');
    setReconciledOnly(true);
    setPage(0);
  };

  const resetFilters = () => {
    setQueryText('');
    setCategory('ALL');
    setTxType('ALL');
    setReconciledOnly(false);
    setPage(0);
  };

  return (
    <div className="space-y-6">
      {/* Top concise context + role scope selector */}
      <div className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between border-b border-slate-200 pb-5">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900">
            Deterministic 80,000-Record Ledger
          </h2>
          <p className="mt-1 text-sm text-slate-600">
            {health
              ? `Seed ${health.seed} · Checksum ${health.checksum} · Max query length ${health.maxQueryLength} chars · Key source ${health.keySource}`
              : 'Loading externalized configuration from config/application.properties...'}
          </p>
        </div>
        <div className="flex items-center gap-1 bg-slate-100 p-1 rounded-lg self-start">
          {(['ROLE_USER', 'ROLE_AUDITOR', 'ROLE_ADMIN'] as const).map((role) => {
            const isSelected = activeToken?.faultMode === 'none' && activeToken.roles.includes(role);
            return (
              <button
                key={role}
                type="button"
                onClick={() => void onSelectTokenRole(role)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  isSelected
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {role.replace('ROLE_', '')}
              </button>
            );
          })}
        </div>
      </div>

      {/* Flat 4-column metric strip (single hairline elevation, tabular-nums) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 border border-slate-200 rounded-lg bg-white divide-y sm:divide-y-0 sm:divide-x divide-slate-200">
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Dataset & Scope</div>
          <div className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {data ? data.matchedCount.toLocaleString() : health ? health.datasetSize.toLocaleString() : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500 font-mono">
            {data ? `${data.scope} · of ${data.datasetSize.toLocaleString()}` : 'Awaiting query'}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Net Filtered Position</div>
          <div className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {data ? formatUsd(data.netBalanceCents) : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500 font-mono tabular-nums">
            {data ? `In ${formatUsd(data.totalCreditsCents)}` : 'Credits minus debits'}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Seed Time (Budget {health?.seedBudgetMs ?? 1200} ms)</div>
          <div className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {data ? `${data.timing.seedMs.toFixed(2)} ms` : health ? `${health.seedMs.toFixed(2)} ms` : '—'}
          </div>
          <div
            className={`mt-1 text-xs font-medium ${
              (data?.timing.withinSeedBudget ?? true) ? 'text-emerald-700' : 'text-red-700'
            }`}
          >
            {(data?.timing.withinSeedBudget ?? true) ? 'Within budget' : 'Over budget'}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Query Time (Budget {health?.queryBudgetMs ?? 120} ms)</div>
          <div className="mt-2 text-2xl font-semibold text-slate-900 font-mono tabular-nums">
            {data ? `${data.timing.queryMs.toFixed(2)} ms` : '—'}
          </div>
          <div
            className={`mt-1 text-xs font-medium ${
              (data?.timing.withinQueryBudget ?? true) ? 'text-emerald-700' : 'text-red-700'
            }`}
          >
            {data ? (data.timing.withinQueryBudget ? 'Within budget' : 'Over budget') : 'Measured per query'}
          </div>
        </div>
      </div>

      {/* Query & input hygiene toolbar */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setPage(0);
          void runQuery(0);
        }}
        className="bg-white border border-slate-200 rounded-lg p-5 space-y-4"
      >
        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-end">
          <div className="md:col-span-5">
            <label htmlFor="ledger-query" className="block text-xs font-medium text-slate-700 mb-1.5">
              Search merchant, reference, account, or owner
            </label>
            <div className="relative">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="ledger-query"
                type="text"
                value={queryText}
                onChange={(e) => setQueryText(e.target.value)}
                placeholder="e.g. Harbor Residential or TXN-000142"
                className="w-full h-10 pl-9 pr-3 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:border-blue-700 focus:outline-none"
              />
            </div>
          </div>
          <div className="md:col-span-2">
            <label htmlFor="ledger-cat" className="block text-xs font-medium text-slate-700 mb-1.5">
              Category
            </label>
            <select
              id="ledger-cat"
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-md text-slate-900 focus:border-blue-700 focus:outline-none"
            >
              <option value="ALL">All categories</option>
              {(health?.categories ?? []).map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-2">
            <label htmlFor="ledger-type" className="block text-xs font-medium text-slate-700 mb-1.5">
              Type
            </label>
            <select
              id="ledger-type"
              value={txType}
              onChange={(e) => setTxType(e.target.value)}
              className="w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-md text-slate-900 focus:border-blue-700 focus:outline-none"
            >
              <option value="ALL">All types</option>
              <option value="CREDIT">Credit</option>
              <option value="DEBIT">Debit</option>
            </select>
          </div>
          <div className="md:col-span-3 flex items-center gap-2">
            <button
              type="submit"
              disabled={loading}
              className="flex-1 h-10 px-4 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap cursor-pointer"
            >
              {loading ? 'Running...' : 'Run Query'}
            </button>
            <button
              type="button"
              onClick={resetFilters}
              className="h-10 px-3 text-sm font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors whitespace-nowrap cursor-pointer"
            >
              Reset
            </button>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-100 text-xs text-slate-600">
          <div className="flex items-center gap-5">
            <label className="inline-flex items-center gap-2 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={reconciledOnly}
                onChange={(e) => setReconciledOnly(e.target.checked)}
                className="rounded border-slate-300 text-blue-700"
              />
              Reconciled entries only
            </label>
            <button
              type="button"
              onClick={injectDirtySample}
              className="text-blue-700 hover:text-blue-900 font-medium underline underline-offset-2 cursor-pointer"
            >
              Test control-character hygiene input
            </button>
          </div>
          {data && (
            <div className="font-mono text-slate-500">
              Sanitized: &quot;{data.hygiene.sanitizedQuery || '(empty)'}&quot; · Stripped{' '}
              {data.hygiene.controlCharsStripped} · Truncated {data.hygiene.queryTruncated ? 'yes' : 'no'}
            </div>
          )}
        </div>
      </form>

      {error && (
        <div
          role="alert"
          className="border border-red-200 bg-red-50 text-red-800 px-4 py-3 rounded-lg text-sm flex items-center justify-between gap-4"
        >
          <span>{error}</span>
          <button
            type="button"
            onClick={() => void onSelectTokenRole('ROLE_AUDITOR')}
            className="text-xs font-medium text-red-900 underline whitespace-nowrap cursor-pointer"
          >
            Issue valid token
          </button>
        </div>
      )}

      {/* Results grid: Table (8 cols) + Category breakdown (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        <div className="xl:col-span-8 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between gap-4">
            <div className="text-sm font-medium text-slate-900">
              Ledger Records{' '}
              <span className="text-slate-500 font-normal font-mono tabular-nums">
                {data ? `· Page ${data.page + 1} of ${Math.max(1, data.totalPages)}` : ''}
              </span>
            </div>
            <div className="flex items-center gap-1.5">
              <button
                type="button"
                aria-label="Previous page"
                disabled={!data || page === 0 || loading}
                onClick={() => {
                  const next = Math.max(0, page - 1);
                  setPage(next);
                  void runQuery(next);
                }}
                className="p-1.5 rounded border border-slate-200 text-slate-600 hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
              >
                <ChevronLeft className="w-4 h-4" />
              </button>
              <button
                type="button"
                aria-label="Next page"
                disabled={!data || page + 1 >= data.totalPages || loading}
                onClick={() => {
                  const next = page + 1;
                  setPage(next);
                  void runQuery(next);
                }}
                className="p-1.5 rounded border border-slate-200 text-slate-600 hover:bg-slate-50 disabled:opacity-40 cursor-pointer"
              >
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-4 whitespace-nowrap">Reference</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">Date</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">Owner / Acct</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">Merchant & Category</th>
                  <th className="py-2.5 px-4 whitespace-nowrap">State</th>
                  <th className="py-2.5 px-4 whitespace-nowrap text-right">Amount</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 text-sm">
                {loading && !data && (
                  <tr>
                    <td colSpan={6} className="py-12 px-4 text-center text-slate-500">
                      <RefreshCw className="w-4 h-4 animate-spin inline mr-2" />
                      Scanning 80,000 ledger entries...
                    </td>
                  </tr>
                )}
                {!loading && data && data.items.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-12 px-4 text-center text-slate-500">
                      No records match these filters.{' '}
                      <button
                        type="button"
                        onClick={resetFilters}
                        className="text-blue-700 font-medium underline cursor-pointer"
                      >
                        Reset filters
                      </button>
                    </td>
                  </tr>
                )}
                {data?.items.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-50/80 transition-colors">
                    <td className="py-2.5 px-4 font-mono text-xs text-slate-600 whitespace-nowrap">
                      {item.referenceCode}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
                      {item.postedDate}
                    </td>
                    <td className="py-2.5 px-4 text-xs text-slate-700 whitespace-nowrap">
                      {item.ownerId} <span className="text-slate-400">·</span>{' '}
                      <span className="font-mono text-slate-500">{item.accountCode}</span>
                    </td>
                    <td className="py-2.5 px-4 text-slate-900">
                      <div className="text-xs font-medium">{item.merchant}</div>
                      <div className="text-[11px] text-slate-500">{item.category}</div>
                    </td>
                    <td className="py-2.5 px-4 text-xs whitespace-nowrap">
                      <span className={item.reconciled ? 'text-emerald-700' : 'text-amber-700'}>
                        {item.reconciled ? 'Reconciled' : 'Pending'}
                      </span>
                    </td>
                    <td
                      className={`py-2.5 px-4 font-mono text-xs font-medium text-right tabular-nums whitespace-nowrap ${
                        item.type === 'CREDIT' ? 'text-emerald-700' : 'text-slate-900'
                      }`}
                    >
                      {item.type === 'CREDIT' ? '+' : '-'}
                      {formatUsd(item.amountCents)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Category Totals Breakdown */}
        <div className="xl:col-span-4 bg-white border border-slate-200 rounded-lg p-5">
          <h3 className="text-sm font-medium text-slate-900">Category Aggregates</h3>
          <p className="mt-0.5 text-xs text-slate-500">
            Computed across matched rows in one linear pass.
          </p>
          <div className="mt-4 space-y-3.5">
            {categoryRows.length === 0 ? (
              <div className="text-xs text-slate-500 py-6 text-center">No aggregate rows available.</div>
            ) : (
              categoryRows.map((cat) => (
                <div key={cat.name}>
                  <div className="flex items-baseline justify-between text-xs">
                    <span className="font-medium text-slate-700">
                      {cat.name}{' '}
                      <span className="font-normal text-slate-400 font-mono tabular-nums">
                        · {cat.count.toLocaleString()}
                      </span>
                    </span>
                    <span className="font-mono text-slate-900 tabular-nums">
                      {formatUsd(cat.totalCents)}
                    </span>
                  </div>
                  <div className="mt-1.5 h-1.5 bg-slate-100 rounded-sm overflow-hidden">
                    <div
                      className="h-full bg-blue-700 rounded-sm transition-transform origin-left duration-200"
                      style={{ width: `${cat.pct}%` }}
                    />
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
