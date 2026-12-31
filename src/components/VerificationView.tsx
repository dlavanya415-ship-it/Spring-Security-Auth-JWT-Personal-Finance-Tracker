import { CheckCircle2, XCircle, Play } from 'lucide-react';
import type { HealthInfo, TestSuiteResponse } from '../types';

interface VerificationViewProps {
  health: HealthInfo | null;
  testSuite: TestSuiteResponse | null;
  running: boolean;
  onRunSuite: () => Promise<void>;
}

export function VerificationView({ health, testSuite, running, onRunSuite }: VerificationViewProps) {
  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-4 md:flex-row md:items-end md:justify-between border-b border-slate-200 pb-5">
        <div>
          <h2 className="text-xl font-semibold tracking-tight text-slate-900">
            Security & Timing Verification Suite
          </h2>
          <p className="mt-1 text-sm text-slate-600">
            Executes live in-process assertions mirroring JwtServiceUnitTest, InputHygieneUnitTest, and LedgerSecurityIntegrationTest against the 80,000-record dataset.
          </p>
        </div>
        <button
          type="button"
          disabled={running}
          onClick={() => void onRunSuite()}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap self-start cursor-pointer"
        >
          <Play className="w-4 h-4" />
          {running ? 'Running Suite...' : 'Run All 14 Checks'}
        </button>
      </div>

      {/* Summary strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 border border-slate-200 rounded-lg bg-white divide-y sm:divide-y-0 sm:divide-x divide-slate-200">
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Checks Passed</div>
          <div className="mt-2 text-2xl font-semibold font-mono tabular-nums text-slate-900">
            {testSuite ? `${testSuite.passed} / ${testSuite.total}` : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            {testSuite
              ? testSuite.failed === 0
                ? 'All assertions passing'
                : `${testSuite.failed} failed`
              : 'Click Run All 14 Checks'}
          </div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Runtime Executed</div>
          <div className="mt-2 text-lg font-semibold font-mono text-slate-900">
            {testSuite?.runtime ?? health?.runtime ?? '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500">Mirror engine (CI runs JDK 21)</div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Deterministic Checksum</div>
          <div className="mt-2 text-lg font-semibold font-mono text-slate-900">
            {testSuite?.checksum ?? health?.checksum ?? '—'}
          </div>
          <div className="mt-1 text-xs text-slate-500">FNV-1a 64-bit across 80,000 rows</div>
        </div>
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500">Configured Timing Budgets</div>
          <div className="mt-2 text-lg font-semibold font-mono tabular-nums text-slate-900">
            {health ? `${health.seedBudgetMs} / ${health.queryBudgetMs} ms` : '1200 / 120 ms'}
          </div>
          <div className="mt-1 text-xs text-slate-500">Seed budget / query budget</div>
        </div>
      </div>

      {/* Results table */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between text-xs text-slate-500">
          <span className="font-semibold text-slate-900 text-sm">Assertion Results</span>
          {testSuite && (
            <span className="font-mono">Last run {new Date(testSuite.executedAt).toLocaleTimeString()}</span>
          )}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-4">Result</th>
                <th className="py-2.5 px-4">Suite</th>
                <th className="py-2.5 px-4">Assertion</th>
                <th className="py-2.5 px-4">Evidence</th>
                <th className="py-2.5 px-4 text-right">Time</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {!testSuite ? (
                <tr>
                  <td colSpan={5} className="py-12 px-4 text-center text-slate-500">
                    Run the suite to measure live JWT, RBAC, input hygiene, and 80,000-record timing assertions.
                  </td>
                </tr>
              ) : (
                testSuite.results.map((r) => (
                  <tr key={r.id} className="hover:bg-slate-50/80">
                    <td className="py-2.5 px-4 whitespace-nowrap text-xs font-medium">
                      {r.passed ? (
                        <span className="inline-flex items-center gap-1.5 text-emerald-700">
                          <CheckCircle2 className="w-4 h-4" /> PASS
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-red-700">
                          <XCircle className="w-4 h-4" /> FAIL
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-xs text-slate-600 whitespace-nowrap">
                      {r.group}
                    </td>
                    <td className="py-2.5 px-4 text-xs font-medium text-slate-900">{r.name}</td>
                    <td className="py-2.5 px-4 font-mono text-[11px] text-slate-600">{r.detail}</td>
                    <td className="py-2.5 px-4 font-mono text-xs text-slate-600 tabular-nums text-right whitespace-nowrap">
                      {r.durationMs.toFixed(2)} ms
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Security & CI Summary (clean prose grid, no thick left borders) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900">Security Controls Summary</h3>
          <ul className="space-y-2 text-xs text-slate-700 leading-relaxed">
            <li>
              <strong className="text-slate-900">Strict HS256 & claim checks:</strong> Rejects unsigned{' '}
              <code className="font-mono">alg: none</code>, mismatched <code className="font-mono">iss</code>/
              <code className="font-mono">aud</code>, expired <code className="font-mono">exp</code>, and non-constant-time signatures.
            </li>
            <li>
              <strong className="text-slate-900">Fail-closed key handling:</strong> Production Java service reads{' '}
              <code className="font-mono">JWT_SECRET_KEY</code> from environment and refuses startup if absent or under 256 bits.
            </li>
            <li>
              <strong className="text-slate-900">Defense-in-depth RBAC:</strong> Enforced in both{' '}
              <code className="font-mono">SecurityFilterChain</code> URL matchers and controller{' '}
              <code className="font-mono">@PreAuthorize</code> annotations.
            </li>
            <li>
              <strong className="text-slate-900">Non-leaking errors:</strong> Explicit 401/403 JSON responses carry{' '}
              <code className="font-mono">Cache-Control: no-store</code> and zero stack traces.
            </li>
          </ul>
        </div>
        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900">GitHub Actions CI & Local Run</h3>
          <p className="text-xs text-slate-600 leading-relaxed">
            The repository ships with <code className="font-mono">.github/workflows/ci.yml</code> configured on every push with Temurin JDK 21 and Maven dependency caching, plus a one-command <code className="font-mono">run.sh</code> script.
          </p>
          <pre className="p-3 bg-slate-950 text-slate-100 rounded-md font-mono text-xs overflow-x-auto">
{`chmod +x run.sh
./run.sh test    # JUnit 5 + MockMvc + 80k budget tests
./run.sh build   # Test and package executable JAR
./run.sh         # Test, package, and launch API on :8080`}
          </pre>
        </div>
      </div>
    </div>
  );
}
