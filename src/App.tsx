/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useState } from 'react';
import {
  CheckSquare,
  FolderCode,
  KeyRound,
  LayoutDashboard,
  Menu,
  X,
} from 'lucide-react';
import { JwtLabView } from './components/JwtLabView';
import { OverviewLedgerView } from './components/OverviewLedgerView';
import { ProjectExplorerView } from './components/ProjectExplorerView';
import { VerificationView } from './components/VerificationView';
import type {
  FaultMode,
  HealthInfo,
  IssuedTokenResponse,
  RoleName,
  TestSuiteResponse,
} from './types';

type NavTab = 'ledger' | 'jwt-lab' | 'verification' | 'files';

const NAV_ITEMS: Array<{ id: NavTab; label: string; icon: typeof LayoutDashboard }> = [
  { id: 'ledger', label: 'Ledger Explorer', icon: LayoutDashboard },
  { id: 'jwt-lab', label: 'JWT & RBAC Lab', icon: KeyRound },
  { id: 'verification', label: 'Verification Suite', icon: CheckSquare },
  { id: 'files', label: 'Java Project Files', icon: FolderCode },
];

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('ledger');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [activeToken, setActiveToken] = useState<IssuedTokenResponse | null>(null);
  const [testSuite, setTestSuite] = useState<TestSuiteResponse | null>(null);
  const [runningTests, setRunningTests] = useState(false);

  const issueToken = useCallback(
    async (
      subject: string,
      roles: RoleName[],
      ttlSeconds = 900,
      faultMode: FaultMode = 'none',
    ): Promise<IssuedTokenResponse | null> => {
      const res = await fetch('/api/v1/auth/token', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ subject, roles, ttlSeconds, faultMode }),
      });
      if (!res.ok) return null;
      const issued = (await res.json()) as IssuedTokenResponse;
      // Keep token strictly in React memory state (never localStorage/sessionStorage)
      setActiveToken(issued);
      return issued;
    },
    [],
  );

  const selectRole = useCallback(
    async (role: RoleName) => {
      const subjectMap: Record<RoleName, string> = {
        ROLE_USER: 'alex.chen',
        ROLE_AUDITOR: 'maya.patel',
        ROLE_ADMIN: 'sofia.diaz',
      };
      return issueToken(subjectMap[role], [role], health?.ttlSeconds ?? 900, 'none');
    },
    [health?.ttlSeconds, issueToken],
  );

  const runTestSuite = useCallback(async () => {
    setRunningTests(true);
    try {
      const res = await fetch('/api/v1/tests/run', { method: 'POST' });
      if (res.ok) {
        setTestSuite((await res.json()) as TestSuiteResponse);
      }
    } finally {
      setRunningTests(false);
    }
  }, []);

  useEffect(() => {
    void (async () => {
      const res = await fetch('/api/v1/health');
      if (res.ok) {
        const info = (await res.json()) as HealthInfo;
        setHealth(info);
        await issueToken('maya.patel', ['ROLE_AUDITOR'], info.ttlSeconds, 'none');
      }
    })();
  }, [issueToken]);

  const currentTabLabel = NAV_ITEMS.find((n) => n.id === activeTab)?.label ?? 'Workbench';

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      {/* Mobile backdrop */}
      {mobileNavOpen && (
        <button
          type="button"
          aria-label="Close navigation menu"
          onClick={() => setMobileNavOpen(false)}
          className="fixed inset-0 bg-slate-900/40 z-30 lg:hidden"
        />
      )}

      {/* Left Sidebar Navigation */}
      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-white border-r border-slate-200 flex flex-col transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 border-b border-slate-200 flex items-center justify-between">
          <span className="text-base font-bold tracking-tight text-slate-900 whitespace-nowrap">
            LedgerGuard JWT
          </span>
          <button
            type="button"
            aria-label="Close sidebar"
            onClick={() => setMobileNavOpen(false)}
            className="lg:hidden p-1.5 text-slate-500 hover:text-slate-900"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1" aria-label="Workspace sections">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileNavOpen(false);
                }}
                className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  active
                    ? 'bg-slate-900 text-white'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 text-xs text-slate-500 space-y-1.5">
          <div className="font-medium text-slate-700">Active In-Memory Session</div>
          <div className="font-mono text-[11px] text-slate-600 truncate">
            {activeToken ? `${activeToken.subject} · ${activeToken.roles[0]}` : 'Signed out'}
          </div>
          <div className="font-mono text-[11px] text-slate-400">
            {activeToken?.faultMode === 'none' ? 'Valid HS256 JWT' : `Fault: ${activeToken?.faultMode}`}
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <div className="flex-1 flex flex-col min-w-0">
        {/* Clean Top Bar Contract */}
        <header className="h-16 bg-white border-b border-slate-200 px-5 lg:px-8 flex items-center justify-between gap-8 sticky top-0 z-20">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              aria-label="Open navigation menu"
              onClick={() => setMobileNavOpen(true)}
              className="lg:hidden p-1.5 text-slate-600 hover:text-slate-900"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="text-sm text-slate-500 whitespace-nowrap truncate">
              Personal Finance Tracker <span className="mx-1.5 text-slate-300">/</span>
              <span className="font-medium text-slate-900">{currentTabLabel}</span>
            </div>
          </div>

          <button
            type="button"
            disabled={runningTests}
            onClick={() => {
              setActiveTab('verification');
              void runTestSuite();
            }}
            className="px-4 py-2 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {runningTests ? 'Running Checks...' : 'Run Verification Suite'}
          </button>
        </header>

        <main className="flex-1 p-5 lg:p-8 max-w-[1320px] w-full mx-auto">
          {activeTab === 'ledger' && (
            <OverviewLedgerView
              health={health}
              activeToken={activeToken}
              onSelectTokenRole={selectRole}
            />
          )}
          {activeTab === 'jwt-lab' && (
            <JwtLabView
              health={health}
              activeToken={activeToken}
              onIssueCustomToken={issueToken}
            />
          )}
          {activeTab === 'verification' && (
            <VerificationView
              health={health}
              testSuite={testSuite}
              running={runningTests}
              onRunSuite={runTestSuite}
            />
          )}
          {activeTab === 'files' && <ProjectExplorerView />}
        </main>
      </div>
    </div>
  );
}
