import { useMemo, useState } from 'react';
import { Copy, Check, Send, KeyRound } from 'lucide-react';
import type {
  EndpointProbeResult,
  FaultMode,
  HealthInfo,
  IssuedTokenResponse,
  RoleName,
} from '../types';
import { decodeJwtForInspection } from '../utils/jwt';

interface JwtLabViewProps {
  health: HealthInfo | null;
  activeToken: IssuedTokenResponse | null;
  onIssueCustomToken: (
    subject: string,
    roles: RoleName[],
    ttlSeconds: number,
    faultMode: FaultMode,
  ) => Promise<IssuedTokenResponse | null>;
}

const FAULT_OPTIONS: Array<{ value: FaultMode; label: string; description: string }> = [
  { value: 'none', label: 'Valid HS256 token', description: 'Signed with server key, valid iss/aud/exp' },
  { value: 'expired', label: 'Expired token (exp)', description: 'Expiration set 3 minutes in the past' },
  { value: 'wrong_issuer', label: 'Wrong issuer (iss)', description: 'Signed by key, untrusted issuer claim' },
  { value: 'wrong_audience', label: 'Wrong audience (aud)', description: 'Signed by key, mismatched API audience' },
  { value: 'wrong_signature', label: 'Tampered signature', description: 'Signed with a rogue 256-bit HMAC key' },
  { value: 'alg_none', label: 'alg: none downgrade', description: 'Unsigned header attempting algorithm bypass' },
  { value: 'malformed', label: 'Malformed token string', description: 'Truncated non-JWT bearer payload' },
];

export function JwtLabView({ health, activeToken, onIssueCustomToken }: JwtLabViewProps) {
  const [subject, setSubject] = useState(activeToken?.subject || 'alex.chen');
  const [selectedRoles, setSelectedRoles] = useState<RoleName[]>(activeToken?.roles || ['ROLE_USER']);
  const [ttlSeconds, setTtlSeconds] = useState(health?.ttlSeconds || 900);
  const [faultMode, setFaultMode] = useState<FaultMode>(activeToken?.faultMode || 'none');
  const [issuing, setIssuing] = useState(false);
  const [copied, setCopied] = useState(false);
  const [probe, setProbe] = useState<EndpointProbeResult | null>(null);
  const [probingEndpoint, setProbingEndpoint] = useState<string | null>(null);

  const decoded = useMemo(
    () => (activeToken ? decodeJwtForInspection(activeToken.accessToken) : null),
    [activeToken],
  );

  const toggleRole = (role: RoleName) => {
    setSelectedRoles((prev) => {
      if (prev.includes(role)) {
        return prev.length === 1 ? prev : prev.filter((r) => r !== role);
      }
      return [...prev, role];
    });
  };

  const handleMint = async () => {
    setIssuing(true);
    try {
      await onIssueCustomToken(subject, selectedRoles, ttlSeconds, faultMode);
    } finally {
      setIssuing(false);
    }
  };

  const handleCopyToken = async () => {
    if (!activeToken) return;
    await navigator.clipboard.writeText(activeToken.accessToken);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  const sendProbe = async (
    method: 'GET' | 'POST',
    endpoint: string,
    includeBearer: boolean,
    body?: Record<string, unknown>,
  ) => {
    setProbingEndpoint(`${method} ${endpoint}${includeBearer ? '' : ' (no auth)'}`);
    const t0 = performance.now();
    try {
      const headers: Record<string, string> = {};
      if (includeBearer && activeToken?.accessToken) {
        headers.Authorization = `Bearer ${activeToken.accessToken}`;
      }
      if (body) {
        headers['Content-Type'] = 'application/json';
      }
      const res = await fetch(endpoint, {
        method,
        headers,
        body: body ? JSON.stringify(body) : undefined,
      });
      const json: unknown = await res.json().catch(() => ({ message: 'Non-JSON response' }));
      setProbe({
        endpoint,
        method,
        status: res.status,
        elapsedMs: Math.round((performance.now() - t0) * 100) / 100,
        wwwAuthenticate: res.headers.get('www-authenticate'),
        cacheControl: res.headers.get('cache-control'),
        body: json,
      });
    } finally {
      setProbingEndpoint(null);
    }
  };

  return (
    <div className="space-y-6">
      <div className="border-b border-slate-200 pb-5">
        <h2 className="text-xl font-semibold tracking-tight text-slate-900">
          Stateless JWT & RBAC Middleware Lab
        </h2>
        <p className="mt-1 text-sm text-slate-600">
          Tokens stay strictly in React memory (never written to browser storage). Issue valid or fault-injected HS256 JWTs and probe the live filter chain.
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Token Builder */}
        <div className="xl:col-span-5 bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
            <KeyRound className="w-4 h-4 text-blue-700" />
            <span>Issue Session Token</span>
          </div>

          <div>
            <label htmlFor="jwt-sub" className="block text-xs font-medium text-slate-700 mb-1.5">
              Subject (sub claim)
            </label>
            <input
              id="jwt-sub"
              type="text"
              value={subject}
              onChange={(e) => setSubject(e.target.value)}
              className="w-full h-10 px-3 text-sm font-mono bg-white border border-slate-300 rounded-md focus:border-blue-700 focus:outline-none"
              placeholder="alex.chen"
            />
          </div>

          <div>
            <div className="text-xs font-medium text-slate-700 mb-1.5">Authorities (roles claim)</div>
            <div className="grid grid-cols-3 gap-2">
              {(['ROLE_USER', 'ROLE_AUDITOR', 'ROLE_ADMIN'] as const).map((role) => {
                const active = selectedRoles.includes(role);
                return (
                  <button
                    key={role}
                    type="button"
                    onClick={() => toggleRole(role)}
                    className={`h-9 text-xs font-mono font-medium rounded-md border transition-colors cursor-pointer whitespace-nowrap ${
                      active
                        ? 'bg-slate-900 text-white border-slate-900'
                        : 'bg-white text-slate-700 border-slate-300 hover:bg-slate-50'
                    }`}
                  >
                    {role.replace('ROLE_', '')}
                  </button>
                );
              })}
            </div>
          </div>

          <div>
            <label htmlFor="jwt-ttl" className="block text-xs font-medium text-slate-700 mb-1.5">
              TTL Seconds (max {health?.ttlSeconds ?? 900}s)
            </label>
            <input
              id="jwt-ttl"
              type="number"
              min={60}
              max={health?.ttlSeconds ?? 900}
              value={ttlSeconds}
              onChange={(e) => setTtlSeconds(Number(e.target.value))}
              className="w-full h-10 px-3 text-sm font-mono tabular-nums bg-white border border-slate-300 rounded-md focus:border-blue-700 focus:outline-none"
            />
          </div>

          <div>
            <label htmlFor="jwt-fault" className="block text-xs font-medium text-slate-700 mb-1.5">
              Fault Injection Mode
            </label>
            <select
              id="jwt-fault"
              value={faultMode}
              onChange={(e) => setFaultMode(e.target.value as FaultMode)}
              className="w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-md focus:border-blue-700 focus:outline-none"
            >
              {FAULT_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
            <p className="mt-1 text-xs text-slate-500">
              {FAULT_OPTIONS.find((f) => f.value === faultMode)?.description}
            </p>
          </div>

          <button
            type="button"
            disabled={issuing}
            onClick={() => void handleMint()}
            className="w-full h-10 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 disabled:opacity-60 rounded-md transition-colors cursor-pointer"
          >
            {issuing ? 'Signing Token...' : 'Mint Token'}
          </button>
        </div>

        {/* Token Inspector */}
        <div className="xl:col-span-7 bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <div className="flex items-center justify-between gap-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">Active Bearer Token</h3>
              <p className="text-xs text-slate-500 font-mono">
                {activeToken
                  ? `Mode: ${activeToken.faultMode} · Roles: ${activeToken.roles.join(', ')}`
                  : 'No token issued yet'}
              </p>
            </div>
            <button
              type="button"
              onClick={() => void handleCopyToken()}
              disabled={!activeToken}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 disabled:opacity-40 rounded-md whitespace-nowrap cursor-pointer"
            >
              {copied ? <Check className="w-3.5 h-3.5 text-emerald-700" /> : <Copy className="w-3.5 h-3.5" />}
              {copied ? 'Copied' : 'Copy JWT'}
            </button>
          </div>

          <div className="p-3 bg-slate-950 text-slate-100 rounded-md font-mono text-xs break-all leading-relaxed select-all">
            {activeToken?.accessToken ?? 'Mint a token to inspect its signed compact JWS.'}
          </div>

          {decoded && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              <div>
                <div className="text-xs font-medium text-slate-600 mb-1.5">Decoded Header</div>
                <pre className="p-3 bg-slate-50 border border-slate-200 rounded-md font-mono text-[11px] text-slate-800 overflow-x-auto">
                  {decoded.header ? JSON.stringify(decoded.header, null, 2) : '(unparseable header)'}
                </pre>
              </div>
              <div>
                <div className="text-xs font-medium text-slate-600 mb-1.5">Decoded Claims Payload</div>
                <pre className="p-3 bg-slate-50 border border-slate-200 rounded-md font-mono text-[11px] text-slate-800 overflow-x-auto">
                  {decoded.payload ? JSON.stringify(decoded.payload, null, 2) : '(unparseable payload)'}
                </pre>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* RBAC Endpoint Probe Matrix */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-200">
          <h3 className="text-sm font-semibold text-slate-900">Live Filter Chain & RBAC Probe Matrix</h3>
          <p className="mt-0.5 text-xs text-slate-500">
            Fire real HTTP requests with the active token (or anonymously) to verify 200, 401, and 403 JSON responses.
          </p>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-4">Endpoint</th>
                <th className="py-2.5 px-4">Required Role Guard</th>
                <th className="py-2.5 px-4 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              <tr>
                <td className="py-3 px-4 font-mono text-xs text-slate-900">GET /api/v1/ledger/my-summary</td>
                <td className="py-3 px-4 text-xs text-slate-600">ROLE_USER · ROLE_AUDITOR · ROLE_ADMIN</td>
                <td className="py-3 px-4 text-right space-x-2 whitespace-nowrap">
                  <button
                    type="button"
                    disabled={probingEndpoint !== null}
                    onClick={() => void sendProbe('GET', '/api/v1/ledger/my-summary', false)}
                    className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md cursor-pointer"
                  >
                    Send without token
                  </button>
                  <button
                    type="button"
                    disabled={probingEndpoint !== null}
                    onClick={() => void sendProbe('GET', '/api/v1/ledger/my-summary', true)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md cursor-pointer"
                  >
                    <Send className="w-3 h-3" /> Send with JWT
                  </button>
                </td>
              </tr>
              <tr>
                <td className="py-3 px-4 font-mono text-xs text-slate-900">GET /api/v1/audit/ledger</td>
                <td className="py-3 px-4 text-xs text-slate-600">ROLE_AUDITOR · ROLE_ADMIN</td>
                <td className="py-3 px-4 text-right whitespace-nowrap">
                  <button
                    type="button"
                    disabled={probingEndpoint !== null}
                    onClick={() => void sendProbe('GET', '/api/v1/audit/ledger', true)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md cursor-pointer"
                  >
                    <Send className="w-3 h-3" /> Send with JWT
                  </button>
                </td>
              </tr>
              <tr>
                <td className="py-3 px-4 font-mono text-xs text-slate-900">POST /api/v1/admin/reseed</td>
                <td className="py-3 px-4 text-xs text-slate-600">ROLE_ADMIN only</td>
                <td className="py-3 px-4 text-right whitespace-nowrap">
                  <button
                    type="button"
                    disabled={probingEndpoint !== null}
                    onClick={() =>
                      void sendProbe(
                        'POST',
                        `/api/v1/admin/reseed?size=${health?.datasetSize ?? 80000}&seed=${health?.seed ?? 20260428}`,
                        true,
                      )
                    }
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md cursor-pointer"
                  >
                    <Send className="w-3 h-3" /> Send with JWT
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        {probe && (
          <div className="border-t border-slate-200 bg-slate-50 p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="font-mono text-slate-900">
                <span
                  className={`font-semibold mr-2 ${
                    probe.status >= 200 && probe.status < 300
                      ? 'text-emerald-700'
                      : probe.status === 401
                      ? 'text-amber-700'
                      : 'text-red-700'
                  }`}
                >
                  HTTP {probe.status}
                </span>
                {probe.method} {probe.endpoint}
              </div>
              <div className="font-mono text-slate-500 tabular-nums">
                {probe.elapsedMs.toFixed(2)} ms
                {probe.cacheControl ? ` · Cache-Control: ${probe.cacheControl}` : ''}
                {probe.wwwAuthenticate ? ` · ${probe.wwwAuthenticate}` : ''}
              </div>
            </div>
            <pre className="p-4 bg-slate-950 text-slate-100 rounded-md font-mono text-xs overflow-x-auto max-h-80">
              {JSON.stringify(probe.body, null, 2)}
            </pre>
          </div>
        )}
      </div>
    </div>
  );
}
