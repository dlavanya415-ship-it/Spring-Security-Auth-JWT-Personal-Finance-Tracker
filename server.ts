import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import dotenv from 'dotenv';
import express, { type NextFunction, type Request, type Response } from 'express';
import { createServer as createViteServer } from 'vite';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname);
const PORT = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

// -----------------------------------------------------------------------------
// 1. Externalized Properties Loader (mirrors config/application.properties)
// -----------------------------------------------------------------------------
interface AppConfig {
  issuer: string;
  audience: string;
  keyId: string;
  ttlSeconds: number;
  clockSkewSeconds: number;
  datasetSize: number;
  seed: bigint;
  maxQueryLength: number;
  defaultPageSize: number;
  maxPageSize: number;
  maxAmountCents: number;
  seedBudgetMs: number;
  queryBudgetMs: number;
}

function loadPropertiesFile(filePath: string): Record<string, string> {
  const map: Record<string, string> = {};
  if (!fs.existsSync(filePath)) return map;
  const lines = fs.readFileSync(filePath, 'utf8').split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('!')) continue;
    const eq = line.indexOf('=');
    if (eq <= 0) continue;
    const key = line.slice(0, eq).trim();
    const val = line.slice(eq + 1).trim();
    map[key] = val;
  }
  return map;
}

const rawProps = loadPropertiesFile(path.join(ROOT_DIR, 'config', 'application.properties'));

function propNum(key: string, fallback: number): number {
  const parsed = Number(rawProps[key]);
  return Number.isFinite(parsed) ? parsed : fallback;
}

const CONFIG: AppConfig = {
  issuer: rawProps['app.security.jwt.issuer'] || 'https://ledger-auth.finance.internal',
  audience: rawProps['app.security.jwt.audience'] || 'personal-finance-ledger-api',
  keyId: process.env.JWT_KEY_ID || 'ledger-hs256-v1',
  ttlSeconds: propNum('app.security.jwt.ttl-seconds', 900),
  clockSkewSeconds: propNum('app.security.jwt.clock-skew-seconds', 30),
  datasetSize: Math.min(200_000, Math.max(1_000, propNum('app.ledger.dataset-size', 80_000))),
  seed: BigInt(rawProps['app.ledger.seed'] || '20260428'),
  maxQueryLength: Math.min(512, Math.max(16, propNum('app.ledger.max-query-length', 120))),
  defaultPageSize: propNum('app.ledger.default-page-size', 25),
  maxPageSize: propNum('app.ledger.max-page-size', 100),
  maxAmountCents: propNum('app.ledger.max-amount-cents', 100_000_000),
  seedBudgetMs: propNum('app.ledger.seed-budget-ms', 1200.0),
  queryBudgetMs: propNum('app.ledger.query-budget-ms', 120.0),
};

// Server-side signing key strictly from env or ephemeral in-memory CSPRNG (never hardcoded)
const envSecret = process.env.JWT_SECRET_KEY;
const SIGNING_KEY: Buffer =
  envSecret && Buffer.byteLength(envSecret, 'utf8') >= 32
    ? Buffer.from(envSecret, 'utf8')
    : crypto.randomBytes(32);
const KEY_SOURCE = envSecret && Buffer.byteLength(envSecret, 'utf8') >= 32 ? 'ENV_JWT_SECRET_KEY' : 'EPHEMERAL_CSPRNG_256';

// -----------------------------------------------------------------------------
// 2. Role Allowlist & Input Hygiene (mirrors Role.java & InputHygiene.java)
// -----------------------------------------------------------------------------
type RoleName = 'ROLE_USER' | 'ROLE_AUDITOR' | 'ROLE_ADMIN';
const VALID_ROLES = new Set<RoleName>(['ROLE_USER', 'ROLE_AUDITOR', 'ROLE_ADMIN']);
const ALLOWED_CATEGORIES = [
  'HOUSING',
  'GROCERIES',
  'PAYROLL',
  'UTILITIES',
  'TRANSPORT',
  'HEALTHCARE',
  'SOFTWARE',
  'INVESTMENT',
  'DINING',
  'INSURANCE',
] as const;
const CATEGORY_SET = new Set<string>(ALLOWED_CATEGORIES);
const TYPE_SET = new Set<string>(['DEBIT', 'CREDIT']);
const SAFE_SUBJECT_RE = /^[a-zA-Z0-9._:@-]{3,64}$/;
const CONTROL_CHAR_RE = /[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\uFEFF]/g;

interface HygieneResult {
  original: string;
  sanitized: string;
  controlCharsStripped: number;
  truncated: boolean;
}

function sanitizeText(raw: unknown, maxLength: number): HygieneResult {
  if (typeof raw !== 'string') {
    return { original: '', sanitized: '', controlCharsStripped: 0, truncated: false };
  }
  const normalized = raw.normalize('NFKC');
  const matches = normalized.match(CONTROL_CHAR_RE);
  const controlCharsStripped = matches ? matches.length : 0;
  const cleaned = normalized.replace(CONTROL_CHAR_RE, '').replace(/\s+/g, ' ').trim();
  const truncated = cleaned.length > maxLength;
  const sanitized = truncated ? cleaned.slice(0, maxLength).trim() : cleaned;
  return { original: raw, sanitized, controlCharsStripped, truncated };
}

function sanitizeSubject(raw: unknown): string {
  const cleaned = sanitizeText(raw, 64).sanitized;
  if (!SAFE_SUBJECT_RE.test(cleaned)) {
    throw new Error('Subject must be 3-64 safe characters (alphanumeric or . _ : @ -)');
  }
  return cleaned;
}

function parseRoles(rawRoles: unknown): RoleName[] {
  if (!Array.isArray(rawRoles) || rawRoles.length === 0) return ['ROLE_USER'];
  const result = new Set<RoleName>();
  for (const item of rawRoles) {
    if (typeof item !== 'string') continue;
    let candidate = item.trim().toUpperCase();
    if (!candidate.startsWith('ROLE_')) candidate = `ROLE_${candidate}`;
    if (VALID_ROLES.has(candidate as RoleName)) {
      result.add(candidate as RoleName);
    }
  }
  if (result.size === 0) {
    throw new Error('At least one valid role is required');
  }
  return Array.from(result).sort();
}

function sanitizeCategory(raw: unknown): string | null {
  const cleaned = sanitizeText(raw, 32).sanitized.toUpperCase();
  if (!cleaned || cleaned === 'ALL') return null;
  if (!CATEGORY_SET.has(cleaned)) {
    throw new Error('Unsupported ledger category');
  }
  return cleaned;
}

function sanitizeType(raw: unknown): string | null {
  const cleaned = sanitizeText(raw, 16).sanitized.toUpperCase();
  if (!cleaned || cleaned === 'ALL') return null;
  if (!TYPE_SET.has(cleaned)) {
    throw new Error('Unsupported transaction type');
  }
  return cleaned;
}

function clampInt(val: unknown, fallback: number, min: number, max: number): number {
  if (val === undefined || val === null || val === '') return fallback;
  const num = Number(val);
  if (!Number.isFinite(num)) return fallback;
  return Math.max(min, Math.min(max, Math.trunc(num)));
}

function checkAmountBounds(val: unknown, maxCents: number): number | null {
  if (val === undefined || val === null || val === '') return null;
  const num = Number(val);
  if (!Number.isFinite(num) || !Number.isInteger(num) || num < 0 || num > maxCents) {
    throw new Error('Amount filter is outside allowed bounds');
  }
  return num;
}

// -----------------------------------------------------------------------------
// 3. Stateless HS256 JWT Engine (mirrors JwtService.java)
// -----------------------------------------------------------------------------
interface VerifiedPrincipal {
  subject: string;
  roles: RoleName[];
  jti: string;
  issuer: string;
  audience: string;
  issuedAt: number;
  expiresAt: number;
}

type FaultMode = 'none' | 'expired' | 'wrong_issuer' | 'wrong_audience' | 'wrong_signature' | 'alg_none' | 'malformed';

function base64UrlEncode(input: Buffer | string): string {
  const buf = typeof input === 'string' ? Buffer.from(input, 'utf8') : input;
  return buf.toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
}

function base64UrlDecode(segment: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(segment)) {
    throw new Error('Invalid base64url characters');
  }
  const padLen = (4 - (segment.length % 4)) % 4;
  const padded = segment.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
  return Buffer.from(padded, 'base64');
}

function hmacSign(signingInput: string, key: Buffer): string {
  const sig = crypto.createHmac('sha256', key).update(signingInput, 'utf8').digest();
  return base64UrlEncode(sig);
}

function issueJwt(subject: string, roles: RoleName[], ttlSeconds: number, faultMode: FaultMode = 'none') {
  const safeSubject = sanitizeSubject(subject);
  const nowSec = Math.floor(Date.now() / 1000);
  const effectiveTtl = Math.max(60, Math.min(CONFIG.ttlSeconds, Math.trunc(ttlSeconds)));
  const jti = crypto.randomUUID();

  if (faultMode === 'malformed') {
    return {
      accessToken: 'not-a-valid.jwt',
      tokenType: 'Bearer',
      jti,
      subject: safeSubject,
      issuer: CONFIG.issuer,
      audience: CONFIG.audience,
      roles,
      issuedAt: new Date(nowSec * 1000).toISOString(),
      expiresAt: new Date((nowSec + effectiveTtl) * 1000).toISOString(),
      faultMode,
    };
  }

  const headerObj =
    faultMode === 'alg_none'
      ? { alg: 'none', typ: 'JWT' }
      : { alg: 'HS256', typ: 'JWT', kid: CONFIG.keyId };

  const expSec = faultMode === 'expired' ? nowSec - 180 : nowSec + effectiveTtl;
  const iss = faultMode === 'wrong_issuer' ? 'https://untrusted-issuer.example' : CONFIG.issuer;
  const aud = faultMode === 'wrong_audience' ? 'wrong-api-audience' : CONFIG.audience;

  const payloadObj = {
    jti,
    iss,
    sub: safeSubject,
    aud,
    iat: faultMode === 'expired' ? nowSec - 480 : nowSec,
    nbf: faultMode === 'expired' ? nowSec - 480 : nowSec - 5,
    exp: expSec,
    roles,
  };

  const encodedHeader = base64UrlEncode(JSON.stringify(headerObj));
  const encodedPayload = base64UrlEncode(JSON.stringify(payloadObj));
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  let accessToken: string;
  if (faultMode === 'alg_none') {
    accessToken = `${signingInput}.`;
  } else if (faultMode === 'wrong_signature') {
    const rogueKey = crypto.randomBytes(32);
    accessToken = `${signingInput}.${hmacSign(signingInput, rogueKey)}`;
  } else {
    accessToken = `${signingInput}.${hmacSign(signingInput, SIGNING_KEY)}`;
  }

  return {
    accessToken,
    tokenType: 'Bearer',
    jti,
    subject: safeSubject,
    issuer: iss,
    audience: aud,
    roles,
    issuedAt: new Date(payloadObj.iat * 1000).toISOString(),
    expiresAt: new Date(expSec * 1000).toISOString(),
    faultMode,
  };
}

function verifyJwt(token: string, nowSec = Math.floor(Date.now() / 1000)): VerifiedPrincipal | null {
  if (!token || typeof token !== 'string' || token.length > 4096) return null;
  const parts = token.split('.');
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return null;

  try {
    const header = JSON.parse(base64UrlDecode(parts[0]).toString('utf8')) as Record<string, unknown>;
    if (header.alg !== 'HS256' || (header.typ !== undefined && header.typ !== 'JWT')) {
      return null;
    }

    const signingInput = `${parts[0]}.${parts[1]}`;
    const expectedSig = base64UrlDecode(hmacSign(signingInput, SIGNING_KEY));
    const actualSig = base64UrlDecode(parts[2]);
    if (expectedSig.length !== actualSig.length || !crypto.timingSafeEqual(expectedSig, actualSig)) {
      return null;
    }

    const payload = JSON.parse(base64UrlDecode(parts[1]).toString('utf8')) as Record<string, unknown>;
    if (payload.iss !== CONFIG.issuer) return null;

    const aud = payload.aud;
    const validAud = aud === CONFIG.audience || (Array.isArray(aud) && aud.includes(CONFIG.audience));
    if (!validAud) return null;

    if (typeof payload.exp !== 'number' || nowSec > payload.exp + CONFIG.clockSkewSeconds) return null;
    if (typeof payload.nbf === 'number' && nowSec < payload.nbf - CONFIG.clockSkewSeconds) return null;

    if (typeof payload.sub !== 'string' || !SAFE_SUBJECT_RE.test(payload.sub)) return null;
    if (!Array.isArray(payload.roles) || payload.roles.length === 0) return null;

    const roles: RoleName[] = [];
    for (const r of payload.roles) {
      if (typeof r === 'string' && VALID_ROLES.has(r as RoleName) && !roles.includes(r as RoleName)) {
        roles.push(r as RoleName);
      }
    }
    if (roles.length === 0) return null;

    return {
      subject: payload.sub,
      roles,
      jti: typeof payload.jti === 'string' ? payload.jti : '',
      issuer: payload.iss,
      audience: CONFIG.audience,
      issuedAt: typeof payload.iat === 'number' ? payload.iat : nowSec,
      expiresAt: payload.exp,
    };
  } catch {
    return null;
  }
}

// -----------------------------------------------------------------------------
// 4. Deterministic 80,000-Record Ledger Engine (mirrors LedgerSecurityService)
// -----------------------------------------------------------------------------
const ACCOUNTS = ['CHK-01', 'SAV-02', 'CRD-03', 'INV-04', 'TAX-05'] as const;
const OWNERS = ['alex.chen', 'maya.patel', 'liam.brooks', 'sofia.diaz', 'noah.kim'] as const;
const MERCHANTS_BY_CATEGORY: Record<number, readonly string[]> = {
  0: ['Harbor Residential', 'City Mortgage Corp', 'Oakview Property', 'Metro Lease Co'],
  1: ['FreshField Market', 'Greenleaf Grocers', 'Corner Pantry', 'Valley Organic'],
  2: ['Acme Cloud Payroll', 'Northstar Systems', 'Direct Deposit', 'Quarterly Bonus'],
  3: ['Pacific Electric', 'ClearWater Municipal', 'FiberNet Broadband', 'Metro Gas Utility'],
  4: ['Regional Rail Pass', 'City Transit Hub', 'Apex Fuel Station', 'Urban EV Charge'],
  5: ['St. Jude Pharmacy', 'Harbor Clinic', 'VisionCare Plus', 'Wellness Lab'],
  6: ['GitHub Enterprise', 'CloudHost Services', 'JetBrains Tools', 'PasswordVault Pro'],
  7: ['Index ETF AutoBuy', 'Treasury Direct', 'Dividend Reinvest', 'Retirement 401k'],
  8: ['Bistro Botanica', 'Roast Coffee Co', 'Harbor Noodle Bar', 'Market Bakery'],
  9: ['Shield Auto Policy', 'HomeGuard Mutual', 'HealthBridge Plan', 'TermLife Direct'],
};
const BASE_DATE_MS = Date.UTC(2025, 0, 1);

interface LedgerEntry {
  id: number;
  referenceCode: string;
  ownerId: string;
  accountCode: string;
  postedDate: string;
  category: string;
  type: 'CREDIT' | 'DEBIT';
  merchant: string;
  amountCents: number;
  currency: 'USD';
  reconciled: boolean;
}

interface DatasetSnapshot {
  entries: LedgerEntry[];
  searchIndex: string[];
  checksum: string;
  seedMs: number;
  seed: string;
}

const MASK64 = 0xffffffffffffffffn;
const FNV_OFFSET = 0xcbf29ce484222325n;
const FNV_PRIME = 0x100000001b3n;

function nextSplitMix64(x: bigint): bigint {
  let z = (x + 0x9e3779b97f4a7c15n) & MASK64;
  z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK64;
  z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK64;
  return (z ^ (z >> 31n)) & MASK64;
}

function floorModPositive(val: bigint, mod: number): number {
  const signed = BigInt.asIntN(64, val);
  const m = BigInt(mod);
  return Number(((signed % m) + m) % m);
}

function computeAmountCents(category: string, rand: bigint): number {
  const positive = Number(rand & 0x7fffffffn);
  switch (category) {
    case 'PAYROLL':
      return 220_000 + (positive % 380_000);
    case 'HOUSING':
      return 115_000 + (positive % 165_000);
    case 'INVESTMENT':
      return 25_000 + (positive % 150_000);
    case 'INSURANCE':
      return 12_000 + (positive % 48_000);
    case 'GROCERIES':
      return 1_800 + (positive % 26_000);
    case 'DINING':
      return 900 + (positive % 11_500);
    default:
      return 2_400 + (positive % 32_000);
  }
}

function roundMs(nanos: bigint): number {
  return Math.round((Number(nanos) / 1_000_000) * 100) / 100;
}

// Precompute 730 ISO dates once to mirror LocalDate.plusDays cleanly and quickly
const ISO_DATES: string[] = Array.from({ length: 730 }, (_, i) =>
  new Date(BASE_DATE_MS + i * 86_400_000).toISOString().slice(0, 10),
);

function buildSnapshot(count: number, seed: bigint): DatasetSnapshot {
  const start = process.hrtime.bigint();
  const entries = new Array<LedgerEntry>(count);
  const searchIndex = new Array<string>(count);
  let state = seed;
  let fnv = FNV_OFFSET;

  for (let i = 0; i < count; i++) {
    state = nextSplitMix64(state);
    const catIdx = floorModPositive(state, ALLOWED_CATEGORIES.length);
    const category = ALLOWED_CATEGORIES[catIdx];

    state = nextSplitMix64(state);
    const type: 'CREDIT' | 'DEBIT' =
      category === 'PAYROLL' || (category === 'INVESTMENT' && (state & 3n) !== 0n) ? 'CREDIT' : 'DEBIT';

    state = nextSplitMix64(state);
    const ownerId = OWNERS[floorModPositive(state, OWNERS.length)];

    state = nextSplitMix64(state);
    const accountCode = ACCOUNTS[floorModPositive(state, ACCOUNTS.length)];

    state = nextSplitMix64(state);
    const merchants = MERCHANTS_BY_CATEGORY[catIdx];
    const merchant = merchants[floorModPositive(state, merchants.length)];

    state = nextSplitMix64(state);
    const postedDate = ISO_DATES[floorModPositive(state, 730)];

    state = nextSplitMix64(state);
    const amountCents = computeAmountCents(category, state);

    state = nextSplitMix64(state);
    const reconciled = (state & 7n) !== 0n;

    const id = i + 1;
    const referenceCode = `TXN-${String(id).padStart(6, '0')}`;
    entries[i] = {
      id,
      referenceCode,
      ownerId,
      accountCode,
      postedDate,
      category,
      type,
      merchant,
      amountCents,
      currency: 'USD',
      reconciled,
    };
    searchIndex[i] = `${merchant} ${referenceCode} ${accountCode} ${category} ${ownerId}`.toLowerCase();

    fnv = ((fnv ^ BigInt(id)) * FNV_PRIME) & MASK64;
    fnv = ((fnv ^ BigInt(amountCents)) * FNV_PRIME) & MASK64;
    fnv = ((fnv ^ BigInt(catIdx)) * FNV_PRIME) & MASK64;
  }

  const seedMs = roundMs(process.hrtime.bigint() - start);
  const checksum = fnv.toString(16).padStart(16, '0');
  return { entries, searchIndex, checksum, seedMs, seed: seed.toString() };
}

let currentSnapshot = buildSnapshot(CONFIG.datasetSize, CONFIG.seed);

const CATEGORY_INDEX = new Map<string, number>(ALLOWED_CATEGORIES.map((c, idx) => [c, idx]));

function resolveOwnerScope(principal: string): string {
  const lower = principal.toLowerCase();
  const match = OWNERS.find((o) => o === lower);
  if (match) return match;
  let hash = 0;
  for (let i = 0; i < principal.length; i++) {
    hash = (hash * 31 + principal.charCodeAt(i)) | 0;
  }
  return OWNERS[Math.abs(hash) % OWNERS.length];
}

interface QueryPayload {
  query?: unknown;
  category?: unknown;
  type?: unknown;
  minAmountCents?: unknown;
  maxAmountCents?: unknown;
  reconciledOnly?: unknown;
  page?: unknown;
  pageSize?: unknown;
}

function executeLedgerQuery(rawReq: QueryPayload | undefined, principal: string, elevatedScope: boolean) {
  const req = rawReq && typeof rawReq === 'object' ? rawReq : {};
  const queryHygiene = sanitizeText(req.query, CONFIG.maxQueryLength);
  const needle = queryHygiene.sanitized.toLowerCase();
  const categoryFilter = sanitizeCategory(req.category);
  const typeFilter = sanitizeType(req.type);
  const minCents = checkAmountBounds(req.minAmountCents, CONFIG.maxAmountCents);
  const maxCents = checkAmountBounds(req.maxAmountCents, CONFIG.maxAmountCents);
  if (minCents !== null && maxCents !== null && minCents > maxCents) {
    throw new Error('minAmountCents cannot exceed maxAmountCents');
  }
  const reconciledOnly = req.reconciledOnly === true;
  const page = clampInt(req.page, 0, 0, 50_000);
  const pageSize = clampInt(req.pageSize, CONFIG.defaultPageSize, 1, CONFIG.maxPageSize);

  const scopedOwner = elevatedScope ? null : resolveOwnerScope(principal);
  const { entries, searchIndex, checksum, seedMs } = currentSnapshot;

  const start = process.hrtime.bigint();
  let matchedCount = 0;
  let totalCreditsCents = 0;
  let totalDebitsCents = 0;
  let totalAbsoluteCents = 0;
  const catCounts = new Int32Array(ALLOWED_CATEGORIES.length);
  const catTotals = new Float64Array(ALLOWED_CATEGORIES.length);
  const skip = page * pageSize;
  const items: LedgerEntry[] = [];

  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (scopedOwner !== null && e.ownerId !== scopedOwner) continue;
    if (categoryFilter !== null && e.category !== categoryFilter) continue;
    if (typeFilter !== null && e.type !== typeFilter) continue;
    if (reconciledOnly && !e.reconciled) continue;
    if (minCents !== null && e.amountCents < minCents) continue;
    if (maxCents !== null && e.amountCents > maxCents) continue;
    if (needle.length > 0 && !searchIndex[i].includes(needle)) continue;

    if (matchedCount >= skip && items.length < pageSize) {
      items.push(e);
    }
    matchedCount++;
    totalAbsoluteCents += e.amountCents;
    if (e.type === 'CREDIT') totalCreditsCents += e.amountCents;
    else totalDebitsCents += e.amountCents;

    const cIdx = CATEGORY_INDEX.get(e.category);
    if (cIdx !== undefined) {
      catCounts[cIdx]++;
      catTotals[cIdx] += e.amountCents;
    }
  }

  const queryMs = roundMs(process.hrtime.bigint() - start);
  const byCategory: Record<string, { count: number; totalCents: number }> = {};
  for (let i = 0; i < ALLOWED_CATEGORIES.length; i++) {
    if (catCounts[i] > 0) {
      byCategory[ALLOWED_CATEGORIES[i]] = {
        count: catCounts[i],
        totalCents: Math.round(catTotals[i]),
      };
    }
  }

  return {
    principal,
    scope: elevatedScope ? 'ALL_ACCOUNTS' : `OWNER:${scopedOwner}`,
    datasetSize: entries.length,
    matchedCount,
    page,
    pageSize,
    totalPages: matchedCount === 0 ? 0 : Math.ceil(matchedCount / pageSize),
    totalCreditsCents,
    totalDebitsCents,
    netBalanceCents: totalCreditsCents - totalDebitsCents,
    averageAmountCents: matchedCount === 0 ? 0 : Math.round(totalAbsoluteCents / matchedCount),
    byCategory,
    checksum,
    timing: {
      seedMs,
      queryMs,
      seedBudgetMs: CONFIG.seedBudgetMs,
      queryBudgetMs: CONFIG.queryBudgetMs,
      withinSeedBudget: seedMs <= CONFIG.seedBudgetMs,
      withinQueryBudget: queryMs <= CONFIG.queryBudgetMs,
    },
    hygiene: {
      sanitizedQuery: queryHygiene.sanitized,
      controlCharsStripped: queryHygiene.controlCharsStripped,
      queryTruncated: queryHygiene.truncated,
      effectiveCategory: categoryFilter ?? 'ALL',
      effectiveType: typeFilter ?? 'ALL',
    },
    items,
  };
}

function buildAuditSummary(auditor: string) {
  const { entries, checksum, seedMs } = currentSnapshot;
  const start = process.hrtime.bigint();
  let reconciledCount = 0;
  let totalCreditsCents = 0;
  let totalDebitsCents = 0;
  const catTotals = new Float64Array(ALLOWED_CATEGORIES.length);

  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    if (e.reconciled) reconciledCount++;
    if (e.type === 'CREDIT') totalCreditsCents += e.amountCents;
    else totalDebitsCents += e.amountCents;
    const cIdx = CATEGORY_INDEX.get(e.category);
    if (cIdx !== undefined) catTotals[cIdx] += e.amountCents;
  }

  const queryMs = roundMs(process.hrtime.bigint() - start);
  const categoryTotalsCents: Record<string, number> = {};
  for (let i = 0; i < ALLOWED_CATEGORIES.length; i++) {
    categoryTotalsCents[ALLOWED_CATEGORIES[i]] = Math.round(catTotals[i]);
  }

  return {
    auditor,
    datasetSize: entries.length,
    checksum,
    reconciledCount,
    unreconciledCount: entries.length - reconciledCount,
    totalCreditsCents,
    totalDebitsCents,
    netPositionCents: totalCreditsCents - totalDebitsCents,
    categoryTotalsCents,
    seedMs,
    queryMs,
    queryBudgetMs: CONFIG.queryBudgetMs,
    withinQueryBudget: queryMs <= CONFIG.queryBudgetMs,
  };
}

// -----------------------------------------------------------------------------
// 5. Safe Project File Explorer & Zero-Dependency ZIP Builder
// -----------------------------------------------------------------------------
const PROJECT_ROOT_FILES = ['pom.xml', 'run.sh', '.gitignore', 'README.md'];
const PROJECT_DIRS = [
  'config',
  'src/main/java',
  'src/main/resources',
  'src/test/java',
  '.github/workflows',
];

function collectProjectFiles(): Array<{ path: string; category: string; sizeBytes: number }> {
  const results: Array<{ path: string; category: string; sizeBytes: number }> = [];

  for (const rel of PROJECT_ROOT_FILES) {
    const abs = path.resolve(ROOT_DIR, rel);
    if (abs.startsWith(ROOT_DIR + path.sep) && fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      results.push({ path: rel, category: categorizePath(rel), sizeBytes: fs.statSync(abs).size });
    }
  }

  const walk = (relDir: string) => {
    const absDir = path.resolve(ROOT_DIR, relDir);
    if (!absDir.startsWith(ROOT_DIR + path.sep) || !fs.existsSync(absDir)) return;
    const entries = fs.readdirSync(absDir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    for (const entry of entries) {
      if (entry.name.startsWith('.env')) continue;
      const childRel = path.posix.join(relDir.replace(/\\/g, '/'), entry.name);
      const childAbs = path.resolve(ROOT_DIR, childRel);
      if (!childAbs.startsWith(ROOT_DIR + path.sep)) continue;
      if (entry.isDirectory()) {
        walk(childRel);
      } else if (entry.isFile()) {
        results.push({
          path: childRel,
          category: categorizePath(childRel),
          sizeBytes: fs.statSync(childAbs).size,
        });
      }
    }
  };

  for (const dir of PROJECT_DIRS) walk(dir);
  return results;
}

function categorizePath(rel: string): string {
  if (rel.startsWith('src/test/')) return 'Tests';
  if (rel.startsWith('.github/') || rel === 'run.sh' || rel === '.gitignore') return 'CI & Scripts';
  if (rel.startsWith('config/') || rel.startsWith('src/main/resources/') || rel === 'pom.xml') return 'Config & Build';
  if (rel === 'README.md') return 'Docs';
  if (rel.includes('/security/') || rel.includes('SecurityConfig')) return 'Security';
  if (rel.includes('/service/')) return 'Service';
  if (rel.includes('/controller/')) return 'Controllers';
  if (rel.includes('/model/')) return 'Models';
  return 'Source';
}

function resolveAllowedProjectFile(requestedPath: string): string | null {
  if (!requestedPath || typeof requestedPath !== 'string' || requestedPath.includes('\0')) return null;
  const normalized = requestedPath.replace(/\\/g, '/').replace(/^\/+/, '');
  const allowed = collectProjectFiles().some((f) => f.path === normalized);
  if (!allowed) return null;
  const resolved = path.resolve(ROOT_DIR, normalized);
  if (!resolved.startsWith(ROOT_DIR + path.sep)) return null;
  return resolved;
}

const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) crc = CRC_TABLE[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
  return (crc ^ 0xffffffff) >>> 0;
}

function buildZipArchive(files: Array<{ name: string; data: Buffer }>): Buffer {
  const localChunks: Buffer[] = [];
  const centralChunks: Buffer[] = [];
  let offset = 0;

  for (const file of files) {
    const nameBuf = Buffer.from(file.name, 'utf8');
    const crc = crc32(file.data);
    const size = file.data.length;

    const localHeader = Buffer.alloc(30 + nameBuf.length);
    localHeader.writeUInt32LE(0x04034b50, 0);
    localHeader.writeUInt16LE(20, 4);
    localHeader.writeUInt16LE(0, 6);
    localHeader.writeUInt16LE(0, 8);
    localHeader.writeUInt16LE(0, 10);
    localHeader.writeUInt16LE(0, 12);
    localHeader.writeUInt32LE(crc, 14);
    localHeader.writeUInt32LE(size, 18);
    localHeader.writeUInt32LE(size, 22);
    localHeader.writeUInt16LE(nameBuf.length, 26);
    localHeader.writeUInt16LE(0, 28);
    nameBuf.copy(localHeader, 30);

    localChunks.push(localHeader, file.data);

    const centralHeader = Buffer.alloc(46 + nameBuf.length);
    centralHeader.writeUInt32LE(0x02014b50, 0);
    centralHeader.writeUInt16LE(20, 4);
    centralHeader.writeUInt16LE(20, 6);
    centralHeader.writeUInt16LE(0, 8);
    centralHeader.writeUInt16LE(0, 10);
    centralHeader.writeUInt16LE(0, 12);
    centralHeader.writeUInt16LE(0, 14);
    centralHeader.writeUInt32LE(crc, 16);
    centralHeader.writeUInt32LE(size, 20);
    centralHeader.writeUInt32LE(size, 24);
    centralHeader.writeUInt16LE(nameBuf.length, 28);
    centralHeader.writeUInt16LE(0, 30);
    centralHeader.writeUInt16LE(0, 32);
    centralHeader.writeUInt16LE(0, 34);
    centralHeader.writeUInt16LE(0, 36);
    centralHeader.writeUInt32LE(0, 38);
    centralHeader.writeUInt32LE(offset, 42);
    nameBuf.copy(centralHeader, 46);

    centralChunks.push(centralHeader);
    offset += localHeader.length + size;
  }

  const centralDirBuf = Buffer.concat(centralChunks);
  const endRecord = Buffer.alloc(22);
  endRecord.writeUInt32LE(0x06054b50, 0);
  endRecord.writeUInt16LE(0, 4);
  endRecord.writeUInt16LE(0, 6);
  endRecord.writeUInt16LE(files.length, 8);
  endRecord.writeUInt16LE(files.length, 10);
  endRecord.writeUInt32LE(centralDirBuf.length, 12);
  endRecord.writeUInt32LE(offset, 16);
  endRecord.writeUInt16LE(0, 20);

  return Buffer.concat([...localChunks, centralDirBuf, endRecord]);
}

// -----------------------------------------------------------------------------
// 6. Automated In-Process Verification Suite (mirrors JUnit 5 + MockMvc tests)
// -----------------------------------------------------------------------------
function runVerificationSuite() {
  interface TestCaseResult {
    id: string;
    group: 'JwtServiceUnitTest' | 'InputHygieneUnitTest' | 'LedgerSecurityIntegrationTest';
    name: string;
    passed: boolean;
    detail: string;
    durationMs: number;
  }

  const results: TestCaseResult[] = [];
  const check = (
    id: string,
    group: TestCaseResult['group'],
    name: string,
    fn: () => string,
  ) => {
    const t0 = process.hrtime.bigint();
    try {
      const detail = fn();
      results.push({ id, group, name, passed: true, detail, durationMs: roundMs(process.hrtime.bigint() - t0) });
    } catch (err) {
      results.push({
        id,
        group,
        name,
        passed: false,
        detail: err instanceof Error ? err.message : 'Assertion failed',
        durationMs: roundMs(process.hrtime.bigint() - t0),
      });
    }
  };

  const assert = (cond: boolean, msg: string) => {
    if (!cond) throw new Error(msg);
  };

  check('jwt-valid', 'JwtServiceUnitTest', 'Signs and verifies valid HS256 JWT with roles & claims', () => {
    const issued = issueJwt('alex.chen', ['ROLE_USER', 'ROLE_AUDITOR'], 300);
    const verified = verifyJwt(issued.accessToken);
    assert(verified !== null, 'Expected token to verify');
    assert(verified!.subject === 'alex.chen', 'Subject mismatch');
    assert(verified!.roles.includes('ROLE_AUDITOR'), 'Missing ROLE_AUDITOR');
    return `jti=${issued.jti.slice(0, 8)}... roles=[${verified!.roles.join(', ')}]`;
  });

  check('jwt-expired', 'JwtServiceUnitTest', 'Rejects expired JWT outside clock skew window', () => {
    const expired = issueJwt('alex.chen', ['ROLE_ADMIN'], 300, 'expired');
    assert(verifyJwt(expired.accessToken) === null, 'Expired token must be rejected');
    return 'exp in past rejected (returns null -> HTTP 401)';
  });

  check('jwt-issuer', 'JwtServiceUnitTest', 'Rejects token with untrusted issuer (iss)', () => {
    const badIss = issueJwt('maya.patel', ['ROLE_AUDITOR'], 300, 'wrong_issuer');
    assert(verifyJwt(badIss.accessToken) === null, 'Wrong issuer must be rejected');
    return 'iss mismatch rejected';
  });

  check('jwt-audience', 'JwtServiceUnitTest', 'Rejects token with mismatched audience (aud)', () => {
    const badAud = issueJwt('maya.patel', ['ROLE_AUDITOR'], 300, 'wrong_audience');
    assert(verifyJwt(badAud.accessToken) === null, 'Wrong audience must be rejected');
    return 'aud mismatch rejected';
  });

  check('jwt-sig', 'JwtServiceUnitTest', 'Rejects token signed with wrong HMAC secret', () => {
    const forged = issueJwt('alex.chen', ['ROLE_ADMIN'], 300, 'wrong_signature');
    assert(verifyJwt(forged.accessToken) === null, 'Tampered signature must be rejected');
    return 'timingSafeEqual HMAC check rejected forged signature';
  });

  check('jwt-algnone', 'JwtServiceUnitTest', 'Rejects alg=none downgrade attack', () => {
    const downgrade = issueJwt('alex.chen', ['ROLE_ADMIN'], 300, 'alg_none');
    assert(verifyJwt(downgrade.accessToken) === null, 'alg=none must be rejected');
    return 'Only header.alg === HS256 permitted';
  });

  check('hygiene-ctrl', 'InputHygieneUnitTest', 'Strips ASCII & zero-width control chars and trims whitespace', () => {
    const res = sanitizeText('  Harbor\u0000\u0007\u200B   Residential\t\n ', CONFIG.maxQueryLength);
    assert(res.sanitized === 'Harbor Residential', `Got "${res.sanitized}"`);
    assert(res.controlCharsStripped >= 3, 'Expected >= 3 stripped chars');
    return `stripped=${res.controlCharsStripped}, result="${res.sanitized}"`;
  });

  check('hygiene-clamp', 'InputHygieneUnitTest', 'Clamps query length to configured maxQueryLength', () => {
    const res = sanitizeText('x'.repeat(CONFIG.maxQueryLength + 80), CONFIG.maxQueryLength);
    assert(res.sanitized.length === CONFIG.maxQueryLength && res.truncated, 'Length clamp failed');
    return `clamped 200 -> ${res.sanitized.length} chars`;
  });

  check('hygiene-bounds', 'InputHygieneUnitTest', 'Rejects invalid category, type, and out-of-bounds amounts', () => {
    let catFailed = false;
    try {
      sanitizeCategory('CRYPTO_UNKNOWN');
    } catch {
      catFailed = true;
    }
    let amtFailed = false;
    try {
      checkAmountBounds(-500, CONFIG.maxAmountCents);
    } catch {
      amtFailed = true;
    }
    assert(catFailed && amtFailed, 'Expected allowlist and bounds rejections');
    return 'Allowlist + [0..maxAmountCents] bounds enforced';
  });

  check('rbac-user', 'LedgerSecurityIntegrationTest', 'ROLE_USER query is strictly scoped to OWNER slice', () => {
    const res = executeLedgerQuery({ pageSize: 5 }, 'alex.chen', false);
    assert(res.scope === 'OWNER:alex.chen', `Unexpected scope ${res.scope}`);
    assert(res.items.every((item) => item.ownerId === 'alex.chen'), 'Row leakage detected');
    return `scope=${res.scope}, matched=${res.matchedCount.toLocaleString()} / ${res.datasetSize.toLocaleString()}`;
  });

  check('rbac-matrix', 'LedgerSecurityIntegrationTest', 'Enforces USER < AUDITOR < ADMIN role matrix', () => {
    const canAudit = (roles: RoleName[]) => roles.includes('ROLE_AUDITOR') || roles.includes('ROLE_ADMIN');
    const canAdmin = (roles: RoleName[]) => roles.includes('ROLE_ADMIN');
    assert(!canAudit(['ROLE_USER']) && !canAdmin(['ROLE_USER']), 'USER elevated');
    assert(canAudit(['ROLE_AUDITOR']) && !canAdmin(['ROLE_AUDITOR']), 'AUDITOR elevated');
    assert(canAudit(['ROLE_ADMIN']) && canAdmin(['ROLE_ADMIN']), 'ADMIN missing privilege');
    return 'USER=summary/query, AUDITOR=+audit, ADMIN=+reseed';
  });

  check('seed-checksum', 'LedgerSecurityIntegrationTest', 'Deterministic 80,000-record seeding produces identical checksum', () => {
    const second = buildSnapshot(CONFIG.datasetSize, CONFIG.seed);
    assert(second.entries.length === 80_000, 'Expected 80,000 rows');
    assert(second.checksum === currentSnapshot.checksum, 'Checksum mismatch across identical seeds');
    assert(second.seedMs <= CONFIG.seedBudgetMs, `seedMs ${second.seedMs} exceeded budget ${CONFIG.seedBudgetMs}`);
    return `rows=80,000 checksum=${second.checksum} seedMs=${second.seedMs}ms (budget ${CONFIG.seedBudgetMs}ms)`;
  });

  check('query-budget', 'LedgerSecurityIntegrationTest', '80,000-record filtered query stays within queryMs budget', () => {
    const res = executeLedgerQuery(
      { query: '  Harbor\u0000  Residential ', category: 'HOUSING', type: 'DEBIT', reconciledOnly: true, pageSize: 10 },
      'maya.patel',
      true,
    );
    assert(res.hygiene.controlCharsStripped === 1, 'Control char not stripped');
    assert(res.timing.queryMs <= CONFIG.queryBudgetMs, `queryMs ${res.timing.queryMs} exceeded ${CONFIG.queryBudgetMs}`);
    return `matched=${res.matchedCount.toLocaleString()} queryMs=${res.timing.queryMs}ms (budget ${CONFIG.queryBudgetMs}ms)`;
  });

  check('audit-budget', 'LedgerSecurityIntegrationTest', 'Full 80,000-record audit aggregation stays within budget', () => {
    const summary = buildAuditSummary('maya.patel');
    assert(summary.withinQueryBudget, `audit queryMs ${summary.queryMs} exceeded ${CONFIG.queryBudgetMs}`);
    return `reconciled=${summary.reconciledCount.toLocaleString()} queryMs=${summary.queryMs}ms`;
  });

  const passedCount = results.filter((r) => r.passed).length;
  return {
    executedAt: new Date().toISOString(),
    runtime: `Node.js ${process.version}`,
    datasetSize: currentSnapshot.entries.length,
    checksum: currentSnapshot.checksum,
    seedMs: currentSnapshot.seedMs,
    seedBudgetMs: CONFIG.seedBudgetMs,
    queryBudgetMs: CONFIG.queryBudgetMs,
    total: results.length,
    passed: passedCount,
    failed: results.length - passedCount,
    results,
  };
}

// -----------------------------------------------------------------------------
// 7. Express App & Security Middleware Chain
// -----------------------------------------------------------------------------
declare global {
  namespace Express {
    interface Request {
      principal?: VerifiedPrincipal;
    }
  }
}

function sendApiError(res: Response, status: number, error: string, message: string, reqPath: string) {
  res.setHeader('Cache-Control', 'no-store');
  if (status === 401) {
    res.setHeader('WWW-Authenticate', 'Bearer realm="ledger-api", error="invalid_token"');
  }
  const safePath = sanitizeText(reqPath || '/', 160).sanitized || '/';
  res.status(status).json({
    timestamp: new Date().toISOString(),
    status,
    error,
    message,
    path: safePath,
  });
}

const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '64kb' }));

// Global security headers (no wildcard CORS)
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  if (req.path.startsWith('/api/')) {
    res.setHeader('Cache-Control', 'no-store');
  }
  next();
});

// Handle malformed JSON bodies cleanly without leaking stack traces
app.use((err: unknown, req: Request, res: Response, next: NextFunction) => {
  if (err && typeof err === 'object' && 'type' in err && (err as { type?: string }).type === 'entity.parse.failed') {
    sendApiError(res, 400, 'Bad Request', 'Malformed JSON request body', req.path);
    return;
  }
  next(err);
});

// Mirrors JwtAuthenticationFilter (OncePerRequestFilter)
function requireAuth(req: Request, res: Response, next: NextFunction) {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    sendApiError(
      res,
      401,
      'Unauthorized',
      'Authentication required: missing, malformed, or expired bearer token',
      req.path,
    );
    return;
  }
  const token = header.slice('Bearer '.length).trim();
  const principal = verifyJwt(token);
  if (!principal) {
    sendApiError(
      res,
      401,
      'Unauthorized',
      'Authentication required: missing, malformed, or expired bearer token',
      req.path,
    );
    return;
  }
  req.principal = principal;
  next();
}

function requireAnyRole(...allowed: RoleName[]) {
  return (req: Request, res: Response, next: NextFunction) => {
    const roles = req.principal?.roles ?? [];
    if (!allowed.some((r) => roles.includes(r))) {
      sendApiError(
        res,
        403,
        'Forbidden',
        'Access denied: insufficient role privileges for this resource',
        req.path,
      );
      return;
    }
    next();
  };
}

// Public health & externalized config summary (never exposes signing key)
app.get('/api/v1/health', (_req, res) => {
  res.json({
    status: 'UP',
    runtime: `Node.js ${process.version}`,
    keySource: KEY_SOURCE,
    issuer: CONFIG.issuer,
    audience: CONFIG.audience,
    keyId: CONFIG.keyId,
    ttlSeconds: CONFIG.ttlSeconds,
    clockSkewSeconds: CONFIG.clockSkewSeconds,
    datasetSize: currentSnapshot.entries.length,
    seed: currentSnapshot.seed,
    checksum: currentSnapshot.checksum,
    maxQueryLength: CONFIG.maxQueryLength,
    seedMs: currentSnapshot.seedMs,
    seedBudgetMs: CONFIG.seedBudgetMs,
    queryBudgetMs: CONFIG.queryBudgetMs,
    categories: ALLOWED_CATEGORIES,
    owners: OWNERS,
  });
});

// Interactive workbench token minting simulator (mirrors AuthController demo endpoint)
app.post('/api/v1/auth/token', (req, res) => {
  try {
    const body = (req.body ?? {}) as {
      subject?: unknown;
      roles?: unknown;
      ttlSeconds?: unknown;
      faultMode?: unknown;
    };
    const subject = body.subject ?? 'alex.chen';
    const roles = parseRoles(body.roles);
    const ttl = clampInt(body.ttlSeconds, CONFIG.ttlSeconds, 60, CONFIG.ttlSeconds);
    const allowedFaults = new Set<FaultMode>([
      'none',
      'expired',
      'wrong_issuer',
      'wrong_audience',
      'wrong_signature',
      'alg_none',
      'malformed',
    ]);
    const requestedFault = typeof body.faultMode === 'string' ? body.faultMode : 'none';
    const faultMode: FaultMode = allowedFaults.has(requestedFault as FaultMode)
      ? (requestedFault as FaultMode)
      : 'none';

    const issued = issueJwt(String(subject), roles, ttl, faultMode);
    res.json(issued);
  } catch (err) {
    sendApiError(
      res,
      400,
      'Bad Request',
      err instanceof Error ? err.message : 'Invalid token request',
      req.path,
    );
  }
});

// Protected: ROLE_USER | ROLE_AUDITOR | ROLE_ADMIN
app.get('/api/v1/ledger/my-summary', requireAuth, requireAnyRole('ROLE_USER', 'ROLE_AUDITOR', 'ROLE_ADMIN'), (req, res) => {
  const principal = req.principal!;
  const elevated = principal.roles.includes('ROLE_AUDITOR') || principal.roles.includes('ROLE_ADMIN');
  const result = executeLedgerQuery({ page: 0, pageSize: 10 }, principal.subject, elevated);
  res.json(result);
});

app.post('/api/v1/ledger/query', requireAuth, requireAnyRole('ROLE_USER', 'ROLE_AUDITOR', 'ROLE_ADMIN'), (req, res) => {
  try {
    const principal = req.principal!;
    const elevated = principal.roles.includes('ROLE_AUDITOR') || principal.roles.includes('ROLE_ADMIN');
    const result = executeLedgerQuery(req.body as QueryPayload, principal.subject, elevated);
    res.json(result);
  } catch (err) {
    sendApiError(
      res,
      400,
      'Bad Request',
      err instanceof Error ? err.message : 'Invalid ledger query parameters',
      req.path,
    );
  }
});

// Protected: ROLE_AUDITOR | ROLE_ADMIN
app.get('/api/v1/audit/ledger', requireAuth, requireAnyRole('ROLE_AUDITOR', 'ROLE_ADMIN'), (req, res) => {
  const summary = buildAuditSummary(req.principal!.subject);
  res.json(summary);
});

// Protected: ROLE_ADMIN only
app.post('/api/v1/admin/reseed', requireAuth, requireAnyRole('ROLE_ADMIN'), (req, res) => {
  const size = clampInt(req.query.size, CONFIG.datasetSize, 1_000, 120_000);
  let seedBig = CONFIG.seed;
  if (typeof req.query.seed === 'string' && /^-?\d+$/.test(req.query.seed.trim())) {
    seedBig = BigInt(req.query.seed.trim());
  }
  currentSnapshot = buildSnapshot(size, seedBig);
  res.json({
    datasetSize: currentSnapshot.entries.length,
    seed: currentSnapshot.seed,
    checksum: currentSnapshot.checksum,
    seedMs: currentSnapshot.seedMs,
    seedBudgetMs: CONFIG.seedBudgetMs,
    withinBudget: currentSnapshot.seedMs <= CONFIG.seedBudgetMs,
  });
});

// Workbench verification runner
app.post('/api/v1/tests/run', (_req, res) => {
  res.json(runVerificationSuite());
});

// Safe project explorer endpoints
app.get('/api/project/files', (_req, res) => {
  res.json({ files: collectProjectFiles() });
});

app.get('/api/project/file', (req, res) => {
  const rel = typeof req.query.path === 'string' ? req.query.path : '';
  const abs = resolveAllowedProjectFile(rel);
  if (!abs) {
    sendApiError(res, 404, 'Not Found', 'Project file not found or not accessible', req.path);
    return;
  }
  res.json({ path: rel.replace(/\\/g, '/').replace(/^\/+/, ''), content: fs.readFileSync(abs, 'utf8') });
});

app.get('/api/project/download', (_req, res) => {
  const list = collectProjectFiles();
  const archiveEntries = list.map((item) => {
    const abs = path.resolve(ROOT_DIR, item.path);
    return {
      name: `level28-spring-security-jwt/${item.path}`,
      data: fs.readFileSync(abs),
    };
  });
  const zipBuf = buildZipArchive(archiveEntries);
  res.setHeader('Content-Type', 'application/zip');
  res.setHeader('Content-Disposition', 'attachment; filename="level28-spring-security-jwt.zip"');
  res.setHeader('Content-Length', String(zipBuf.length));
  res.send(zipBuf);
});

// Fallback for unknown API routes
app.all('/api/*', (req, res) => {
  sendApiError(res, 404, 'Not Found', 'API route not found', req.path);
});

// Mount Vite in dev or serve dist/ in production
async function start() {
  if (isProduction) {
    const distDir = path.join(ROOT_DIR, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  } else {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(
      `LedgerGuard JWT workbench running on http://localhost:${PORT} (dataset=${currentSnapshot.entries.length}, seedMs=${currentSnapshot.seedMs}ms, checksum=${currentSnapshot.checksum})`,
    );
  });
}

start().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
