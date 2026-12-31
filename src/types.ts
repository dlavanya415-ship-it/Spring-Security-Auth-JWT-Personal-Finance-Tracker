export type RoleName = 'ROLE_USER' | 'ROLE_AUDITOR' | 'ROLE_ADMIN';

export type FaultMode =
  | 'none'
  | 'expired'
  | 'wrong_issuer'
  | 'wrong_audience'
  | 'wrong_signature'
  | 'alg_none'
  | 'malformed';

export interface HealthInfo {
  status: string;
  runtime: string;
  keySource: string;
  issuer: string;
  audience: string;
  keyId: string;
  ttlSeconds: number;
  clockSkewSeconds: number;
  datasetSize: number;
  seed: string;
  checksum: string;
  maxQueryLength: number;
  seedMs: number;
  seedBudgetMs: number;
  queryBudgetMs: number;
  categories: string[];
  owners: string[];
}

export interface IssuedTokenResponse {
  accessToken: string;
  tokenType: string;
  jti: string;
  subject: string;
  issuer: string;
  audience: string;
  roles: RoleName[];
  issuedAt: string;
  expiresAt: string;
  faultMode: FaultMode;
}

export interface LedgerEntry {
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

export interface LedgerQueryResponse {
  principal: string;
  scope: string;
  datasetSize: number;
  matchedCount: number;
  page: number;
  pageSize: number;
  totalPages: number;
  totalCreditsCents: number;
  totalDebitsCents: number;
  netBalanceCents: number;
  averageAmountCents: number;
  byCategory: Record<string, { count: number; totalCents: number }>;
  checksum: string;
  timing: {
    seedMs: number;
    queryMs: number;
    seedBudgetMs: number;
    queryBudgetMs: number;
    withinSeedBudget: boolean;
    withinQueryBudget: boolean;
  };
  hygiene: {
    sanitizedQuery: string;
    controlCharsStripped: number;
    queryTruncated: boolean;
    effectiveCategory: string;
    effectiveType: string;
  };
  items: LedgerEntry[];
}

export interface TestCaseResult {
  id: string;
  group: string;
  name: string;
  passed: boolean;
  detail: string;
  durationMs: number;
}

export interface TestSuiteResponse {
  executedAt: string;
  runtime: string;
  datasetSize: number;
  checksum: string;
  seedMs: number;
  seedBudgetMs: number;
  queryBudgetMs: number;
  total: number;
  passed: number;
  failed: number;
  results: TestCaseResult[];
}

export interface ProjectFileMeta {
  path: string;
  category: string;
  sizeBytes: number;
}

export interface EndpointProbeResult {
  endpoint: string;
  method: string;
  status: number;
  elapsedMs: number;
  wwwAuthenticate: string | null;
  cacheControl: string | null;
  body: unknown;
}
