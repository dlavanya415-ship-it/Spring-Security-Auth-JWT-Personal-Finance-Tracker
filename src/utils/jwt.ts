export interface DecodedJwtPreview {
  validStructure: boolean;
  header: Record<string, unknown> | null;
  payload: Record<string, unknown> | null;
  signaturePreview: string;
}

function decodeSegment(seg: string): Record<string, unknown> | null {
  try {
    const padLen = (4 - (seg.length % 4)) % 4;
    const base64 = seg.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat(padLen);
    const decoded = atob(base64);
    const parsed: unknown = JSON.parse(decoded);
    return parsed && typeof parsed === 'object' ? (parsed as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

export function decodeJwtForInspection(token: string): DecodedJwtPreview {
  const parts = token.split('.');
  if (parts.length !== 3) {
    return {
      validStructure: false,
      header: null,
      payload: null,
      signaturePreview: '',
    };
  }
  return {
    validStructure: true,
    header: decodeSegment(parts[0]),
    payload: decodeSegment(parts[1]),
    signaturePreview: parts[2] || '(empty signature)',
  };
}

export function formatUsd(cents: number): string {
  const dollars = cents / 100;
  return new Intl.NumberFormat('en-US', {
    style: 'currency',
    currency: 'USD',
    maximumFractionDigits: 2,
  }).format(dollars);
}

export function formatCompactBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1024).toFixed(1)} KB`;
}
