package com.finance.ledger.security;

import java.text.Normalizer;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Pure input hygiene utilities: Unicode normalization, control-character stripping,
 * whitespace collapsing, trimming, length clamping, and numeric bounds checks.
 */
public final class InputHygiene {

    private static final Pattern CONTROL_CHARS = Pattern.compile("[\\p{Cntrl}\\u200B-\\u200F\\u202A-\\u202E\\uFEFF]");
    private static final Pattern MULTI_SPACE = Pattern.compile("\\s+");
    private static final Pattern SAFE_SUBJECT = Pattern.compile("^[a-zA-Z0-9._:@-]{3,64}$");

    private static final Set<String> ALLOWED_CATEGORIES = Set.of(
            "HOUSING", "GROCERIES", "PAYROLL", "UTILITIES", "TRANSPORT",
            "HEALTHCARE", "SOFTWARE", "INVESTMENT", "DINING", "INSURANCE"
    );

    private static final Set<String> ALLOWED_TYPES = Set.of("DEBIT", "CREDIT");

    private InputHygiene() {}

    public static HygieneResult sanitizeText(String raw, int maxLength) {
        if (raw == null) {
            return new HygieneResult("", "", 0, false);
        }
        String normalized = Normalizer.normalize(raw, Normalizer.Form.NFKC);
        int strippedCount = 0;
        StringBuilder withoutControl = new StringBuilder(normalized.length());
        for (int i = 0; i < normalized.length(); i++) {
            char ch = normalized.charAt(i);
            if (CONTROL_CHARS.matcher(String.valueOf(ch)).matches()) {
                strippedCount++;
            } else {
                withoutControl.append(ch);
            }
        }
        String trimmed = MULTI_SPACE.matcher(withoutControl.toString()).replaceAll(" ").trim();
        boolean truncated = trimmed.length() > maxLength;
        String clamped = truncated ? trimmed.substring(0, maxLength).trim() : trimmed;
        return new HygieneResult(raw, clamped, strippedCount, truncated);
    }

    public static String sanitizeSubject(String raw) {
        String cleaned = sanitizeText(raw, 64).sanitized();
        if (!SAFE_SUBJECT.matcher(cleaned).matches()) {
            throw new IllegalArgumentException("Subject must be 3-64 safe characters (alphanumeric or . _ : @ -)");
        }
        return cleaned;
    }

    public static String sanitizeCategory(String raw) {
        String cleaned = sanitizeText(raw, 32).sanitized().toUpperCase();
        if (cleaned.isEmpty() || "ALL".equals(cleaned)) {
            return null;
        }
        if (!ALLOWED_CATEGORIES.contains(cleaned)) {
            throw new IllegalArgumentException("Unsupported ledger category");
        }
        return cleaned;
    }

    public static String sanitizeType(String raw) {
        String cleaned = sanitizeText(raw, 16).sanitized().toUpperCase();
        if (cleaned.isEmpty() || "ALL".equals(cleaned)) {
            return null;
        }
        if (!ALLOWED_TYPES.contains(cleaned)) {
            throw new IllegalArgumentException("Unsupported transaction type");
        }
        return cleaned;
    }

    public static int clampInt(Integer value, int defaultValue, int min, int max) {
        if (value == null) {
            return defaultValue;
        }
        return Math.max(min, Math.min(max, value));
    }

    public static Long checkAmountBounds(Long cents, long maxAmountCents) {
        if (cents == null) {
            return null;
        }
        if (cents < 0 || cents > maxAmountCents) {
            throw new IllegalArgumentException("Amount filter is outside allowed bounds");
        }
        return cents;
    }

    public static Set<String> allowedCategories() {
        return ALLOWED_CATEGORIES;
    }

    public record HygieneResult(
            String original,
            String sanitized,
            int controlCharsStripped,
            boolean truncated
    ) {}
}
