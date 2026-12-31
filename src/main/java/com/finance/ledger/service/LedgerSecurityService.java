package com.finance.ledger.service;

import com.finance.ledger.config.JwtProperties;
import com.finance.ledger.model.AuditSummaryResponse;
import com.finance.ledger.model.LedgerEntry;
import com.finance.ledger.model.LedgerQueryRequest;
import com.finance.ledger.model.LedgerQueryResponse;
import com.finance.ledger.security.InputHygiene;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.springframework.stereotype.Service;

/**
 * Deterministic 80,000-record personal finance ledger engine with strict input hygiene
 * and System.nanoTime() seedMs / queryMs performance measurements.
 */
@Service
public class LedgerSecurityService {

    private static final String[] CATEGORIES = {
            "HOUSING", "GROCERIES", "PAYROLL", "UTILITIES", "TRANSPORT",
            "HEALTHCARE", "SOFTWARE", "INVESTMENT", "DINING", "INSURANCE"
    };

    private static final String[] ACCOUNTS = {
            "CHK-01", "SAV-02", "CRD-03", "INV-04", "TAX-05"
    };

    private static final String[] OWNERS = {
            "alex.chen", "maya.patel", "liam.brooks", "sofia.diaz", "noah.kim"
    };

    private static final String[][] MERCHANTS_BY_CATEGORY = {
            {"Harbor Residential", "City Mortgage Corp", "Oakview Property", "Metro Lease Co"},
            {"FreshField Market", "Greenleaf Grocers", "Corner Pantry", "Valley Organic"},
            {"Acme Cloud Payroll", "Northstar Systems", "Direct Deposit", "Quarterly Bonus"},
            {"Pacific Electric", "ClearWater Municipal", "FiberNet Broadband", "Metro Gas Utility"},
            {"Regional Rail Pass", "City Transit Hub", "Apex Fuel Station", "Urban EV Charge"},
            {"St. Jude Pharmacy", "Harbor Clinic", "VisionCare Plus", "Wellness Lab"},
            {"GitHub Enterprise", "CloudHost Services", "JetBrains Tools", "PasswordVault Pro"},
            {"Index ETF AutoBuy", "Treasury Direct", "Dividend Reinvest", "Retirement 401k"},
            {"Bistro Botanica", "Roast Coffee Co", "Harbor Noodle Bar", "Market Bakery"},
            {"Shield Auto Policy", "HomeGuard Mutual", "HealthBridge Plan", "TermLife Direct"}
    };

    private static final LocalDate BASE_DATE = LocalDate.of(2025, 1, 1);

    private final JwtProperties.Ledger config;
    private final AtomicReference<DatasetSnapshot> snapshotRef = new AtomicReference<>();

    public LedgerSecurityService(JwtProperties properties) {
        this.config = properties.getLedger();
        this.snapshotRef.set(buildSnapshot(config.getDatasetSize(), config.getSeed()));
    }

    /**
     * Re-seeds the deterministic ledger (ADMIN only via LedgerController) and returns
     * exact elapsed seedMs measured with System.nanoTime().
     */
    public DatasetSnapshot reseed(int recordCount, long seed) {
        int clampedCount = InputHygiene.clampInt(recordCount, config.getDatasetSize(), 1_000, 500_000);
        DatasetSnapshot snapshot = buildSnapshot(clampedCount, seed);
        snapshotRef.set(snapshot);
        return snapshot;
    }

    public DatasetSnapshot currentSnapshot() {
        return snapshotRef.get();
    }

    /**
     * Executes input-hygiene checks, owner/role scoping, filtering, and aggregation
     * against the 80,000-record dataset with System.nanoTime() queryMs timing.
     */
    public LedgerQueryResponse query(LedgerQueryRequest rawRequest, String principal, boolean elevatedScope) {
        LedgerQueryRequest request = rawRequest == null
                ? new LedgerQueryRequest(null, null, null, null, null, null, null, null)
                : rawRequest;

        InputHygiene.HygieneResult queryHygiene =
                InputHygiene.sanitizeText(request.query(), config.getMaxQueryLength());
        String sanitizedQuery = queryHygiene.sanitized();
        String needle = sanitizedQuery.toLowerCase(Locale.ROOT);

        String categoryFilter = InputHygiene.sanitizeCategory(request.category());
        String typeFilter = InputHygiene.sanitizeType(request.type());
        Long minCents = InputHygiene.checkAmountBounds(request.minAmountCents(), config.getMaxAmountCents());
        Long maxCents = InputHygiene.checkAmountBounds(request.maxAmountCents(), config.getMaxAmountCents());
        if (minCents != null && maxCents != null && minCents > maxCents) {
            throw new IllegalArgumentException("minAmountCents cannot exceed maxAmountCents");
        }
        boolean reconciledOnly = Boolean.TRUE.equals(request.reconciledOnly());
        int page = InputHygiene.clampInt(request.page(), 0, 0, 50_000);
        int pageSize = InputHygiene.clampInt(request.pageSize(), config.getDefaultPageSize(), 1, config.getMaxPageSize());

        DatasetSnapshot snapshot = snapshotRef.get();
        List<LedgerEntry> entries = snapshot.entries();
        String scopedOwner = elevatedScope ? null : resolveOwnerScope(principal);

        long startNanos = System.nanoTime();

        int matchedCount = 0;
        long totalCreditsCents = 0L;
        long totalDebitsCents = 0L;
        long totalAbsoluteCents = 0L;

        int[] catCounts = new int[CATEGORIES.length];
        long[] catTotals = new long[CATEGORIES.length];

        int skip = page * pageSize;
        List<LedgerEntry> pageItems = new ArrayList<>(pageSize);

        for (int i = 0; i < entries.size(); i++) {
            LedgerEntry entry = entries.get(i);
            if (scopedOwner != null && !entry.ownerId().equals(scopedOwner)) {
                continue;
            }
            if (categoryFilter != null && !entry.category().equals(categoryFilter)) {
                continue;
            }
            if (typeFilter != null && !entry.type().equals(typeFilter)) {
                continue;
            }
            if (reconciledOnly && !entry.reconciled()) {
                continue;
            }
            if (minCents != null && entry.amountCents() < minCents) {
                continue;
            }
            if (maxCents != null && entry.amountCents() > maxCents) {
                continue;
            }
            if (!needle.isEmpty()) {
                boolean matchesText = entry.merchant().toLowerCase(Locale.ROOT).contains(needle)
                        || entry.referenceCode().toLowerCase(Locale.ROOT).contains(needle)
                        || entry.accountCode().toLowerCase(Locale.ROOT).contains(needle)
                        || entry.category().toLowerCase(Locale.ROOT).contains(needle)
                        || entry.ownerId().toLowerCase(Locale.ROOT).contains(needle);
                if (!matchesText) {
                    continue;
                }
            }

            if (matchedCount >= skip && pageItems.size() < pageSize) {
                pageItems.add(entry);
            }
            matchedCount++;
            totalAbsoluteCents += entry.amountCents();
            if ("CREDIT".equals(entry.type())) {
                totalCreditsCents += entry.amountCents();
            } else {
                totalDebitsCents += entry.amountCents();
            }

            int catIdx = categoryIndex(entry.category());
            if (catIdx >= 0) {
                catCounts[catIdx]++;
                catTotals[catIdx] += entry.amountCents();
            }
        }

        double queryMs = roundMs(System.nanoTime() - startNanos);

        Map<String, LedgerQueryResponse.CategoryAggregate> byCategory = new LinkedHashMap<>();
        for (int i = 0; i < CATEGORIES.length; i++) {
            if (catCounts[i] > 0) {
                byCategory.put(CATEGORIES[i], new LedgerQueryResponse.CategoryAggregate(catCounts[i], catTotals[i]));
            }
        }

        int totalPages = matchedCount == 0 ? 0 : (int) Math.ceil((double) matchedCount / pageSize);
        long averageAmountCents = matchedCount == 0 ? 0L : totalAbsoluteCents / matchedCount;

        return new LedgerQueryResponse(
                principal,
                elevatedScope ? "ALL_ACCOUNTS" : "OWNER:" + scopedOwner,
                entries.size(),
                matchedCount,
                page,
                pageSize,
                totalPages,
                totalCreditsCents,
                totalDebitsCents,
                totalCreditsCents - totalDebitsCents,
                averageAmountCents,
                byCategory,
                snapshot.checksum(),
                new LedgerQueryResponse.TimingMetrics(
                        snapshot.seedMs(),
                        queryMs,
                        config.getSeedBudgetMs(),
                        config.getQueryBudgetMs(),
                        snapshot.seedMs() <= config.getSeedBudgetMs(),
                        queryMs <= config.getQueryBudgetMs()
                ),
                new LedgerQueryResponse.HygieneSummary(
                        sanitizedQuery,
                        queryHygiene.controlCharsStripped(),
                        queryHygiene.truncated(),
                        categoryFilter == null ? "ALL" : categoryFilter,
                        typeFilter == null ? "ALL" : typeFilter
                ),
                pageItems
        );
    }

    public AuditSummaryResponse buildAuditSummary(String auditor) {
        DatasetSnapshot snapshot = snapshotRef.get();
        List<LedgerEntry> entries = snapshot.entries();
        long startNanos = System.nanoTime();

        int reconciledCount = 0;
        long totalCreditsCents = 0L;
        long totalDebitsCents = 0L;
        long[] catTotals = new long[CATEGORIES.length];

        for (LedgerEntry entry : entries) {
            if (entry.reconciled()) {
                reconciledCount++;
            }
            if ("CREDIT".equals(entry.type())) {
                totalCreditsCents += entry.amountCents();
            } else {
                totalDebitsCents += entry.amountCents();
            }
            int idx = categoryIndex(entry.category());
            if (idx >= 0) {
                catTotals[idx] += entry.amountCents();
            }
        }

        double queryMs = roundMs(System.nanoTime() - startNanos);
        Map<String, Long> categoryTotals = new LinkedHashMap<>();
        for (int i = 0; i < CATEGORIES.length; i++) {
            categoryTotals.put(CATEGORIES[i], catTotals[i]);
        }

        return new AuditSummaryResponse(
                auditor,
                entries.size(),
                snapshot.checksum(),
                reconciledCount,
                entries.size() - reconciledCount,
                totalCreditsCents,
                totalDebitsCents,
                totalCreditsCents - totalDebitsCents,
                categoryTotals,
                snapshot.seedMs(),
                queryMs,
                queryMs <= config.getQueryBudgetMs()
        );
    }

    private DatasetSnapshot buildSnapshot(int count, long seed) {
        long startNanos = System.nanoTime();
        List<LedgerEntry> list = new ArrayList<>(count);
        long state = seed;
        long fnv = 0xcbf29ce484222325L;

        for (int i = 0; i < count; i++) {
            state = nextSplitMix64(state);
            int catIdx = (int) (Math.floorMod(state, CATEGORIES.length));
            String category = CATEGORIES[catIdx];

            state = nextSplitMix64(state);
            String type = ("PAYROLL".equals(category) || "INVESTMENT".equals(category) && (state & 3L) != 0L)
                    ? "CREDIT"
                    : "DEBIT";

            state = nextSplitMix64(state);
            String owner = OWNERS[(int) Math.floorMod(state, OWNERS.length)];

            state = nextSplitMix64(state);
            String account = ACCOUNTS[(int) Math.floorMod(state, ACCOUNTS.length)];

            state = nextSplitMix64(state);
            String[] merchants = MERCHANTS_BY_CATEGORY[catIdx];
            String merchant = merchants[(int) Math.floorMod(state, merchants.length)];

            state = nextSplitMix64(state);
            int dayOffset = (int) Math.floorMod(state, 730);
            String postedDate = BASE_DATE.plusDays(dayOffset).toString();

            state = nextSplitMix64(state);
            long amountCents = computeAmountCents(category, state);

            state = nextSplitMix64(state);
            boolean reconciled = (state & 7L) != 0L; // ~87.5% reconciled

            String refCode = String.format("TXN-%06d", i + 1);
            list.add(new LedgerEntry(
                    i + 1L,
                    refCode,
                    owner,
                    account,
                    postedDate,
                    category,
                    type,
                    merchant,
                    amountCents,
                    "USD",
                    reconciled
            ));

            fnv ^= (i + 1L);
            fnv *= 0x100000001b3L;
            fnv ^= amountCents;
            fnv *= 0x100000001b3L;
            fnv ^= catIdx;
            fnv *= 0x100000001b3L;
        }

        double seedMs = roundMs(System.nanoTime() - startNanos);
        String checksum = String.format("%016x", fnv);
        return new DatasetSnapshot(Collections.unmodifiableList(list), checksum, seedMs, seed);
    }

    private static long nextSplitMix64(long x) {
        long z = x + 0x9e3779b97f4a7c15L;
        z = (z ^ (z >>> 30)) * 0xbf58476d1ce4e5b9L;
        z = (z ^ (z >>> 27)) * 0x94d049bb133111ebL;
        return z ^ (z >>> 31);
    }

    private static long computeAmountCents(String category, long rand) {
        long positive = rand & Long.MAX_VALUE;
        return switch (category) {
            case "PAYROLL" -> 220_000L + (positive % 380_000L);
            case "HOUSING" -> 115_000L + (positive % 165_000L);
            case "INVESTMENT" -> 25_000L + (positive % 150_000L);
            case "INSURANCE" -> 12_000L + (positive % 48_000L);
            case "GROCERIES" -> 1_800L + (positive % 26_000L);
            case "DINING" -> 900L + (positive % 11_500L);
            default -> 2_400L + (positive % 32_000L);
        };
    }

    private static String resolveOwnerScope(String principal) {
        for (String owner : OWNERS) {
            if (owner.equalsIgnoreCase(principal)) {
                return owner;
            }
        }
        return OWNERS[Math.floorMod(principal.hashCode(), OWNERS.length)];
    }

    private static int categoryIndex(String category) {
        for (int i = 0; i < CATEGORIES.length; i++) {
            if (CATEGORIES[i].equals(category)) {
                return i;
            }
        }
        return -1;
    }

    private static double roundMs(long nanos) {
        return Math.round((nanos / 1_000_000.0) * 100.0) / 100.0;
    }

    public record DatasetSnapshot(
            List<LedgerEntry> entries,
            String checksum,
            double seedMs,
            long seed
    ) {}
}
