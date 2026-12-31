package com.finance.ledger.model;

import java.util.List;
import java.util.Map;

public record LedgerQueryResponse(
        String principal,
        String scope,
        int datasetSize,
        int matchedCount,
        int page,
        int pageSize,
        int totalPages,
        long totalCreditsCents,
        long totalDebitsCents,
        long netBalanceCents,
        long averageAmountCents,
        Map<String, CategoryAggregate> byCategory,
        String checksum,
        TimingMetrics timing,
        HygieneSummary hygiene,
        List<LedgerEntry> items
) {
    public record CategoryAggregate(int count, long totalCents) {}

    public record TimingMetrics(
            double seedMs,
            double queryMs,
            double seedBudgetMs,
            double queryBudgetMs,
            boolean withinSeedBudget,
            boolean withinQueryBudget
    ) {}

    public record HygieneSummary(
            String sanitizedQuery,
            int controlCharsStripped,
            boolean queryTruncated,
            String effectiveCategory,
            String effectiveType
    ) {}
}
