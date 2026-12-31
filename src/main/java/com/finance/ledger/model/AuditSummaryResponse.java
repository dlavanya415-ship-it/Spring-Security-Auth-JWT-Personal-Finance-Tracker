package com.finance.ledger.model;

import java.util.Map;

public record AuditSummaryResponse(
        String auditor,
        int datasetSize,
        String checksum,
        int reconciledCount,
        int unreconciledCount,
        long totalCreditsCents,
        long totalDebitsCents,
        long netPositionCents,
        Map<String, Long> categoryTotalsCents,
        double seedMs,
        double queryMs,
        boolean withinQueryBudget
) {}
