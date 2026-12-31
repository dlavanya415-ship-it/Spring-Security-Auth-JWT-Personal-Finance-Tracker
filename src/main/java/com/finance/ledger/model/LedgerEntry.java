package com.finance.ledger.model;

public record LedgerEntry(
        long id,
        String referenceCode,
        String ownerId,
        String accountCode,
        String postedDate,
        String category,
        String type,
        String merchant,
        long amountCents,
        String currency,
        boolean reconciled
) {}
