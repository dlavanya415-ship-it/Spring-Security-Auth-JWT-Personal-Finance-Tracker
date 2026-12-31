package com.finance.ledger.model;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.Size;

public record LedgerQueryRequest(
        @Size(max = 512) String query,
        @Size(max = 32) String category,
        @Size(max = 16) String type,
        @Min(0) @Max(100_000_000L) Long minAmountCents,
        @Min(0) @Max(100_000_000L) Long maxAmountCents,
        Boolean reconciledOnly,
        @Min(0) @Max(50_000) Integer page,
        @Min(1) @Max(250) Integer pageSize
) {}
