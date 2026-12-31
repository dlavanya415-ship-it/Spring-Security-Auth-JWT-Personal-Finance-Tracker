package com.finance.ledger.model;

import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import java.util.List;

public record TokenRequest(
        @NotBlank @Size(min = 3, max = 64) String subject,
        List<String> roles,
        @Min(60) @Max(86400) Long ttlSeconds
) {}
