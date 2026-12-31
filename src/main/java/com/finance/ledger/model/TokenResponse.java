package com.finance.ledger.model;

import java.util.List;

public record TokenResponse(
        String accessToken,
        String tokenType,
        String jti,
        String subject,
        String issuer,
        String audience,
        List<String> roles,
        String issuedAt,
        String expiresAt
) {}
