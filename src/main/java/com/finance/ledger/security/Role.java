package com.finance.ledger.security;

import java.util.Arrays;
import java.util.Optional;

public enum Role {
    ROLE_USER,
    ROLE_AUDITOR,
    ROLE_ADMIN;

    public static Optional<Role> parse(String raw) {
        if (raw == null || raw.isBlank()) {
            return Optional.empty();
        }
        String normalized = raw.trim().toUpperCase();
        if (!normalized.startsWith("ROLE_")) {
            normalized = "ROLE_" + normalized;
        }
        String candidate = normalized;
        return Arrays.stream(values())
                .filter(role -> role.name().equals(candidate))
                .findFirst();
    }
}
