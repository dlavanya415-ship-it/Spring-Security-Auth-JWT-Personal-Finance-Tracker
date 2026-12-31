package com.finance.ledger.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.DecimalMin;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

/**
 * Strongly typed, validated configuration bound from config/application.properties.
 * Keeps JWT policy, dataset size (80,000), input hygiene caps, and timing budgets
 * completely externalized from application code.
 */
@Validated
@ConfigurationProperties(prefix = "app")
public class JwtProperties {

    @Valid
    @NotNull
    private Security security = new Security();

    @Valid
    @NotNull
    private Ledger ledger = new Ledger();

    public Security getSecurity() {
        return security;
    }

    public void setSecurity(Security security) {
        this.security = security;
    }

    public Ledger getLedger() {
        return ledger;
    }

    public void setLedger(Ledger ledger) {
        this.ledger = ledger;
    }

    public Jwt getJwt() {
        return security.getJwt();
    }

    public static class Security {
        @Valid
        @NotNull
        private Jwt jwt = new Jwt();

        public Jwt getJwt() {
            return jwt;
        }

        public void setJwt(Jwt jwt) {
            this.jwt = jwt;
        }
    }

    public static class Jwt {
        @NotBlank
        private String issuer = "https://ledger-auth.finance.internal";

        @NotBlank
        private String audience = "personal-finance-ledger-api";

        /** Loaded strictly from environment variable reference (e.g. JWT_SECRET_KEY). */
        private String secret = "";

        @NotBlank
        private String keyId = "ledger-hs256-v1";

        @Min(60)
        @Max(86400)
        private long ttlSeconds = 900;

        @Min(0)
        @Max(120)
        private long clockSkewSeconds = 30;

        /** Fail-closed by default in production; true permits CSPRNG key in local/test runs. */
        private boolean ephemeralFallback = false;

        /** Controls whether the local token-issuance simulation endpoint is mounted. */
        private boolean demoTokenEndpointEnabled = false;

        public String getIssuer() {
            return issuer;
        }

        public void setIssuer(String issuer) {
            this.issuer = issuer;
        }

        public String getAudience() {
            return audience;
        }

        public void setAudience(String audience) {
            this.audience = audience;
        }

        public String getSecret() {
            return secret;
        }

        public void setSecret(String secret) {
            this.secret = secret;
        }

        public String getKeyId() {
            return keyId;
        }

        public void setKeyId(String keyId) {
            this.keyId = keyId;
        }

        public long getTtlSeconds() {
            return ttlSeconds;
        }

        public void setTtlSeconds(long ttlSeconds) {
            this.ttlSeconds = ttlSeconds;
        }

        public long getClockSkewSeconds() {
            return clockSkewSeconds;
        }

        public void setClockSkewSeconds(long clockSkewSeconds) {
            this.clockSkewSeconds = clockSkewSeconds;
        }

        public boolean isEphemeralFallback() {
            return ephemeralFallback;
        }

        public void setEphemeralFallback(boolean ephemeralFallback) {
            this.ephemeralFallback = ephemeralFallback;
        }

        public boolean isDemoTokenEndpointEnabled() {
            return demoTokenEndpointEnabled;
        }

        public void setDemoTokenEndpointEnabled(boolean demoTokenEndpointEnabled) {
            this.demoTokenEndpointEnabled = demoTokenEndpointEnabled;
        }
    }

    public static class Ledger {
        @Min(1000)
        @Max(500000)
        private int datasetSize = 80000;

        private long seed = 20260428L;

        @Min(16)
        @Max(512)
        private int maxQueryLength = 120;

        @Min(1)
        @Max(100)
        private int defaultPageSize = 25;

        @Min(1)
        @Max(250)
        private int maxPageSize = 100;

        @Min(100)
        private long maxAmountCents = 100_000_000L;

        @DecimalMin("1.0")
        private double seedBudgetMs = 1200.0;

        @DecimalMin("1.0")
        private double queryBudgetMs = 120.0;

        public int getDatasetSize() {
            return datasetSize;
        }

        public void setDatasetSize(int datasetSize) {
            this.datasetSize = datasetSize;
        }

        public long getSeed() {
            return seed;
        }

        public void setSeed(long seed) {
            this.seed = seed;
        }

        public int getMaxQueryLength() {
            return maxQueryLength;
        }

        public void setMaxQueryLength(int maxQueryLength) {
            this.maxQueryLength = maxQueryLength;
        }

        public int getDefaultPageSize() {
            return defaultPageSize;
        }

        public void setDefaultPageSize(int defaultPageSize) {
            this.defaultPageSize = defaultPageSize;
        }

        public int getMaxPageSize() {
            return maxPageSize;
        }

        public void setMaxPageSize(int maxPageSize) {
            this.maxPageSize = maxPageSize;
        }

        public long getMaxAmountCents() {
            return maxAmountCents;
        }

        public void setMaxAmountCents(long maxAmountCents) {
            this.maxAmountCents = maxAmountCents;
        }

        public double getSeedBudgetMs() {
            return seedBudgetMs;
        }

        public void setSeedBudgetMs(double seedBudgetMs) {
            this.seedBudgetMs = seedBudgetMs;
        }

        public double getQueryBudgetMs() {
            return queryBudgetMs;
        }

        public void setQueryBudgetMs(double queryBudgetMs) {
            this.queryBudgetMs = queryBudgetMs;
        }
    }
}
