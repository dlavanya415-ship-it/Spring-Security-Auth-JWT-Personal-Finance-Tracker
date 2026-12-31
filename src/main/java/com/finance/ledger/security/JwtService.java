package com.finance.ledger.security;

import com.finance.ledger.config.JwtProperties;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jws;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.util.Collection;
import java.util.Date;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import javax.crypto.SecretKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

/**
 * Stateless HMAC-SHA256 JWT signing and strict verification service.
 * Enforces issuer, audience, expiration, not-before, key algorithm, and role allowlist.
 */
@Service
public class JwtService {

    private static final Logger log = LoggerFactory.getLogger(JwtService.class);
    private static final int MIN_SECRET_BYTES = 32;
    private static final String ROLES_CLAIM = "roles";

    private final JwtProperties.Jwt config;
    private final SecretKey signingKey;
    private final Clock clock;

    public JwtService(JwtProperties properties) {
        this(properties, Clock.systemUTC());
    }

    public JwtService(JwtProperties properties, Clock clock) {
        this.config = Objects.requireNonNull(properties, "properties must not be null").getJwt();
        this.clock = Objects.requireNonNull(clock, "clock must not be null");
        this.signingKey = resolveSigningKey(this.config);
    }

    private SecretKey resolveSigningKey(JwtProperties.Jwt jwtConfig) {
        String configured = jwtConfig.getSecret();
        if (configured != null && !configured.isBlank()) {
            byte[] keyBytes = configured.getBytes(StandardCharsets.UTF_8);
            if (keyBytes.length < MIN_SECRET_BYTES) {
                throw new IllegalStateException(
                        "JWT_SECRET_KEY must be at least 32 UTF-8 bytes (256 bits) for HS256"
                );
            }
            return Keys.hmacShaKeyFor(keyBytes);
        }
        if (jwtConfig.isEphemeralFallback()) {
            byte[] generated = new byte[MIN_SECRET_BYTES];
            new SecureRandom().nextBytes(generated);
            log.warn("JWT_SECRET_KEY unset; generated ephemeral in-memory 256-bit key because ephemeral-fallback=true");
            return Keys.hmacShaKeyFor(generated);
        }
        throw new IllegalStateException(
                "Missing required JWT_SECRET_KEY environment variable (set app.security.jwt.ephemeral-fallback=true only for local/test runs)"
        );
    }

    public IssuedToken issueToken(String subject, Collection<Role> roles) {
        return issueToken(subject, roles, config.getTtlSeconds());
    }

    public IssuedToken issueToken(String subject, Collection<Role> roles, long ttlSeconds) {
        String safeSubject = InputHygiene.sanitizeSubject(subject);
        List<String> roleNames = roles == null ? List.of() : roles.stream()
                .filter(Objects::nonNull)
                .map(Role::name)
                .distinct()
                .sorted()
                .toList();
        if (roleNames.isEmpty()) {
            throw new IllegalArgumentException("At least one valid role is required");
        }
        Instant now = clock.instant();
        Instant expiresAt = now.plusSeconds(ttlSeconds);
        String jti = UUID.randomUUID().toString();

        String token = Jwts.builder()
                .header().keyId(config.getKeyId()).and()
                .id(jti)
                .issuer(config.getIssuer())
                .subject(safeSubject)
                .audience().add(config.getAudience()).and()
                .issuedAt(Date.from(now))
                .notBefore(Date.from(now.minusSeconds(5)))
                .expiration(Date.from(expiresAt))
                .claim(ROLES_CLAIM, roleNames)
                .signWith(signingKey, Jwts.SIG.HS256)
                .compact();

        return new IssuedToken(token, jti, safeSubject, roleNames, now, expiresAt);
    }

    /**
     * Parses and verifies signature, algorithm (HS256 only via SecretKey), issuer,
     * audience, exp, and nbf. Never leaks parse failure internals to callers.
     */
    public Optional<VerifiedPrincipal> verifyToken(String token) {
        if (token == null || token.isBlank() || token.length() > 4096) {
            return Optional.empty();
        }
        try {
            Jws<Claims> parsed = Jwts.parser()
                    .verifyWith(signingKey)
                    .requireIssuer(config.getIssuer())
                    .requireAudience(config.getAudience())
                    .clockSkewSeconds(config.getClockSkewSeconds())
                    .clock(() -> Date.from(clock.instant()))
                    .build()
                    .parseSignedClaims(token);

            // Explicitly reject unexpected HMAC variants outside HS256
            if (!"HS256".equals(parsed.getHeader().getAlgorithm())) {
                return Optional.empty();
            }

            Claims claims = parsed.getPayload();
            String subject = claims.getSubject();
            if (subject == null || subject.isBlank()) {
                return Optional.empty();
            }

            Object rawRoles = claims.get(ROLES_CLAIM);
            if (!(rawRoles instanceof Collection<?> roleCollection)) {
                return Optional.empty();
            }
            List<Role> roles = roleCollection.stream()
                    .map(item -> item == null ? Optional.<Role>empty() : Role.parse(item.toString()))
                    .flatMap(Optional::stream)
                    .distinct()
                    .toList();
            if (roles.isEmpty()) {
                return Optional.empty();
            }

            Instant expiresAt = claims.getExpiration() != null ? claims.getExpiration().toInstant() : null;
            if (expiresAt == null) {
                return Optional.empty();
            }

            return Optional.of(new VerifiedPrincipal(
                    InputHygiene.sanitizeSubject(subject),
                    roles,
                    claims.getId(),
                    expiresAt
            ));
        } catch (JwtException | IllegalArgumentException ex) {
            // Do not log raw tokens or leak internal exception details to HTTP responses
            return Optional.empty();
        }
    }

    public record IssuedToken(
            String token,
            String jti,
            String subject,
            List<String> roles,
            Instant issuedAt,
            Instant expiresAt
    ) {}

    public record VerifiedPrincipal(
            String subject,
            List<Role> roles,
            String jti,
            Instant expiresAt
    ) {}
}
