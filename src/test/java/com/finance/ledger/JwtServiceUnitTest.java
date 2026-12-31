package com.finance.ledger;

import com.finance.ledger.config.JwtProperties;
import com.finance.ledger.security.JwtService;
import com.finance.ledger.security.Role;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class JwtServiceUnitTest {

    private static JwtProperties buildProps(String secret, boolean ephemeralFallback, String issuer, String audience) {
        JwtProperties props = new JwtProperties();
        props.getJwt().setSecret(secret);
        props.getJwt().setEphemeralFallback(ephemeralFallback);
        props.getJwt().setIssuer(issuer);
        props.getJwt().setAudience(audience);
        props.getJwt().setTtlSeconds(300);
        props.getJwt().setClockSkewSeconds(5);
        return props;
    }

    @Test
    void failsClosedWhenSecretMissingAndFallbackDisabled() {
        JwtProperties props = buildProps("", false, "https://issuer.test", "ledger-api");
        assertThatThrownBy(() -> new JwtService(props))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("JWT_SECRET_KEY");
    }

    @Test
    void rejectsShortSecretUnder256Bits() {
        JwtProperties props = buildProps("too-short-secret", false, "https://issuer.test", "ledger-api");
        assertThatThrownBy(() -> new JwtService(props))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("32 UTF-8 bytes");
    }

    @Test
    void signsAndVerifiesValidHs256Token() {
        Instant now = Instant.parse("2026-06-01T12:00:00Z");
        Clock fixed = Clock.fixed(now, ZoneOffset.UTC);
        JwtService service = new JwtService(buildProps("", true, "https://issuer.test", "ledger-api"), fixed);

        JwtService.IssuedToken issued = service.issueToken("alex.chen", List.of(Role.ROLE_USER, Role.ROLE_AUDITOR));
        Optional<JwtService.VerifiedPrincipal> verified = service.verifyToken(issued.token());

        assertThat(verified).isPresent();
        assertThat(verified.get().subject()).isEqualTo("alex.chen");
        assertThat(verified.get().roles()).containsExactlyInAnyOrder(Role.ROLE_USER, Role.ROLE_AUDITOR);
        assertThat(verified.get().jti()).isEqualTo(issued.jti());
    }

    @Test
    void rejectsExpiredToken() {
        Instant issuedAt = Instant.parse("2026-06-01T12:00:00Z");
        JwtProperties props = buildProps("test-only-ephemeral-signing-material-not-for-production-012345", false, "https://issuer.test", "ledger-api");
        JwtService issuer = new JwtService(props, Clock.fixed(issuedAt, ZoneOffset.UTC));
        JwtService.IssuedToken token = issuer.issueToken("alex.chen", List.of(Role.ROLE_USER), 60);

        JwtService verifierLater = new JwtService(props, Clock.fixed(issuedAt.plusSeconds(120), ZoneOffset.UTC));
        assertThat(verifierLater.verifyToken(token.token())).isEmpty();
    }

    @Test
    void rejectsWrongIssuerAndWrongAudience() {
        Clock clock = Clock.fixed(Instant.parse("2026-06-01T12:00:00Z"), ZoneOffset.UTC);
        String key = "unit-test-shared-key-bytes-minimum-32-chars-value-0001";
        JwtService validService = new JwtService(buildProps(key, false, "https://issuer-a.test", "aud-a"), clock);
        JwtService wrongIssuer = new JwtService(buildProps(key, false, "https://issuer-b.test", "aud-a"), clock);
        JwtService wrongAudience = new JwtService(buildProps(key, false, "https://issuer-a.test", "aud-b"), clock);

        String token = validService.issueToken("maya.patel", List.of(Role.ROLE_AUDITOR)).token();

        assertThat(wrongIssuer.verifyToken(token)).isEmpty();
        assertThat(wrongAudience.verifyToken(token)).isEmpty();
    }

    @Test
    void rejectsTamperedPayloadAndAlgNoneDowngrade() {
        Clock clock = Clock.fixed(Instant.parse("2026-06-01T12:00:00Z"), ZoneOffset.UTC);
        JwtService service = new JwtService(buildProps("", true, "https://issuer.test", "ledger-api"), clock);
        String validToken = service.issueToken("alex.chen", List.of(Role.ROLE_USER)).token();

        String[] parts = validToken.split("\\.");
        String forgedPayload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"sub\":\"alex.chen\",\"iss\":\"https://issuer.test\",\"aud\":\"ledger-api\",\"roles\":[\"ROLE_ADMIN\"],\"exp\":1893456000}"
                        .getBytes(StandardCharsets.UTF_8));
        assertThat(service.verifyToken(parts[0] + "." + forgedPayload + "." + parts[2])).isEmpty();

        String algNoneHeader = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        assertThat(service.verifyToken(algNoneHeader + "." + forgedPayload + ".")).isEmpty();
    }
}
