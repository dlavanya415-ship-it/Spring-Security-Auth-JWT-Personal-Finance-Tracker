package com.finance.ledger;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.finance.ledger.config.JwtProperties;
import com.finance.ledger.security.JwtService;
import com.finance.ledger.security.Role;
import com.finance.ledger.service.LedgerSecurityService;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import javax.crypto.SecretKey;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
        "app.security.jwt.ephemeral-fallback=true",
        "app.security.jwt.demo-token-endpoint-enabled=true",
        "app.ledger.dataset-size=80000",
        "app.ledger.seed=20260428",
        "app.ledger.max-query-length=120",
        "app.ledger.seed-budget-ms=1200.0",
        "app.ledger.query-budget-ms=120.0"
})
class LedgerSecurityIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private JwtService jwtService;

    @Autowired
    private JwtProperties jwtProperties;

    @Autowired
    private LedgerSecurityService ledgerService;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void healthEndpointIsPublic() throws Exception {
        mockMvc.perform(get("/api/v1/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status").value("UP"))
                .andExpect(jsonPath("$.configuredDatasetSize").value(80000));
    }

    @Test
    void rejectsMissingAndMalformedTokensWithNonLeaking401Json() throws Exception {
        mockMvc.perform(get("/api/v1/ledger/my-summary"))
                .andExpect(status().isUnauthorized())
                .andExpect(content().contentTypeCompatibleWith(MediaType.APPLICATION_JSON))
                .andExpect(header().exists("WWW-Authenticate"))
                .andExpect(header().string("Cache-Control", "no-store"))
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.error").value("Unauthorized"))
                .andExpect(jsonPath("$.stackTrace").doesNotExist());

        mockMvc.perform(get("/api/v1/ledger/my-summary")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer not-a-valid.jwt.token"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.status").value(401))
                .andExpect(jsonPath("$.message").value("Authentication required: missing, malformed, or expired bearer token"));
    }

    @Test
    void rejectsWrongSignatureAndAlgNoneAndExpiredTokens() throws Exception {
        SecretKey attackerKey = Keys.hmacShaKeyFor(
                "attacker-generated-key-material-exceeds-256-bits-length".getBytes(StandardCharsets.UTF_8)
        );
        String wrongSig = Jwts.builder()
                .issuer(jwtProperties.getJwt().getIssuer())
                .audience().add(jwtProperties.getJwt().getAudience()).and()
                .subject("alex.chen")
                .claim("roles", List.of("ROLE_ADMIN"))
                .issuedAt(Date.from(Instant.now()))
                .expiration(Date.from(Instant.now().plusSeconds(300)))
                .signWith(attackerKey, Jwts.SIG.HS256)
                .compact();

        mockMvc.perform(get("/api/v1/audit/ledger")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + wrongSig))
                .andExpect(status().isUnauthorized());

        String header = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"alg\":\"none\",\"typ\":\"JWT\"}".getBytes(StandardCharsets.UTF_8));
        String payload = Base64.getUrlEncoder().withoutPadding()
                .encodeToString("{\"sub\":\"alex.chen\",\"roles\":[\"ROLE_ADMIN\"]}".getBytes(StandardCharsets.UTF_8));
        mockMvc.perform(get("/api/v1/audit/ledger")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + header + "." + payload + "."))
                .andExpect(status().isUnauthorized());

        String expired = jwtService.issueToken("alex.chen", List.of(Role.ROLE_ADMIN), -120).token();
        mockMvc.perform(get("/api/v1/audit/ledger")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + expired))
                .andExpect(status().isUnauthorized());
    }

    @Test
    void enforcesRbacMatrixForUserAuditorAndAdmin() throws Exception {
        String userToken = jwtService.issueToken("alex.chen", List.of(Role.ROLE_USER)).token();
        String auditorToken = jwtService.issueToken("maya.patel", List.of(Role.ROLE_AUDITOR)).token();
        String adminToken = jwtService.issueToken("sofia.diaz", List.of(Role.ROLE_ADMIN)).token();

        // USER can read own scoped ledger summary, denied audit and admin
        mockMvc.perform(get("/api/v1/ledger/my-summary")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.scope").value("OWNER:alex.chen"))
                .andExpect(jsonPath("$.datasetSize").value(80000));

        mockMvc.perform(get("/api/v1/audit/ledger")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.status").value(403))
                .andExpect(jsonPath("$.error").value("Forbidden"));

        mockMvc.perform(post("/api/v1/admin/reseed")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
                .andExpect(status().isForbidden());

        // AUDITOR can read audit summary across all 80,000 rows, denied admin reseed
        mockMvc.perform(get("/api/v1/audit/ledger")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + auditorToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.datasetSize").value(80000))
                .andExpect(jsonPath("$.withinQueryBudget").value(true));

        mockMvc.perform(post("/api/v1/admin/reseed")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + auditorToken))
                .andExpect(status().isForbidden());

        // ADMIN can reseed deterministically and verify checksum parity
        String initialChecksum = ledgerService.currentSnapshot().checksum();
        mockMvc.perform(post("/api/v1/admin/reseed?size=80000&seed=20260428")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.datasetSize").value(80000))
                .andExpect(jsonPath("$.checksum").value(initialChecksum))
                .andExpect(jsonPath("$.withinBudget").value(true));
    }

    @Test
    void enforcesInputHygieneAndTimingBudgetsOn80kDataset() throws Exception {
        String auditorToken = jwtService.issueToken("maya.patel", List.of(Role.ROLE_AUDITOR)).token();
        String noisyPayload = """
                {
                  "query": "  Harbor\\u0000\\u0007   Residential   ",
                  "category": "HOUSING",
                  "type": "DEBIT",
                  "reconciledOnly": true,
                  "page": 0,
                  "pageSize": 10
                }
                """;

        MvcResult result = mockMvc.perform(post("/api/v1/ledger/query")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + auditorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(noisyPayload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.datasetSize").value(80000))
                .andExpect(jsonPath("$.hygiene.sanitizedQuery").value("Harbor Residential"))
                .andExpect(jsonPath("$.hygiene.controlCharsStripped").value(2))
                .andExpect(jsonPath("$.timing.withinSeedBudget").value(true))
                .andExpect(jsonPath("$.timing.withinQueryBudget").value(true))
                .andReturn();

        JsonNode root = objectMapper.readTree(result.getResponse().getContentAsString());
        double seedMs = root.path("timing").path("seedMs").asDouble();
        double queryMs = root.path("timing").path("queryMs").asDouble();
        assertThat(seedMs).isGreaterThan(0.0).isLessThanOrEqualTo(jwtProperties.getLedger().getSeedBudgetMs());
        assertThat(queryMs).isGreaterThan(0.0).isLessThanOrEqualTo(jwtProperties.getLedger().getQueryBudgetMs());

        // Reject unsupported category cleanly with 400 JSON
        mockMvc.perform(post("/api/v1/ledger/query")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + auditorToken)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"category\":\"INVALID_BUCKET\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.status").value(400));
    }
}
