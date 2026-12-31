package com.finance.ledger.controller;

import com.finance.ledger.config.JwtProperties;
import com.finance.ledger.model.TokenRequest;
import com.finance.ledger.model.TokenResponse;
import com.finance.ledger.security.JwtService;
import com.finance.ledger.security.Role;
import jakarta.validation.Valid;
import java.util.List;
import java.util.Optional;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

/**
 * Health probe and optional local/test JWT token issuance endpoint.
 * In production (demo-token-endpoint-enabled=false), /api/v1/auth/token returns 404
 * so authentication must come from an upstream IdP or credentialed login flow.
 */
@RestController
@RequestMapping("/api/v1")
public class AuthController {

    private final JwtService jwtService;
    private final JwtProperties properties;

    public AuthController(JwtService jwtService, JwtProperties properties) {
        this.jwtService = jwtService;
        this.properties = properties;
    }

    @GetMapping("/health")
    public HealthResponse health() {
        return new HealthResponse("UP", properties.getLedger().getDatasetSize());
    }

    @PostMapping("/auth/token")
    public ResponseEntity<TokenResponse> issueDemoToken(@Valid @RequestBody TokenRequest request) {
        if (!properties.getJwt().isDemoTokenEndpointEnabled()) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND, "Endpoint not enabled");
        }
        List<Role> roles = (request.roles() == null || request.roles().isEmpty())
                ? List.of(Role.ROLE_USER)
                : request.roles().stream()
                        .map(Role::parse)
                        .flatMap(Optional::stream)
                        .distinct()
                        .toList();
        if (roles.isEmpty()) {
            throw new IllegalArgumentException("At least one valid role is required");
        }
        long ttl = request.ttlSeconds() == null
                ? properties.getJwt().getTtlSeconds()
                : Math.min(request.ttlSeconds(), properties.getJwt().getTtlSeconds());

        JwtService.IssuedToken issued = jwtService.issueToken(request.subject(), roles, ttl);
        return ResponseEntity.ok(new TokenResponse(
                issued.token(),
                "Bearer",
                issued.jti(),
                issued.subject(),
                properties.getJwt().getIssuer(),
                properties.getJwt().getAudience(),
                issued.roles(),
                issued.issuedAt().toString(),
                issued.expiresAt().toString()
        ));
    }

    public record HealthResponse(String status, int configuredDatasetSize) {}
}
