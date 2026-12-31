package com.finance.ledger.controller;

import com.finance.ledger.config.JwtProperties;
import com.finance.ledger.model.AuditSummaryResponse;
import com.finance.ledger.model.LedgerQueryRequest;
import com.finance.ledger.model.LedgerQueryResponse;
import com.finance.ledger.service.LedgerSecurityService;
import jakarta.validation.Valid;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Role-protected Personal Finance Tracker endpoints enforcing both URL-level rules
 * in SecurityConfig and method-level @PreAuthorize guards.
 */
@RestController
@RequestMapping("/api/v1")
public class LedgerController {

    private final LedgerSecurityService ledgerService;
    private final JwtProperties properties;

    public LedgerController(LedgerSecurityService ledgerService, JwtProperties properties) {
        this.ledgerService = ledgerService;
        this.properties = properties;
    }

    @GetMapping("/ledger/my-summary")
    @PreAuthorize("hasAnyRole('USER', 'AUDITOR', 'ADMIN')")
    public LedgerQueryResponse mySummary(Authentication authentication) {
        boolean elevated = hasAnyElevatedRole(authentication);
        LedgerQueryRequest defaultQuery = new LedgerQueryRequest(
                null, null, null, null, null, false, 0, 10
        );
        return ledgerService.query(defaultQuery, authentication.getName(), elevated);
    }

    @PostMapping("/ledger/query")
    @PreAuthorize("hasAnyRole('USER', 'AUDITOR', 'ADMIN')")
    public LedgerQueryResponse queryLedger(
            @Valid @RequestBody(required = false) LedgerQueryRequest request,
            Authentication authentication
    ) {
        boolean elevated = hasAnyElevatedRole(authentication);
        return ledgerService.query(request, authentication.getName(), elevated);
    }

    @GetMapping("/audit/ledger")
    @PreAuthorize("hasAnyRole('AUDITOR', 'ADMIN')")
    public AuditSummaryResponse auditLedger(Authentication authentication) {
        return ledgerService.buildAuditSummary(authentication.getName());
    }

    @PostMapping("/admin/reseed")
    @PreAuthorize("hasRole('ADMIN')")
    public ReseedResponse reseed(
            @RequestParam(name = "size", required = false) Integer size,
            @RequestParam(name = "seed", required = false) Long seed
    ) {
        int targetSize = size == null ? properties.getLedger().getDatasetSize() : size;
        long targetSeed = seed == null ? properties.getLedger().getSeed() : seed;
        LedgerSecurityService.DatasetSnapshot snapshot = ledgerService.reseed(targetSize, targetSeed);
        return new ReseedResponse(
                snapshot.entries().size(),
                snapshot.seed(),
                snapshot.checksum(),
                snapshot.seedMs(),
                properties.getLedger().getSeedBudgetMs(),
                snapshot.seedMs() <= properties.getLedger().getSeedBudgetMs()
        );
    }

    private static boolean hasAnyElevatedRole(Authentication auth) {
        return auth.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch(a -> "ROLE_AUDITOR".equals(a) || "ROLE_ADMIN".equals(a));
    }

    public record ReseedResponse(
            int datasetSize,
            long seed,
            String checksum,
            double seedMs,
            double seedBudgetMs,
            boolean withinBudget
    ) {}
}
