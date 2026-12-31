package com.finance.ledger.security;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.finance.ledger.model.ApiErrorResponse;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.web.AuthenticationEntryPoint;
import org.springframework.security.web.access.AccessDeniedHandler;
import org.springframework.stereotype.Component;

/**
 * Explicit, non-leaking JSON error handler for 401 Unauthorized and 403 Forbidden.
 * Emits consistent RFC-friendly JSON payloads without stack traces or internal claim errors.
 */
@Component
public class SecurityErrorEntryPoint implements AuthenticationEntryPoint, AccessDeniedHandler {

    private final ObjectMapper objectMapper;

    public SecurityErrorEntryPoint(ObjectMapper objectMapper) {
        this.objectMapper = objectMapper;
    }

    @Override
    public void commence(
            HttpServletRequest request,
            HttpServletResponse response,
            AuthenticationException authException
    ) throws IOException {
        writeError(
                response,
                HttpStatus.UNAUTHORIZED,
                "Authentication required: missing, malformed, or expired bearer token",
                request.getRequestURI()
        );
    }

    @Override
    public void handle(
            HttpServletRequest request,
            HttpServletResponse response,
            AccessDeniedException accessDeniedException
    ) throws IOException {
        writeError(
                response,
                HttpStatus.FORBIDDEN,
                "Access denied: insufficient role privileges for this resource",
                request.getRequestURI()
        );
    }

    private void writeError(
            HttpServletResponse response,
            HttpStatus status,
            String message,
            String path
    ) throws IOException {
        response.setStatus(status.value());
        response.setCharacterEncoding(StandardCharsets.UTF_8.name());
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.setHeader("Cache-Control", "no-store");
        if (status == HttpStatus.UNAUTHORIZED) {
            response.setHeader("WWW-Authenticate", "Bearer realm=\"ledger-api\", error=\"invalid_token\"");
        }
        ApiErrorResponse payload = new ApiErrorResponse(
                Instant.now().toString(),
                status.value(),
                status.getReasonPhrase(),
                message,
                path == null ? "/" : InputHygiene.sanitizeText(path, 160).sanitized()
        );
        objectMapper.writeValue(response.getOutputStream(), payload);
    }
}
