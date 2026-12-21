package io.github.brenomega.authkit.infrastructure.audit;

import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.UUID;
import java.util.Locale;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.MeterRegistry;
import jakarta.servlet.http.HttpServletRequest;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.task.TaskRejectedException;
import org.springframework.lang.NonNull;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;
import org.springframework.stereotype.Service;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import io.github.brenomega.authkit.domain.user.entity.User;
import io.github.brenomega.authkit.domain.user.util.EmailMasker;
import io.github.brenomega.authkit.domain.user.util.EmailNormalizer;
import io.github.brenomega.authkit.infrastructure.network.ip.IpMasker;
import io.github.brenomega.authkit.infrastructure.network.ip.NetworkIpResolver;
import io.github.brenomega.authkit.infrastructure.security.AuthProperties;
import io.github.brenomega.authkit.exception.AuditUnavailableException;

/**
 * Builds privacy-reduced security events and routes them by durability requirement.
 *
 * <p>Email, client IP, and user-agent values are digested before persistence;
 * display values are masked, metadata keys and values are bounded, and names that
 * imply credentials or tokens are redacted. A keyed hash covers the stored event
 * representation. Critical events join the caller's transaction and fail the
 * operation closed when they cannot be persisted. Non-critical events are
 * best-effort and may use the bounded audit executor according to configuration.</p>
 */
@Service
public class SecurityEventService {

    private static final Logger log = LoggerFactory.getLogger(SecurityEventService.class);
    private static final Logger alertLog = LoggerFactory.getLogger("SECURITY_ALERT");
    private static final int MAX_REASON_LENGTH = 120;
    private static final int MAX_PATH_LENGTH = 512;
    private static final int MAX_METADATA_KEY_LENGTH = 64;
    private static final int MAX_METADATA_VALUE_LENGTH = 160;
    private static final String REDACTED = "[REDACTED]";
    private static final Set<String> SENSITIVE_METADATA_TOKENS = Set.of(
            "password", "passwd", "secret", "token", "jwt", "authorization", "cookie",
            "session", "csrf", "credential", "key", "otp", "totp", "webauthn");

    private final SecurityEventWriter eventWriter;
    private final ThreadPoolTaskExecutor eventExecutor;
    private final NetworkIpResolver networkIpResolver;
    private final MeterRegistry meterRegistry;
    private final ObjectMapper objectMapper;
    private final AuthProperties authProperties;
    private final AuditDigestService auditDigestService;

    public SecurityEventService(SecurityEventWriter eventWriter,
                                @Qualifier("securityEventExecutor") ThreadPoolTaskExecutor eventExecutor,
                                NetworkIpResolver networkIpResolver,
                                MeterRegistry meterRegistry,
                                ObjectMapper objectMapper,
                                AuthProperties authProperties,
                                AuditDigestService auditDigestService) {
        this.eventWriter = eventWriter;
        this.eventExecutor = eventExecutor;
        this.networkIpResolver = networkIpResolver;
        this.meterRegistry = meterRegistry;
        this.objectMapper = objectMapper;
        this.authProperties = authProperties;
        this.auditDigestService = auditDigestService;
    }

    public void recordForAuthenticatedUser(SecurityEventType type,
                                           SecurityEventOutcome outcome,
                                           SecurityEventSeverity severity,
                                           User user,
                                           String reason) {
        record(
            type,
            outcome,
            severity,
            user.getId(),
            user.getId(),
            user.getTenantId(),
            user.getEmail(),
            reason,
            Map.of());
    }

    public void recordForAuthenticatedUser(SecurityEventType type,
                                           SecurityEventOutcome outcome,
                                           SecurityEventSeverity severity,
                                           User user,
                                           String reason,
                                           Map<String, String> metadata) {
        record(
            type,
            outcome,
            severity,
            user.getId(),
            user.getId(),
            user.getTenantId(),
            user.getEmail(),
            reason,
            metadata);
    }

    public void recordForTargetUser(SecurityEventType type,
                                    SecurityEventOutcome outcome,
                                    SecurityEventSeverity severity,
                                    User user,
                                    String reason) {
        record(type, outcome, severity, null, user.getId(), user.getTenantId(), user.getEmail(), reason, Map.of());
    }

    public void recordForTargetUser(SecurityEventType type,
                                    SecurityEventOutcome outcome,
                                    SecurityEventSeverity severity,
                                    User user,
                                    String reason,
                                    Map<String, String> metadata) {
        record(type, outcome, severity, null, user.getId(), user.getTenantId(), user.getEmail(), reason, metadata);
    }

    public void recordForEmail(SecurityEventType type,
                               SecurityEventOutcome outcome,
                               SecurityEventSeverity severity,
                               String email,
                               String reason) {
        record(type, outcome, severity, null, null, null, email, reason, Map.of());
    }

    public void recordForEmail(SecurityEventType type,
                               SecurityEventOutcome outcome,
                               SecurityEventSeverity severity,
                               String email,
                               String reason,
                               Map<String, String> metadata) {
        record(type, outcome, severity, null, null, null, email, reason, metadata);
    }

    /**
     * Records a fully attributed event using the current request context when present.
     *
     * @throws AuditUnavailableException if persistence of a critical event fails
     */
    public void record(SecurityEventType type,
                       SecurityEventOutcome outcome,
                       SecurityEventSeverity severity,
                       UUID actorUserId,
                       UUID targetUserId,
                       UUID tenantId,
                       String email,
                       String reason,
                       Map<String, String> metadata) {
        Instant occurredAt = auditDigestService.canonicalTimestamp(Instant.now());
        RequestSnapshot request = currentRequestSnapshot();
        String normalizedEmail = normalizeNullable(email);
        String emailHash = hashNullable(normalizedEmail);
        String metadataJson = toJson(metadata);
        String storedReason = truncate(reason, MAX_REASON_LENGTH);

        String eventHash = eventHash(
                occurredAt,
                type,
                outcome,
                severity,
                actorUserId,
                targetUserId,
                tenantId,
                emailHash,
                request.clientIpHash(),
                request.userAgentHash(),
                request.method(),
                request.path(),
                storedReason,
                metadataJson);

        SecurityEvent event = new SecurityEvent(
                occurredAt,
                type,
                outcome,
                severity,
                actorUserId,
                targetUserId,
                tenantId,
                emailHash,
                normalizedEmail == null ? null : EmailMasker.mask(normalizedEmail),
                request.clientIpHash(),
                request.clientIpMasked(),
                request.userAgentHash(),
                request.method(),
                request.path(),
                storedReason,
                metadataJson,
                eventHash);

        meterRegistry.counter(
            "security.events",
            "type",
            type.name(),
            "outcome",
            outcome.name(),
            "severity",
            severity.name())
                .increment();
        recordSpecificMetric(type, storedReason);
        if (isCritical(type, storedReason)) {
            persistCritical(event);
        } else {
            persistNonCritical(event);
        }
        alertIfNeeded(type, outcome, severity, eventHash);
    }

    private void persistNonCritical(@NonNull SecurityEvent event) {
        if (!authProperties.getAudit().isAsyncEnabled()) {
            persistBestEffort(event);
            return;
        }

        try {
            eventExecutor.execute(() -> persistBestEffort(event));
        } catch (TaskRejectedException ex) {
            meterRegistry.counter("security.events.overloaded",
                    "type", event.getEventType().name(),
                    "severity", event.getSeverity().name()).increment();

            if (authProperties.getAudit().isPersistSynchronouslyOnOverload()) {
                meterRegistry.counter("security.events.fallback.persisted",
                        "type", event.getEventType().name(),
                        "severity", event.getSeverity().name()).increment();
                persistBestEffort(event);
                return;
            }

            recordDropped(event, "queue_saturated", null);
        }
    }

    private void persistCritical(@NonNull SecurityEvent event) {
        try {
            eventWriter.persistCritical(event);
        } catch (RuntimeException ex) {
            meterRegistry.counter("security.infrastructure.failure", "component", "security_event_store").increment();
            meterRegistry.counter("security.audit.fail_closed", "type", event.getEventType().name()).increment();
            alertLog.error("Critical security audit persistence failed; transaction denied type={} eventHash={}",
                    event.getEventType(), event.getEventHash());
            throw new AuditUnavailableException(ex);
        }
    }

    private void persistBestEffort(@NonNull SecurityEvent event) {
        try {
            eventWriter.persistNonCritical(event);
        } catch (RuntimeException ex) {
            recordDropped(event, "persistence_failure", ex);
        }
    }

    private void recordDropped(SecurityEvent event, String reason, RuntimeException cause) {
        meterRegistry.counter("security.infrastructure.failure", "component", "security_event_store").increment();
        meterRegistry.counter("security.audit.dropped",
                "type", event.getEventType().name(), "reason", reason).increment();
        meterRegistry.counter("security.events.dropped",
                "type", event.getEventType().name(),
                "severity", event.getSeverity().name(),
                "reason", reason).increment();
        alertLog.error("Noncritical security audit event dropped type={} reason={} eventHash={}",
                event.getEventType(), reason, event.getEventHash());
        if (cause != null) {
            log.error("Security event persistence failed type={} severity={} eventHash={}",
                    event.getEventType(), event.getSeverity(), event.getEventHash(), cause);
        }
    }

    private boolean isCritical(SecurityEventType type, String reason) {
        return switch (type) {
            case BOOTSTRAP, ACCOUNT_LOCKED, REFRESH_TOKEN_REUSE_DETECTED,
                    OAUTH_AUTHORIZATION_CODE_REUSE_DETECTED, ADMIN_ACTION,
                    OAUTH_CLIENT_CREATED, OAUTH_CLIENT_UPDATED,
                    PASSWORD_CHANGED, PASSWORD_RESET_COMPLETED, EMAIL_VERIFIED,
                    EMAIL_CHANGE_REQUESTED, EMAIL_CHANGE_FAILED,
                    EMAIL_CHANGE_COMPLETED, EMAIL_CHANGE_CANCELLED,
                    MFA_CHANGED, MFA_BACKUP_CODES_REGENERATED, MFA_BACKUP_CODE_USED,
                    PASSKEY_REGISTERED, PASSKEY_DISABLED,
                    SOCIAL_IDENTITY_LINKED, SOCIAL_IDENTITY_UNLINKED,
                    SOCIAL_PROVIDER_CREATED, SOCIAL_PROVIDER_UPDATED,
                    OAUTH_CONSENT_GRANTED, CONSENT_ACCEPTED,
                    ACCOUNT_SUSPENDED, ACCOUNT_REACTIVATED,
                    ACCOUNT_DELETION_REQUESTED, ACCOUNT_DELETION_CANCELLED,
                    ACCOUNT_ANONYMIZED, LOGOUT_ALL -> true;
            default -> false;
        };
    }

    private void recordSpecificMetric(SecurityEventType type, String reason) {
        switch (type) {
            case LOGIN_FAILURE -> meterRegistry.counter("security.login.failed").increment();
            case ACCOUNT_LOCKED -> meterRegistry.counter("security.account.locked").increment();
            case PASSWORD_RESET_FAILED -> meterRegistry.counter("security.password_reset.failed").increment();
            case REFRESH_TOKEN_REUSE_DETECTED -> meterRegistry.counter("security.refresh_token.reuse").increment();
            case MFA_CHALLENGE_ISSUED -> meterRegistry.counter("security.mfa.challenge.issued").increment();
            case MFA_CHALLENGE_VERIFIED -> meterRegistry.counter("security.mfa.login.verified").increment();
            case MFA_CHALLENGE_FAILED -> recordMfaFailureMetric(reason);
            case MFA_BACKUP_CODE_USED -> meterRegistry.counter("security.mfa.backup_code.used").increment();
            case MFA_BACKUP_CODES_REGENERATED ->
                    meterRegistry.counter("security.mfa.backup_codes.regenerated").increment();
            case MFA_CHANGED -> meterRegistry.counter("security.mfa.changed").increment();
            default -> {
            }
        }
    }

    private void recordMfaFailureMetric(String reason) {
        meterRegistry.counter("security.mfa.challenge.failed").increment();
        String normalizedReason = reason == null ? "" : reason.toLowerCase(Locale.ROOT);
        if (normalizedReason.startsWith("login_mfa") || normalizedReason.contains("mfa_challenge")) {
            meterRegistry.counter("security.mfa.login.failed").increment();
            return;
        }
        meterRegistry.counter("security.mfa.step_up.failed").increment();
    }

    private void alertIfNeeded(SecurityEventType type,
                               SecurityEventOutcome outcome,
                               SecurityEventSeverity severity,
                               String eventHash) {
        if (severity == SecurityEventSeverity.HIGH || severity == SecurityEventSeverity.CRITICAL) {
            alertLog.warn("Security event alert type={} outcome={} severity={} eventHash={}",
                    type, outcome, severity, eventHash);
        }
    }

    private RequestSnapshot currentRequestSnapshot() {
        if (!(RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes)) {
            return new RequestSnapshot(null, null, null, null, null);
        }

        HttpServletRequest request = attributes.getRequest();
        String clientIp = networkIpResolver.resolveClientIp(request);
        String userAgent = request.getHeader("User-Agent");
        return new RequestSnapshot(
                truncate(request.getMethod(), 16),
                truncate(request.getRequestURI(), MAX_PATH_LENGTH),
                hashNullable(clientIp),
                clientIp == null ? null : IpMasker.mask(clientIp),
                hashNullable(userAgent));
    }

    private String toJson(Map<String, String> metadata) {
        if (metadata == null || metadata.isEmpty()) {
            return null;
        }

        TreeMap<String, String> sanitized = new TreeMap<>();
        metadata.forEach((key, value) -> {
            if (key != null && value != null) {
                String storedKey = truncate(key, MAX_METADATA_KEY_LENGTH);
                String storedValue = isSensitiveMetadataKey(key) ? REDACTED : truncate(
                    value,
                    MAX_METADATA_VALUE_LENGTH);
                sanitized.put(storedKey, storedValue);
            }
        });

        if (sanitized.isEmpty()) {
            return null;
        }

        try {
            return objectMapper.writeValueAsString(sanitized);
        } catch (JsonProcessingException ex) {
            log.warn("Security event metadata serialization failed; dropping metadata.");
            return null;
        }
    }

    private boolean isSensitiveMetadataKey(String key) {
        String normalized = key.toLowerCase(Locale.ROOT);
        return SENSITIVE_METADATA_TOKENS.stream().anyMatch(normalized::contains);
    }

    private String normalizeNullable(String email) {
        if (email == null || email.isBlank()) {
            return null;
        }
        return EmailNormalizer.normalize(email);
    }

    private String hashNullable(String value) {
        if (value == null || value.isBlank()) {
            return null;
        }
        return auditDigestService.hmacHex(value);
    }

    private String eventHash(Instant occurredAt,
                             SecurityEventType type,
                             SecurityEventOutcome outcome,
                             SecurityEventSeverity severity,
                             UUID actorUserId,
                             UUID targetUserId,
                             UUID tenantId,
                             String emailHash,
                             String clientIpHash,
                             String userAgentHash,
                             String method,
                             String path,
                             String reason,
                             String metadataJson) {
        String canonical = String.join("|",
                occurredAt.toString(),
                stringValue(type),
                stringValue(outcome),
                stringValue(severity),
                stringValue(actorUserId),
                stringValue(targetUserId),
                stringValue(tenantId),
                stringValue(emailHash),
                stringValue(clientIpHash),
                stringValue(userAgentHash),
                stringValue(method),
                stringValue(path),
                stringValue(reason),
                stringValue(metadataJson));

        return auditDigestService.hmacHex(canonical);
    }

    private String stringValue(Object value) {
        return value == null ? "" : value.toString();
    }

    private String truncate(String value, int maxLength) {
        if (value == null || value.length() <= maxLength) {
            return value;
        }
        return value.substring(0, maxLength);
    }

    private record RequestSnapshot(
            String method,
            String path,
            String clientIpHash,
            String clientIpMasked,
            String userAgentHash) {
    }
}
