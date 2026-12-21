package io.github.brenomega.authkit.domain.oauth.entity;

import java.time.Instant;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

/**
 * Persists a hashed, expiring browser authorization transaction.
 * It binds client, exact redirect URI, scopes, state, OIDC nonce, and PKCE challenge;
 * consumption is performed conditionally by the repository and is single-use.
 */
@Entity
@Table(name = "oauth_authorization_transactions")
public class OAuthAuthorizationTransaction {
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    private UUID id;
    @Column(name = "token_hash", nullable = false, unique = true, length = 64, updatable = false)
    private String tokenHash;
    @Column(name = "client_id", nullable = false, length = 128, updatable = false)
    private String clientId;
    @Column(name = "redirect_uri", nullable = false, length = 512, updatable = false)
    private String redirectUri;
    @Column(name = "scopes", nullable = false, columnDefinition = "TEXT", updatable = false)
    private String scopes;
    @Column(name = "state", nullable = false, length = 255, updatable = false)
    private String state;
    @Column(name = "nonce", length = 255, updatable = false)
    private String nonce;
    @Column(name = "code_challenge", nullable = false, length = 128, updatable = false)
    private String codeChallenge;
    @Column(name = "code_challenge_method", nullable = false, length = 16, updatable = false)
    private String codeChallengeMethod;
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;
    @Column(name = "expires_at", nullable = false, updatable = false)
    private Instant expiresAt;
    @Column(name = "consumed_at")
    private Instant consumedAt;
    @Column(name = "prompt", length = 64, updatable = false)
    private String prompt;
    @Column(name = "max_age_seconds", updatable = false)
    private Long maxAgeSeconds;
    @Column(name = "hint_subject", updatable = false)
    private UUID hintSubject;
    protected OAuthAuthorizationTransaction() {}
    public OAuthAuthorizationTransaction(
            String tokenHash,
            String clientId,
            String redirectUri,
            Set<String> scopes,
            String state,
            String nonce,
            String codeChallenge,
            String method,
            Instant now,
            Instant expiresAt,
            String prompt,
            Long maxAgeSeconds,
            UUID hintSubject) {
        this.tokenHash = tokenHash;
        this.clientId = clientId;
        this.redirectUri = redirectUri;
        this.scopes = join(scopes);
        this.state = state;
        this.nonce = nonce;
        this.codeChallenge = codeChallenge;
        this.codeChallengeMethod = method;
        this.createdAt = now;
        this.expiresAt = expiresAt;
        this.prompt = prompt;
        this.maxAgeSeconds = maxAgeSeconds;
        this.hintSubject = hintSubject;
    }
    public UUID getId() {
        return id;
    }

    public String getTokenHash() {
        return tokenHash;
    }

    public String getClientId() {
        return clientId;
    }

    public String getRedirectUri() {
        return redirectUri;
    }

    public Set<String> getScopes() {
        return split(scopes);
    }

    public String getState() {
        return state;
    }

    public String getNonce() {
        return nonce;
    }

    public String getCodeChallenge() {
        return codeChallenge;
    }

    public String getCodeChallengeMethod() {
        return codeChallengeMethod;
    }

    public Instant getExpiresAt() {
        return expiresAt;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public String getPrompt() {
        return prompt;
    }

    public boolean hasPrompt(String value) {
        return prompt != null && split(prompt).contains(value);
    }

    public Long getMaxAgeSeconds() {
        return maxAgeSeconds;
    }

    public UUID getHintSubject() {
        return hintSubject;
    }

    public Instant getConsumedAt() {
        return consumedAt;
    }

    private static String join(Set<String> values) {
        return values.stream().sorted().collect(Collectors.joining(" "));
    }

    private static Set<String> split(String value) {
        return Arrays.stream(value.split("\\s+"))
                .filter(valuePart -> !valuePart.isBlank())
                .collect(Collectors.toCollection(LinkedHashSet::new));
    }
}
