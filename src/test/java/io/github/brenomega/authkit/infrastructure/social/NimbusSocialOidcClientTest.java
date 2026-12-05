package io.github.brenomega.authkit.infrastructure.social;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.time.Instant;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

import com.fasterxml.jackson.databind.ObjectMapper;

import io.github.brenomega.authkit.domain.social.entity.SocialIdentityProvider;
import io.github.brenomega.authkit.exception.InvalidSocialLoginException;
import io.github.brenomega.authkit.infrastructure.security.SocialSecretCipher;

class NimbusSocialOidcClientTest {

    @Test
    void discoversMetadataWithTheConfiguredJsonMapper() {
        var client = new NimbusSocialOidcClient(new ObjectMapper(), mock(SocialSecretCipher.class));
        var transport = (RestTemplate) ReflectionTestUtils.getField(client, "http");
        var server = MockRestServiceServer.bindTo(transport).build();
        var provider = mock(SocialIdentityProvider.class);
        when(provider.getIssuer()).thenReturn("https://issuer.example");
        server.expect(requestTo("https://issuer.example/.well-known/openid-configuration"))
                .andRespond(withSuccess("""
                        {"issuer":"https://issuer.example",
                         "authorization_endpoint":"https://issuer.example/auth",
                         "token_endpoint":"https://issuer.example/token",
                         "jwks_uri":"https://issuer.example/keys"}
                        """, MediaType.APPLICATION_JSON));

        var metadata = client.metadata(provider);

        assertEquals("https://issuer.example", metadata.issuer());
        assertEquals("https://issuer.example/auth", metadata.authorizationEndpoint());
        assertEquals("https://issuer.example/token", metadata.tokenEndpoint());
        assertEquals("https://issuer.example/keys", metadata.jwksUri());
        server.verify();
    }

    @Test
    void acceptsOnlyExactClientAudienceAndMatchingOptionalAzp() {
        assertDoesNotThrow(() -> NimbusSocialOidcClient.validateIdTokenClaims(
                token(List.of("client-a"), null, "nonce"), "client-a", "nonce"));
        assertDoesNotThrow(() -> NimbusSocialOidcClient.validateIdTokenClaims(
                token(List.of("client-a"), "client-a", "nonce"), "client-a", "nonce"));

        assertThrows(InvalidSocialLoginException.class, () -> NimbusSocialOidcClient.validateIdTokenClaims(
                token(List.of("client-a", "client-b"), null, "nonce"), "client-a", "nonce"));
        assertThrows(InvalidSocialLoginException.class, () -> NimbusSocialOidcClient.validateIdTokenClaims(
                token(List.of("client-a", "client-b"), "client-a", "nonce"), "client-a", "nonce"));
        assertThrows(InvalidSocialLoginException.class, () -> NimbusSocialOidcClient.validateIdTokenClaims(
                token(List.of("client-a"), "client-b", "nonce"), "client-a", "nonce"));
        assertThrows(InvalidSocialLoginException.class, () -> NimbusSocialOidcClient.validateIdTokenClaims(
                token(List.of("client-b"), "client-b", "nonce"), "client-a", "nonce"));
    }

    @Test
    void rejectsNonceAndSubjectSubstitution() {
        assertThrows(InvalidSocialLoginException.class, () -> NimbusSocialOidcClient.validateIdTokenClaims(
                token(List.of("client-a"), null, "other"), "client-a", "nonce"));
        Jwt blankSubject = Jwt.withTokenValue("id-token")
                .header("alg", "RS256")
                .subject(" ")
                .audience(List.of("client-a"))
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(60))
                .claim("nonce", "nonce")
                .build();
        assertThrows(InvalidSocialLoginException.class, () -> NimbusSocialOidcClient.validateIdTokenClaims(
                blankSubject, "client-a", "nonce"));
    }

    private Jwt token(List<String> audience, String azp, String nonce) {
        Jwt.Builder builder = Jwt.withTokenValue("id-token")
                .header("alg", "RS256")
                .subject("subject")
                .audience(audience)
                .issuedAt(Instant.now())
                .expiresAt(Instant.now().plusSeconds(60))
                .claim("nonce", nonce);
        if (azp != null) {
            builder.claim("azp", azp);
        }
        return builder.build();
    }
}
