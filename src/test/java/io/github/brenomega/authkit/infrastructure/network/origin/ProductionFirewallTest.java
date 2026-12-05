package io.github.brenomega.authkit.infrastructure.network.origin;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;

import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import io.github.brenomega.authkit.util.RsaKeyGenerator;
import io.github.brenomega.authkit.service.spi.EmailPayload;
import io.github.brenomega.authkit.service.spi.QueuePublisher;
import java.security.KeyPair;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("prod")
@org.springframework.test.context.TestPropertySource(properties = {
    "spring.datasource.url=jdbc:h2:mem:prodtest;DB_CLOSE_DELAY=-1",
    "spring.datasource.driver-class-name=org.h2.Driver",
    "spring.datasource.username=sa",
    "spring.datasource.password=",
    "spring.flyway.enabled=false",
    "spring.jpa.hibernate.ddl-auto=create-drop",
    "spring.jpa.properties.hibernate.dialect=org.hibernate.dialect.H2Dialect",
    "spring.autoconfigure.exclude="
        + "org.springframework.boot.data.redis.autoconfigure.DataRedisAutoConfiguration,"
        + "org.springframework.boot.data.redis.autoconfigure.DataRedisRepositoriesAutoConfiguration",
    "spring.rabbitmq.host=localhost",
    "spring.rabbitmq.port=0",
    "spring.rabbitmq.listener.simple.auto-startup=false",
    "spring.rabbitmq.listener.direct.auto-startup=false",
    "authkit.auth.token-storage.backend=jdbc",
    "authkit.auth.token-storage.single-instance-mode=true",
    "authkit.auth.scheduler.enabled=false",
    "authkit.auth.scheduler.distributed-lock-enabled=false",
    "authkit.auth.abuse-control.fail-closed-high-risk=false",
    "network.security.worker-trusted-origins.ranges=172.30.0.20/32",
    "app.security.worker-token=prod-firewall-worker-token-32-chars",
    "authkit.auth.jwt.issuer=https://auth.example.test",
    "authkit.auth.jwt.audience=https://api.example.test",
    "authkit.auth.jwt.key-id=authkit-test-key-1",
    "authkit.auth.frontend.activation-url=https://app.example.test/activate",
    "authkit.auth.frontend.password-reset-url=https://app.example.test/reset-password",
    "authkit.auth.frontend.email-change-url=https://app.example.test/change-email",
    "authkit.auth.oauth.authorization-ui-url=https://app.example.test/oauth/authorize",
    "authkit.auth.compliance.terms-version=terms-2026",
    "authkit.auth.compliance.privacy-policy-version=privacy-2026",
    "authkit.auth.compliance.lawful-basis=consent",
    "authkit.auth.compliance.retention-job-enabled=false",
    "authkit.auth.email-outbox.enabled=false",
    "authkit.auth.email-templates.directory=src/test/resources/email-templates",
    "authkit.auth.audit.hash-pepper=production-firewall-test-audit-pepper-32-chars",
    "authkit.auth.audit.async-enabled=false",
    "authkit.auth.mfa.secret-encryption-key=production-firewall-test-mfa-secret-key-32-chars",
    "authkit.auth.mfa.secret-encryption-key-id=prod-firewall-mfa-key",
    "authkit.auth.passkey.rp-id=auth.example.test",
    "authkit.auth.passkey.origins=https://auth.example.test",
    "resend.api.key=re_prod_firewall_secret"
})
public class ProductionFirewallTest {

    @DynamicPropertySource
    static void dynamicProperties(DynamicPropertyRegistry registry) {
        KeyPair keyPair = RsaKeyGenerator.generateKeyPair();
        registry.add("jwt.public.key", () -> RsaKeyGenerator.toPublicPem(keyPair.getPublic()));
        registry.add("jwt.private.key", () -> RsaKeyGenerator.toPrivatePem(keyPair.getPrivate()));
    }

    @Autowired
    private MockMvc mockMvc;

    @MockitoBean
    private QueuePublisher<EmailPayload> emailPublisher;

    @Test
    @DisplayName("Security Hardening: Verify loopback addresses are forbidden in PROD profile (DT 3.2.19)")
    void firewall_rejectsLoopbackInProduction() throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        })
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("Security Hardening: Verify IPv6 loopback is forbidden in PROD profile (DT 3.2.19)")
    void firewall_rejectsIpv6LoopbackInProduction() throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .with(request -> {
                            request.setRemoteAddr("0:0:0:0:0:0:0:1");
                            return request;
                        })
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("Container readiness may query only the health endpoint over loopback")
    void firewallAllowsOnlyLocalGetHealthCheck() throws Exception {
        mockMvc.perform(get("/actuator/health")
                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        }))
                .andExpect(status().isOk());

        mockMvc.perform(post("/actuator/health")
                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        }))
                .andExpect(status().isForbidden());

        mockMvc.perform(get("/actuator/health/liveness")
                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        }))
                .andExpect(status().isOk());

        mockMvc.perform(get("/actuator/info")
                        .with(request -> {
                            request.setRemoteAddr("127.0.0.1");
                            return request;
                        }))
                .andExpect(status().isForbidden());
    }

    @Test
    @DisplayName("Untrusted peer cannot spoof forwarded or CDN client headers")
    void firewallValidatesTcpPeerBeforeForwardedHeaders() throws Exception {
        mockMvc.perform(post("/api/v1/auth/register")
                        .with(request -> {
                            request.setRemoteAddr("8.8.8.8");
                            return request;
                        })
                        .header("X-Forwarded-For", "127.0.0.1, 10.0.0.10")
                        .header("CF-Connecting-IP", "127.0.0.1")
                        .contentType("application/json")
                        .content("{}"))
                .andExpect(status().isForbidden());
    }
}
