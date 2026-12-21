package io.github.brenomega.authkit.repository;

import java.time.Instant;
import java.util.Collection;
import java.util.Optional;
import java.util.UUID;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import io.github.brenomega.authkit.domain.oauth.entity.OAuthAuthorizationCode;

/** Persists authorization-code hashes and their conditional consumption. */
public interface OAuthAuthorizationCodeRepository extends JpaRepository<OAuthAuthorizationCode, UUID> {

    Optional<OAuthAuthorizationCode> findByCodeHash(String codeHash);

    @Lock(jakarta.persistence.LockModeType.PESSIMISTIC_WRITE)
    @Query("select c from OAuthAuthorizationCode c where c.codeHash = :codeHash")
    Optional<OAuthAuthorizationCode> findByCodeHashForUpdate(@Param("codeHash") String codeHash);

    /**
     * Consumes a matching unexpired code exactly once.
     *
     * @return {@code 1} only for the exchange that performed the transition
     */
    @Modifying
    @Query("""
            update OAuthAuthorizationCode code
               set code.consumedAt = :consumedAt
             where code.codeHash = :codeHash
               and code.consumedAt is null
               and code.expiresAt > :consumedAt
            """)
    int consume(@Param("codeHash") String codeHash, @Param("consumedAt") Instant consumedAt);

    @Modifying
    @Query("update OAuthAuthorizationCode c set c.issuedAccessJti = :jti, " +
            "c.issuedAccessExpiresAt = :expiresAt, c.issuedRefreshFamilyId = :familyId " +
            "where c.codeHash = :codeHash and c.consumedAt is not null")
    int bindIssuedTokens(@Param("codeHash") String codeHash, @Param("jti") String jti,
                         @Param("expiresAt") Instant expiresAt, @Param("familyId") UUID familyId);

    @Modifying
    @Query("delete from OAuthAuthorizationCode code where code.expiresAt <= :now")
    int deleteExpired(@Param("now") Instant now);

    @Modifying
    long deleteByUserIdIn(Collection<UUID> userIds);
}
