# Variáveis de ambiente

[English](ENVIRONMENT_VARIABLES.md) | [Português (Brasil)](ENVIRONMENT_VARIABLES-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Gerado a partir da configuração de execução e do Compose de referência. Regenere com `testing/proof/generate-configuration-reference.py`.

Um valor obrigatório se aplica a pelo menos um caminho de implantação. A aplicação valida tipos e restrições de segurança. Consulte a origem indicada para condições por perfil.

| Variável | Obrigatoriedade ou padrão | Origem |
|---|---|---|
| `AUTHKIT_ARGON2_MAX_CONCURRENT` | `2` | `deploy/golden/compose.yml:138` |
| `AUTHKIT_CORS_ALLOWED_ORIGINS` | Obrigatório | `deploy/golden/compose.yml:117` |
| `AUTHKIT_EMAIL_FROM` | Obrigatório | `deploy/golden/compose.yml:102` |
| `AUTHKIT_EMAIL_PROVIDER_TYPE` | `smtp` | `deploy/golden/compose.yml:101` |
| `AUTHKIT_EMAIL_TEMPLATES_DIRECTORY` | Obrigatório | `deploy/golden/compose.yml:152` |
| `AUTHKIT_FRONTEND_ACTIVATION_URL` | Obrigatório | `deploy/golden/compose.yml:92` |
| `AUTHKIT_FRONTEND_EMAIL_CHANGE_URL` | Obrigatório | `deploy/golden/compose.yml:94` |
| `AUTHKIT_FRONTEND_PASSWORD_RESET_URL` | Obrigatório | `deploy/golden/compose.yml:93` |
| `AUTHKIT_HTTPS_PORT` | `443` | `deploy/golden/compose.yml:190` |
| `AUTHKIT_IMAGE` | `authkit:local` | `deploy/golden/compose.yml:58` |
| `AUTHKIT_JWT_AUDIENCE` | Obrigatório | `deploy/golden/compose.yml:90` |
| `AUTHKIT_JWT_KEY_ID` | Obrigatório | `deploy/golden/compose.yml:91` |
| `AUTHKIT_LAWFUL_BASIS` | `consent` | `deploy/golden/compose.yml:98` |
| `AUTHKIT_MFA_KEY_ID` | `mfa-key-1` | `deploy/golden/compose.yml:131` |
| `AUTHKIT_OAUTH_AUTHORIZATION_UI_URL` | Obrigatório | `deploy/golden/compose.yml:127` |
| `AUTHKIT_PASSKEY_ORIGINS` | Obrigatório | `deploy/golden/compose.yml:125` |
| `AUTHKIT_PASSKEY_RP_ID` | Obrigatório | `deploy/golden/compose.yml:123` |
| `AUTHKIT_PASSKEY_RP_NAME` | `AuthKit` | `deploy/golden/compose.yml:124` |
| `AUTHKIT_PRIVACY_POLICY_VERSION` | Obrigatório | `deploy/golden/compose.yml:97` |
| `AUTHKIT_PUBLIC_HOST` | Obrigatório | `deploy/golden/compose.yml:89`, `deploy/golden/compose.yml:181` |
| `AUTHKIT_REGISTRATION_MODE` | Obrigatório | `deploy/golden/compose.yml:65` |
| `AUTHKIT_SECRETS_DIRECTORY` | `./secrets` | `deploy/golden/compose.yml:229`, `deploy/golden/compose.yml:231`, `deploy/golden/compose.yml:233`, `deploy/golden/compose.yml:235`, `deploy/golden/compose.yml:237`, `deploy/golden/compose.yml:239`, `deploy/golden/compose.yml:241`, `deploy/golden/compose.yml:243`, `deploy/golden/compose.yml:245`, `deploy/golden/compose.yml:247`, `deploy/golden/compose.yml:249`, `deploy/golden/compose.yml:251` |
| `AUTHKIT_SMTP_AUTH` | `true` | `deploy/golden/compose.yml:105` |
| `AUTHKIT_SMTP_DEDUPLICATION_GUARANTEED` | Obrigatório | `deploy/golden/compose.yml:110` |
| `AUTHKIT_SMTP_HOST` | Depende do recurso | `deploy/golden/compose.yml:103` |
| `AUTHKIT_SMTP_PORT` | `587` | `deploy/golden/compose.yml:104` |
| `AUTHKIT_SMTP_USERNAME` | Depende do recurso | `deploy/golden/compose.yml:106` |
| `AUTHKIT_SOCIAL_ENABLED` | `false` | `deploy/golden/compose.yml:128` |
| `AUTHKIT_TERMS_VERSION` | Obrigatório | `deploy/golden/compose.yml:96` |
| `AUTHKIT_WORKER_TRUSTED_ORIGINS` | Obrigatório | `deploy/golden/compose.yml:133` |
| `AUTH_ABUSE_CONTROL_CAPACITY_MULTIPLIER` | `1` | `src/main/resources/application.yml:159` |
| `AUTH_ABUSE_FAIL_CLOSED_HIGH_RISK` | `false` | `src/main/resources/application.yml:160` |
| `AUTH_ACCESS_TOKEN_TTL_SECONDS` | `300` | `src/main/resources/application.yml:113`, `src/main/resources/application-prod.yml:4` |
| `AUTH_AUDIT_ASYNC_ENABLED` | `true` | `src/main/resources/application.yml:214` |
| `AUTH_AUDIT_HASH_PEPPER` | Obrigatório | `src/main/resources/application.yml:213` |
| `AUTH_AUDIT_SYNC_ON_OVERLOAD` | `true` | `src/main/resources/application.yml:219` |
| `AUTH_AUDIT_WRITER_CORE_POOL_SIZE` | `2` | `src/main/resources/application.yml:215` |
| `AUTH_AUDIT_WRITER_MAX_POOL_SIZE` | `4` | `src/main/resources/application.yml:216` |
| `AUTH_AUDIT_WRITER_QUEUE_CAPACITY` | `5000` | `src/main/resources/application.yml:217` |
| `AUTH_AUDIT_WRITER_SHUTDOWN_TIMEOUT_SECONDS` | `10` | `src/main/resources/application.yml:218` |
| `AUTH_AUTHORITY_CACHE_MAX_SIZE` | `10000` | `src/main/resources/application.yml:155` |
| `AUTH_AUTHORITY_CACHE_TTL_SECONDS` | `30` | `src/main/resources/application.yml:154` |
| `AUTH_CORS_ALLOWED_HEADERS` | `Authorization,Content-Type,X-XSRF-TOKEN,X-Worker-Token` | `src/main/resources/application.yml:253` |
| `AUTH_CORS_ALLOWED_METHODS` | `GET,POST,PATCH,DELETE,OPTIONS` | `src/main/resources/application.yml:252` |
| `AUTH_CORS_ALLOWED_ORIGINS` | Obrigatório | `src/main/resources/application.yml:251` |
| `AUTH_CORS_ALLOW_CREDENTIALS` | `true` | `src/main/resources/application.yml:255` |
| `AUTH_CORS_ENABLED` | `true` | `src/main/resources/application.yml:250` |
| `AUTH_CORS_EXPOSED_HEADERS` | `Location` | `src/main/resources/application.yml:254` |
| `AUTH_CORS_MAX_AGE_SECONDS` | `3600` | `src/main/resources/application.yml:256` |
| `AUTH_CSRF_COOKIE_NAME` | `XSRF-TOKEN` | `src/main/resources/application.yml:132` |
| `AUTH_CSRF_COOKIE_PATH` | `/api/v1/auth` | `src/main/resources/application.yml:134` |
| `AUTH_CSRF_ENABLED` | `true` | `src/main/resources/application.yml:131` |
| `AUTH_CSRF_HEADER_NAME` | `X-XSRF-TOKEN` | `src/main/resources/application.yml:133` |
| `AUTH_CSRF_TOKEN_BYTES` | `32` | `src/main/resources/application.yml:135` |
| `AUTH_DATA_EXPORT_SECURITY_EVENT_LIMIT` | `100` | `src/main/resources/application.yml:208` |
| `AUTH_DELETED_ACCOUNT_RETENTION_DAYS` | `30` | `src/main/resources/application.yml:206` |
| `AUTH_DELETION_GRACE_PERIOD_DAYS` | `7` | `src/main/resources/application.yml:207` |
| `AUTH_EMAIL_CHANGE_TTL_HOURS` | `2` | `src/main/resources/application.yml:150` |
| `AUTH_EMAIL_CONFIRMATION_TTL_HOURS` | `24` | `src/main/resources/application.yml:149` |
| `AUTH_EMAIL_OUTBOX_BATCH_SIZE` | `50` | `src/main/resources/application.yml:170` |
| `AUTH_EMAIL_OUTBOX_DELIVERY_ACK_TIMEOUT_SECONDS` | `600` | `src/main/resources/application.yml:174` |
| `AUTH_EMAIL_OUTBOX_DIRECT_BATCH_SIZE` | `5` | `src/main/resources/application.yml:171` |
| `AUTH_EMAIL_OUTBOX_DIRECT_CORE_POOL_SIZE` | `2` | `src/main/resources/application.yml:176` |
| `AUTH_EMAIL_OUTBOX_DIRECT_MAX_POOL_SIZE` | `4` | `src/main/resources/application.yml:177` |
| `AUTH_EMAIL_OUTBOX_DIRECT_QUEUE_CAPACITY` | `100` | `src/main/resources/application.yml:178` |
| `AUTH_EMAIL_OUTBOX_DISPATCH_MODE` | `queue` | `src/main/resources/application.yml:169` |
| `AUTH_EMAIL_OUTBOX_ENABLED` | `true` | `src/main/resources/application.yml:168` |
| `AUTH_EMAIL_OUTBOX_LOCK_TTL_SECONDS` | `300` | `src/main/resources/application.yml:173` |
| `AUTH_EMAIL_OUTBOX_MAX_ATTEMPTS` | `10` | `src/main/resources/application.yml:180` |
| `AUTH_EMAIL_OUTBOX_POLL_DELAY_MS` | `5000` | `src/main/resources/application.yml:172` |
| `AUTH_EMAIL_OUTBOX_PRESERVE_RABBIT_OBSERVABILITY` | `false` | `src/main/resources/application.yml:179` |
| `AUTH_EMAIL_OUTBOX_SCHEDULER_POOL_SIZE` | `1` | `src/main/resources/application.yml:175` |
| `AUTH_EMAIL_POLL_LOCK_AT_MOST` | `PT10M` | `src/main/resources/application.yml:109` |
| `AUTH_EMAIL_PROVIDER_CONNECT_TIMEOUT_MS` | `2000` | `src/main/resources/application.yml:183` |
| `AUTH_EMAIL_PROVIDER_FROM` | `AuthKit Account <onboarding@resend.dev>` | `src/main/resources/application.yml:187` |
| `AUTH_EMAIL_PROVIDER_MAX_ATTEMPTS` | `3` | `src/main/resources/application.yml:185` |
| `AUTH_EMAIL_PROVIDER_READ_TIMEOUT_MS` | `5000` | `src/main/resources/application.yml:184` |
| `AUTH_EMAIL_PROVIDER_RETRY_BACKOFF_MS` | `250` | `src/main/resources/application.yml:186` |
| `AUTH_EMAIL_PROVIDER_TYPE` | `smtp` | `src/main/resources/application.yml:182`, `src/main/resources/application-prod.yml:17` |
| `AUTH_EMAIL_SMTP_AUTH` | `true` | `src/main/resources/application.yml:191` |
| `AUTH_EMAIL_SMTP_DEDUPLICATION_GUARANTEED` | `false` | `src/main/resources/application.yml:197` |
| `AUTH_EMAIL_SMTP_HOST` | Depende do recurso | `src/main/resources/application.yml:189` |
| `AUTH_EMAIL_SMTP_PASSWORD` | Depende do recurso | `src/main/resources/application.yml:193` |
| `AUTH_EMAIL_SMTP_PORT` | `587` | `src/main/resources/application.yml:190` |
| `AUTH_EMAIL_SMTP_SSL_ENABLED` | `false` | `src/main/resources/application.yml:196` |
| `AUTH_EMAIL_SMTP_STARTTLS_ENABLED` | `true` | `src/main/resources/application.yml:194` |
| `AUTH_EMAIL_SMTP_STARTTLS_REQUIRED` | `true` | `src/main/resources/application.yml:195` |
| `AUTH_EMAIL_SMTP_USERNAME` | Depende do recurso | `src/main/resources/application.yml:192` |
| `AUTH_EMAIL_TEMPLATE_DIRECTORY` | `/run/config/email-templates` | `src/main/resources/application.yml:199`, `src/main/resources/application-prod.yml:19` |
| `AUTH_EMAIL_TEMPLATE_MAX_BODY_BYTES` | `65536` | `src/main/resources/application.yml:200` |
| `AUTH_FRONTEND_ACTIVATION_URL` | Obrigatório | `src/main/resources/application.yml:143` |
| `AUTH_FRONTEND_EMAIL_CHANGE_URL` | Obrigatório | `src/main/resources/application.yml:145` |
| `AUTH_FRONTEND_PASSWORD_RESET_URL` | Obrigatório | `src/main/resources/application.yml:144` |
| `AUTH_JWT_AUDIENCE` | Obrigatório | `src/main/resources/application.yml:138` |
| `AUTH_JWT_ISSUER` | Obrigatório | `src/main/resources/application.yml:137` |
| `AUTH_JWT_KEY_ID` | `authkit-key-1` | `src/main/resources/application.yml:139` |
| `AUTH_JWT_RETIRING_PUBLIC_KEYS` | Depende do recurso | `src/main/resources/application.yml:140` |
| `AUTH_JWT_REVOKED_KEY_IDS` | Depende do recurso | `src/main/resources/application.yml:141` |
| `AUTH_LAWFUL_BASIS` | `consent` | `src/main/resources/application.yml:204` |
| `AUTH_MAX_REQUEST_BODY_BYTES` | `65536` | `src/main/resources/application.yml:157` |
| `AUTH_MFA_BACKUP_CODE_COUNT` | `10` | `src/main/resources/application.yml:222` |
| `AUTH_MFA_ENABLED` | `true` | `src/main/resources/application.yml:221` |
| `AUTH_MFA_LOGIN_CHALLENGE_TTL_MINUTES` | `5` | `src/main/resources/application.yml:223` |
| `AUTH_MFA_PREVIOUS_SECRET_ENCRYPTION_KEYS` | Depende do recurso | `src/main/resources/application.yml:226` |
| `AUTH_MFA_SECRET_ENCRYPTION_KDF_ITERATIONS` | `210000` | `src/main/resources/application.yml:227` |
| `AUTH_MFA_SECRET_ENCRYPTION_KEY` | Obrigatório | `src/main/resources/application.yml:224` |
| `AUTH_MFA_SECRET_ENCRYPTION_KEY_ID` | `mfa-key-1` | `src/main/resources/application.yml:225` |
| `AUTH_MFA_STATUS_CACHE_MAX_SIZE` | `10000` | `src/main/resources/application.yml:229` |
| `AUTH_MFA_STATUS_CACHE_TTL_SECONDS` | `60` | `src/main/resources/application.yml:228` |
| `AUTH_OAUTH_AUTHORIZATION_CODE_TTL_MINUTES` | `5` | `src/main/resources/application.yml:240` |
| `AUTH_OAUTH_AUTHORIZATION_UI_URL` | `http://localhost:3000/oauth/authorize` | `src/main/resources/application.yml:242` |
| `AUTH_OAUTH_ID_TOKEN_TTL_SECONDS` | `900` | `src/main/resources/application.yml:241` |
| `AUTH_OAUTH_PROVIDER_ENABLED` | `true` | `src/main/resources/application.yml:239` |
| `AUTH_OAUTH_REFRESH_TOKEN_TTL_DAYS` | `30` | `src/main/resources/application.yml:243` |
| `AUTH_PASSKEY_ALLOW_ORIGIN_PORT` | `false` | `src/main/resources/application.yml:236` |
| `AUTH_PASSKEY_ALLOW_ORIGIN_SUBDOMAIN` | `false` | `src/main/resources/application.yml:237` |
| `AUTH_PASSKEY_CHALLENGE_TTL_MINUTES` | `5` | `src/main/resources/application.yml:235` |
| `AUTH_PASSKEY_ENABLED` | `true` | `src/main/resources/application.yml:231` |
| `AUTH_PASSKEY_ORIGINS` | Obrigatório | `src/main/resources/application.yml:234` |
| `AUTH_PASSKEY_RP_ID` | Obrigatório | `src/main/resources/application.yml:232` |
| `AUTH_PASSKEY_RP_NAME` | `AuthKit` | `src/main/resources/application.yml:233` |
| `AUTH_PASSWORD_HIBP_CACHE_MAX_PREFIXES` | `10000` | `src/main/resources/application.yml:166` |
| `AUTH_PASSWORD_HIBP_CACHE_TTL_SECONDS` | `86400` | `src/main/resources/application.yml:165` |
| `AUTH_PASSWORD_HIBP_CONNECT_TIMEOUT_MS` | `1000` | `src/main/resources/application.yml:163` |
| `AUTH_PASSWORD_HIBP_ENABLED` | `false` | `src/main/resources/application.yml:162` |
| `AUTH_PASSWORD_HIBP_READ_TIMEOUT_MS` | `2000` | `src/main/resources/application.yml:164` |
| `AUTH_PRIVACY_POLICY_VERSION` | Obrigatório | `src/main/resources/application.yml:203` |
| `AUTH_RECOVERY_TOKEN_TTL_MINUTES` | `15` | `src/main/resources/application.yml:115` |
| `AUTH_REFRESH_COOKIE_HTTP_ONLY` | `true` | `src/main/resources/application.yml:127` |
| `AUTH_REFRESH_COOKIE_NAME` | `Refresh-Token` | `src/main/resources/application.yml:125` |
| `AUTH_REFRESH_COOKIE_PATH` | `/api/v1/auth` | `src/main/resources/application.yml:126` |
| `AUTH_REFRESH_COOKIE_SAME_SITE` | `Strict` | `src/main/resources/application.yml:129` |
| `AUTH_REFRESH_COOKIE_SECURE` | `true` | `src/main/resources/application.yml:128` |
| `AUTH_REFRESH_TOKEN_TTL_DAYS` | `7` | `src/main/resources/application.yml:114` |
| `AUTH_REGISTRATION_MODE` | Depende do recurso | `src/main/resources/application.yml:147` |
| `AUTH_REGISTRATION_STEALTH_CONFLICTS` | `true` | `src/main/resources/application.yml:148` |
| `AUTH_RETENTION_BATCH_SIZE` | `500` | `src/main/resources/application.yml:209` |
| `AUTH_RETENTION_JOB_CRON` | `0 30 3 * * *` | `src/main/resources/application.yml:211` |
| `AUTH_RETENTION_JOB_ENABLED` | `true` | `src/main/resources/application.yml:210` |
| `AUTH_RETENTION_LOCK_AT_LEAST` | `PT1M` | `src/main/resources/application.yml:111` |
| `AUTH_RETENTION_LOCK_AT_MOST` | `PT2H` | `src/main/resources/application.yml:110` |
| `AUTH_SCHEDULER_DISTRIBUTED_LOCK_ENABLED` | `true` | `src/main/resources/application.yml:108` |
| `AUTH_SCHEDULER_ENABLED` | `true` | `src/main/resources/application.yml:107` |
| `AUTH_SECURITY_EVENT_RETENTION_DAYS` | `365` | `src/main/resources/application.yml:205` |
| `AUTH_SESSION_LAST_SEEN_THROTTLE_SECONDS` | `300` | `src/main/resources/application.yml:119` |
| `AUTH_SOCIAL_CALLBACK_BASE_URL` | `http://localhost:8080` | `src/main/resources/application.yml:247` |
| `AUTH_SOCIAL_ENABLED` | `false` | `src/main/resources/application.yml:245` |
| `AUTH_SOCIAL_ISSUER_ALLOWLIST` | `https://accounts.google.com` | `src/main/resources/application.yml:246` |
| `AUTH_SOCIAL_TRANSACTION_TTL_MINUTES` | `5` | `src/main/resources/application.yml:248` |
| `AUTH_STEP_UP_PASSKEY_FRESHNESS_SECONDS` | `300` | `src/main/resources/application.yml:152` |
| `AUTH_TERMS_VERSION` | Obrigatório | `src/main/resources/application.yml:202` |
| `AUTH_TOKEN_STORAGE_BACKEND` | `redis` | `src/main/resources/application.yml:117` |
| `AUTH_TOKEN_STORAGE_JDBC_CLEANUP_DELAY_MS` | `300000` | `src/main/resources/application.yml:121` |
| `AUTH_TOKEN_STORAGE_JDBC_CLEANUP_LOCK_AT_MOST` | `PT5M` | `src/main/resources/application.yml:122` |
| `AUTH_TOKEN_STORAGE_JDBC_SESSION_CURSOR_TTL_SECONDS` | `300` | `src/main/resources/application.yml:123` |
| `AUTH_TOKEN_STORAGE_SINGLE_INSTANCE_MODE` | `false` | `src/main/resources/application.yml:118` |
| `DB_PASSWORD` | Obrigatório | `src/main/resources/application.yml:21` |
| `DB_POOL_CONNECT_TIMEOUT_MS` | `3000` | `src/main/resources/application.yml:26` |
| `DB_POOL_IDLE_TIMEOUT_MS` | `600000` | `src/main/resources/application.yml:27` |
| `DB_POOL_MAX_LIFETIME_MS` | `1800000` | `src/main/resources/application.yml:28` |
| `DB_POOL_MAX_SIZE` | `20` | `src/main/resources/application.yml:24` |
| `DB_POOL_MIN_IDLE` | `5` | `src/main/resources/application.yml:25` |
| `DB_URL` | Obrigatório | `src/main/resources/application.yml:19` |
| `DB_USERNAME` | Obrigatório | `src/main/resources/application.yml:20` |
| `HIBERNATE_JDBC_BATCH_SIZE` | `20` | `src/main/resources/application.yml:43` |
| `JWT_PRIVATE_KEY` | Obrigatório | `src/main/resources/application.yml:98` |
| `JWT_PUBLIC_KEY` | Obrigatório | `src/main/resources/application.yml:96` |
| `NETWORK_SECURITY_TRUSTED_ORIGINS` | `127.0.0.1/32` | `src/main/resources/application.yml:331` |
| `NETWORK_SECURITY_WORKER_TRUSTED_ORIGINS` | `127.0.0.1/32` | `src/main/resources/application.yml:335` |
| `RABBIT_HOST` | `localhost` | `src/main/resources/application.yml:67` |
| `RABBIT_PASSWORD` | `guest` | `src/main/resources/application.yml:70` |
| `RABBIT_PORT` | `5672` | `src/main/resources/application.yml:68` |
| `RABBIT_USERNAME` | `guest` | `src/main/resources/application.yml:69` |
| `REDIS_HOST` | `localhost` | `src/main/resources/application.yml:58` |
| `REDIS_PASSWORD` | Depende do recurso | `src/main/resources/application.yml:60` |
| `REDIS_PORT` | `6379` | `src/main/resources/application.yml:59` |
| `RESEND_API_KEY` | Obrigatório | `src/main/resources/application.yml:88` |
| `SECURITY_ARGON2_ITERATIONS` | `2` | `src/main/resources/application.yml:283` |
| `SECURITY_ARGON2_MAX_CONCURRENT` | `0` | `src/main/resources/application.yml:284` |
| `SECURITY_ARGON2_MEMORY` | `32768` | `src/main/resources/application.yml:282` |
| `SECURITY_ARGON2_PARALLELISM` | `2` | `src/main/resources/application.yml:275` |
| `WORKER_PREVIOUS_TOKENS` | Depende do recurso | `src/main/resources/application.yml:321` |
| `WORKER_TOKEN` | Obrigatório | `src/main/resources/application.yml:320` |
