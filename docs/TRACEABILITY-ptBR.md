# Rastreabilidade dos requisitos da v0.1

[English](TRACEABILITY.md) | [Português (Brasil)](TRACEABILITY-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Esta matriz liga requisitos a componentes e provas. Os resultados de cada versão ficam no relatório assinado da distribuição. Consulte os [critérios](release/RELEASE_GATES-ptBR.md).

| ID | Disposição normativa | Implementação/migration principal | Teste ou prova |
| --- | --- | --- | --- |
| AK-001 | RP Google/OIDC genérico permitido; state/nonce/PKCE; `(issuer, subject)`; sem auto-link por e-mail; link/unlink explícito; descarte de tokens | Controllers/services/clients sociais; V20 | Identidade social, emissor, concorrência e fluxos reais dos provedores |
| AK-002 | Mudança segura de e-mail com request/confirm/cancel, aviso ao antigo e revogação | `EmailChangeService`; V17 | Testes positivos, replay, colisão e vencedor concorrente |
| AK-003 | ACTIVE/SUSPENDED/DELETION_PENDING e anonimização irreversível; suspender/reativar completos | Lifecycle/admin; V15–V16 | Testes de estado, autoridade, auditoria e migration |
| AK-004 | Carência 0–30 dias (padrão 7), cancelamento, anonymize/purge idempotentes | Lifecycle/anonymization; V15–V18 | Limites, retry, cancelamento e permissão de purge |
| AK-005 | USER/PLATFORM_ADMIN; migração segura; último admin; `tenant_id` pessoal; clients globais | Segurança/admin/tenant; V15 | Migrations fresh/upgrade, trigger DB e regressão do filtro admin |
| AK-006 | Senha nullable para conta social-only | User/auth; V15 | Testes de entidade/login/social e PostgreSQL |
| AK-007 | Registro public/restricted explícito | Registration/validator | Dois modos e fail-fast prod |
| AK-008 | GET/POST authorize convencional, redirect exato, erros padrão, Code+PKCE S256/state/nonce | OAuth; V21 | Transação browser, redirect e PKCE |
| AK-009 | Refresh OAuth opaco/rotativo por família; replay revoga família | OAuth; V21 | Rotação serial/concorrente e replay |
| AK-010 | Userinfo/introspection/revocation padrão; chains/classes corretas; discovery/JWKS/ID token | OAuth/security | Wire, audience, autenticação, revogação e classes |
| AK-011 | Transação login/consent assinada, expirável, retomável e one-time | Codec/service OAuth; V21, V29 | Inspect/approve/deny/replay/rollback de audit |
| AK-012 | Bootstrap admin offline one-shot e plano PLATFORM_ADMIN completo com step-up | Bootstrap/admin; V25 | Singleton, rejeição, rollback, cursor/sessão/admin e drill CLI golden limpo |
| AK-013 | Metadados seguros, lastSeen limitado, introspecção autenticada e revogação imediata | Session/storage/introspection; V19 | Redis 7/JDBC, paginação, throttle e HTTP |
| AK-014 | Recovery/storage one-time atômico com commit/retry/compensação | Redis Lua/JDBC/services; V17 | Fault injection e lifecycle real Redis/PG |
| AK-015 | Confirmação/estados one-time seguros em concorrência | Locks registration/email-change | Barriers com um vencedor exato |
| AK-016 | Templates externos obrigatórios, renderer restrito, fragmento seguro e aceitação/retry honesto | Email/outbox; V22 | Traversal/variáveis/timing e SMTP local |
| AK-017 | Audit crítico síncrono/transacional aborta mutação | Eventos/audit | Fault injection com rollback |
| AK-018 | Role/processo de retention separado com purge auditado | Retention gateway; V18/V23 | Permissões reais PostgreSQL e purge log |
| AK-019 | Rejeitar `token_use` ausente/ambíguo e separar classes | Política JWT | Fixtures/decoder negativos |
| AK-020 | Sem perfil/chave de teste em artefatos/contexto | Maven/Docker/scripts | Inspeção JAR/contexto/imagem local final |
| AK-021 | Counter passkey monotônico concorrente; step-up/último autenticador | Passkey/social/MFA; V16/V20 | CAS/replay/concorrência/remoção |
| AK-022 | Export versionado completo sem secrets | Profile/export | Fixture completa/redaction, step-up e audit |
| AK-023 | Prod canônico e Compose AuthKit+PG17+Redis7+TLS hardened com secrets | Prod/golden; V23 | Instalação V1–V29, TLS, bootstrap e smoke do operador |
| AK-024 | Retry-After, duplicatas, JSON estrito, CORS HTTPS, peers confiáveis e Redis fail-closed | Filtros/config edge | HTTP negativo, spoof/depth e falhas |
| AK-025 | OpenAPI semântico, schemas/validação/headers/exemplos/erros/paginação e requestId | OpenAPI/respostas | Contrato semântico e correlação manual |
| AK-026 | Matriz negativa/concorrente/one-time completa | Suítes transversais | Suíte limpa, PostgreSQL 17 e Redis 7 reais e casos negativos |
| AK-027 | Provas reais TLS/providers/client/JWKS | Instruções/scripts reproduzíveis | Topologias de navegador, aceite dos provedores, clientes externos, conformidade e rotação |
| AK-028 | Backup/restore, falhas, alertas/runbook e carga/burst/soak 4h | Operação/scripts | Recuperação fora do host, roteamento de alertas e carga de referência de quatro horas |
| AK-029 | Scans, OCI amd64/arm64, SBOM, checksums, assinatura e provenance | CI/automação local | Scans fixados, índice do registro, SBOM e atestações vinculadas à origem |
| AK-030 | Docs EN normativo/pt-BR integral e exemplos same/cross-site | Docs e `samples/` | Testes sample, sintaxe JS e scan de links/pares passam |
| AK-031 | Apache-2.0, políticas OSS, DCO/sem CLA, POM | Raiz/POM | Model/build Maven |
| AK-032 | Sem claims exagerados nem textos obsoletos de prompts/audits | Docs canônicas e limpeza absorvida | Scan de claims/referências e inspeção do source artifact passam |
| AK-033 | Support matrix experimental/não suportado, honesto e opt-in | Matriz bilíngue/isolação | Defaults/regressão |
| AK-034 | Prod Redis/direct/SMTP TLS/HIBP/fail-closed/TTL≤300; alternativa Resend | Config prod/golden | Validator/provider/Compose |
| AK-035 | Remover phone de modelo/DB/DTO/export/OpenAPI/docs | User/contracts; V15 | Compile/search/migração |
| AK-036 | Identidade verificável da distribuição | [v0.1.0](RELEASING-ptBR.md) | Verificar release.json, checksums e proveniência contra o commit aprovado |
| AK-037 | `ACCEPTED` é aceitação do provider, nunca inbox | Outbox/provider; V22 | Migration/provider/linha SMTP local |

A promoção exige os 16 gates, revisão independente e autorização do mantenedor.
