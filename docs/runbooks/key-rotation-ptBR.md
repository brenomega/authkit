# Rotação de chaves e credenciais

[English](key-rotation.md) | [Português (Brasil)](key-rotation-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Identifique o token anterior do worker ou a chave JWT/MFA em retirada. Confirme que todos os consumidores receberam a nova chave e o ID. Atualize cada consumidor e acompanhe a autenticação. Mantenha os materiais de verificação e decifragem até o fim da sobreposição e da validade máxima de tokens e mensagens. Quando o uso anterior chegar a zero, revogue e remova a chave. Verifique a rejeição de `kid` desconhecido e revogado e registre os IDs sem segredos.

O alerta crítico `AuthKitKeyLifecycleFailure` corresponde a `security_key_lifecycle_failure_total{family="signing|jwks|mfa"}`. Falhas de assinatura, publicação do JWKS e criptografia ou decifragem de MFA preservam a exceção original. Recupere as chaves atuais e anteriores corretas antes de retomar. Mantenha a validação de assinatura e da tag de autenticação. Monitore a disponibilidade durante a rotação, pois falhas na inicialização impedem a coleta de métricas.

## Pepper de auditoria e invalidação coordenada

A versão 0.1 aceita um único pepper de auditoria, sem sobreposição ou fallback. A rotação invalida os digests de recuperação em Redis e JDBC, intenções pendentes de ativação e revogação, hashes dos códigos de reserva MFA ainda válidos, dimensões dos limites de abuso e assinaturas dos cursores administrativos. Pseudônimos e hashes de eventos de segurança e consentimento também dependem dessa raiz. Hashes de refresh, chaves JWT, TOTP e bloqueios de conta usam estados independentes. Cursores de sessão em Redis são identificadores opacos aleatórios.

1. Registre UTC, árvore, SHA do pacote, digest OCI e IDs de versão dos segredos. Ative manutenção na borda com proteções de abuso. Aguarde `security_effects_outstanding` zerar e todos os e-mails de recuperação chegarem a estados terminais. Recupere dependências e aguarde a reconciliação ou o cancelamento de ativações expiradas. Adie a rotação se restarem efeitos pendentes.
2. Guarde os backups cifrados de PostgreSQL e Redis e o pepper antigo no arquivo restrito de auditoria histórica com a hora da mudança e os IDs dos eventos. Preserve hashes históricos. Use o material antigo apenas para verificação offline, sob a política de retenção.
3. Pare AuthKit e seus jobs, mantendo PostgreSQL e Redis ativos. No ambiente isolado de prova, execute os comandos abaixo com nomes validados. Eles invalidam recuperação pendente, códigos de reserva e limites de abuso. Oriente os usuários a solicitar novos links e gerar códigos após autenticação forte.
4. Substitua o pepper montado pelo gerenciador de segredos e recrie o AuthKit com o procedimento Compose. A reinicialização também limpa os limites locais. Cursores administrativos antigos serão rejeitados. Mantenha os controles de borda ativos e registre essa reinicialização dos limites.
5. Antes de reabrir, confirme a rejeição de links, códigos e cursores antigos, o funcionamento dos novos e o uso de TOTP, passkey e senha. Verifique a criação de novos códigos após autenticação reforçada. Exija zero efeitos pendentes, e-mails DEAD, perda de auditoria crítica e erros de integridade. Preserve resultados redigidos, contagens, métricas e IDs de versões dos segredos.

Defina `AUTHKIT_APP_CONTAINER`, `AUTHKIT_POSTGRES_CONTAINER` e `AUTHKIT_REDIS_CONTAINER` com os três containers validados.

```sh
docker stop "$AUTHKIT_APP_CONTAINER"
docker exec -i "$AUTHKIT_POSTGRES_CONTAINER" sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"' <<'SQL'
BEGIN;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM security_effect_outbox WHERE status <> 'COMPLETED')
  THEN RAISE EXCEPTION 'unresolved security effects'; END IF;
END $$;
DELETE FROM auth_recovery_tokens;
DELETE FROM auth_recovery_activations;
UPDATE mfa_backup_codes SET used_at = CURRENT_TIMESTAMP WHERE used_at IS NULL;
COMMIT;
SQL
docker exec "$AUTHKIT_REDIS_CONTAINER" sh -c '
  export REDISCLI_AUTH="$(cat /run/secrets/redis_password)"
  for pattern in "recovery:*" "login_*:*" "mfa_*:*" "passkey_*:*" "registration_*:*" "email_confirmation_*:*" "password_recovery_*:*" "password_reset_*:*" "refresh_ip:*" "oauth_*:*" "admin_write_tenant:*" "profile_write_user:*" "step_up_*:*" "account_deletion_user:*" "session_list_user:*"; do
    redis-cli --scan --pattern "$pattern" | while IFS= read -r key; do
      redis-cli UNLINK "$key" >/dev/null
    done
  done'
```

Recrie os serviços com a nova versão do segredo. Um simples reinício pode preservar o valor antigo. O rollback exige backups correspondentes do banco, Redis e pepper durante manutenção. Prova local
`./mvnw -Dtest=CrossStoreAtomicityIntegrationTest#coordinatedPepperInvalidationRejectsOldRecoveryBackupAndCursorState test`.
