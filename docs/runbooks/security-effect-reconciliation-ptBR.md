# Reconciliação de efeitos de segurança

[English](security-effect-reconciliation.md) | [Português (Brasil)](security-effect-reconciliation-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

O alerta `AuthKitSecurityEffectReconciliationPending` indica que o PostgreSQL já aplica uma nova `security_version`, mas a limpeza física do Redis segue pendente há mais de cinco minutos. A validação do estado ativo rejeita credenciais antigas. Preserve essa validação e as versões.

1. Registre início, digest, `security_effects_outstanding`, `security_effects_retry_total`, saúde do Redis e IDs da outbox sem credenciais.
2. Recupere conectividade, autenticação, memória e latência no Redis. Confirme PostgreSQL e lock do agendador.
3. Observe a nova tentativa automática. O sucesso incrementa `security_effects_completed_total` e zera a fila.
4. Confira a remoção física das sessões e credenciais antigas, a validade de sessões preservadas e a ausência do estado de recuperação indexado por digest.
5. Se `PROCESSING` ultrapassar o prazo de reserva, guarde os logs e deixe o reconciliador reassumir a tarefa. Evite exclusão ou conclusão manual.
6. Escale como incidente de integridade se a fila crescer, o PostgreSQL ficar indisponível ou uma credencial antiga funcionar. Preserve IDs e intervalo.

Encerre após concluir a outbox, zerar a fila, confirmar a consistência do Redis com o estado confirmado e verificar ausência de perda crítica e erros de integridade.
