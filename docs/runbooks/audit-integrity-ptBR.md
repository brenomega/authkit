# Integridade ou perda de auditoria

[English](audit-integrity.md) | [Português (Brasil)](audit-integrity-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Suspenda mudanças privilegiadas se `security_audit_fail_closed_total`, `security_audit_dropped_total` ou `security_events_dropped_total` aumentar. Confira PostgreSQL, espera no pool, espaço em disco e fila de auditoria. Demonstre o rollback de uma mutação crítica, recupere a capacidade e compare as alterações de negócio com os eventos críticos da janela. Preserve as evidências originais. Trate qualquer mutação sem evento correspondente como incidente de segurança.
