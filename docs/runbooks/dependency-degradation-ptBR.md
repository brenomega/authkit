# Degradação de dependências

[English](dependency-degradation.md) | [Português (Brasil)](dependency-degradation-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Confirme os rótulos e o início UTC do alerta. Inspecione `/actuator/health` e os serviços Redis e PostgreSQL mantendo as proteções ativas. No Redis, verifique DNS, TLS, autenticação, memória e latência. Recupere a dependência, confirme que `security_abuse_control_fail_closed_total` parou de crescer e teste login, refresh, autenticação reforçada e exclusão. Escale se os contadores continuarem crescendo. Registre comandos, métricas e intervalo.
