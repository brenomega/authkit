# Espera persistente no pool PostgreSQL

[English](database-pool-pressure.md) | [Português (Brasil)](database-pool-pressure-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Registre `hikaricp_connections_active`, `idle`, `pending`, latência de aquisição e `pg_stat_activity`. Investigue transações lentas ou abandonadas e saturação antes de alterar o pool. Cancele apenas uma consulta identificada como insegura pelo procedimento do operador. Verifique se a fila permanece zerada por dez minutos e repita as provas de prontidão e carga mista.
