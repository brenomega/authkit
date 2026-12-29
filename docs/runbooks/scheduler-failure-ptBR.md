# Falha do agendador

[English](scheduler-failure.md) | [Português (Brasil)](scheduler-failure-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Identifique o rótulo `job`, o responsável pelo lock distribuído e o horário do banco. Inspecione a última execução, o registro de lock, a saúde do PostgreSQL e os logs. Restaure a dependência, execute uma vez a tarefa com limites definidos e confirme que o contador de falhas parou de crescer. Impeça a execução simultânea de dois workers de retenção ou anonimização.
