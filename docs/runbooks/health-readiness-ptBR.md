# Falha de saúde e prontidão

[English](health-readiness.md) | [Português (Brasil)](health-readiness-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Registre o intervalo UTC e o estado dos componentes em `/actuator/health`. Confira, nessa ordem, PostgreSQL, Redis, disco, memória da JVM e validação de inicialização. Recupere dependências com a validação de produção e os controles de segurança ativos. A prontidão exige dependências saudáveis e testes autenticados bem-sucedidos.
