# Anomalia nas falhas de autenticação

[English](authentication-anomaly.md) | [Português (Brasil)](authentication-anomaly-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Correlacione a taxa de falhas com IDs de requisição, dimensões mascaradas da auditoria, bloqueios e contadores dos limitadores global e por endpoint. Preserve a janela do incidente. Verifique provedores, dependências e mudanças recentes de configuração antes de classificar o evento como ataque. Aplique os limites de borda documentados, investigue as contas afetadas e confira a volta das autenticações ao padrão habitual com hash de senha, bloqueio e rejeição segura ativos. Encerre o alerta após a normalização e com perda de auditoria zero.
