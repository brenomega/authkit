# E-mails em estado DEAD

[English](email-dead.md) | [Português (Brasil)](email-dead-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Liste linhas DEAD por ID, hash do destinatário, tentativas e resposta do provedor, sem expor corpos ou tokens. Corrija primeiro credenciais, cota, TLS ou modelo. Consulte a identidade estável da mensagem e da outbox no provedor antes de repetir o envio para evitar duplicar uma mensagem aceita. Use apenas a operação documentada da outbox e confirme o estado `ACCEPTED`. Preserve a evidência do incidente.
