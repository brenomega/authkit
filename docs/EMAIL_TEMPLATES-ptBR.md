# Contrato de templates de e-mail do operador

[English](EMAIL_TEMPLATES.md) | [Português (Brasil)](EMAIL_TEMPLATES-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

A aplicação integradora é responsável por todo texto, HTML, localização, texto jurídico e branding de produção. O AuthKit não gera esses assets. Ele carrega um diretório read-only do operador no startup, rejeita template ausente ou inválido e realiza apenas substituição escapada e não executável.

Forneça `<stem>.subject.txt` e `<stem>.body.html` para cada stem:

| Stem | Finalidade | Placeholder obrigatório |
| --- | --- | --- |
| `email-confirmation` | Verificar nova conta | `{{action_url}}` |
| `password-recovery` | Redefinir senha | `{{action_url}}` |
| `password-changed` | Notificar alteração de senha | nenhum |
| `email-change-confirmation` | Verificar novo endereço | `{{action_url}}` |
| `email-change-requested` | Notificar endereço antigo | nenhum |
| `email-changed` | Notificar conclusão | nenhum |
| `email-change-cancelled` | Notificar cancelamento | nenhum |

Subjects devem ter uma linha não vazia de até 255 caracteres. Bodies devem ser arquivos UTF-8 não vazios, dentro do limite configurado (64 KiB por padrão). O renderer rejeita scripts, URLs JavaScript, handlers inline, iframe/object/embed, traversal, escape por symlink, placeholders desconhecidos/malformados e action URLs ausentes. Valores substituídos recebem escape HTML.

`action_url` transporta o segredo one-time no fragmento da URL, não na query. O frontend deve ler o fragmento em memória, removê-lo imediatamente com `history.replaceState`, enviá-lo no corpo JSON sobre TLS e nunca colocá-lo em logs, analytics, referrers, persistência ou relatórios de erro de terceiros.
O corpo renderizado em `email_outbox.body` contém a URL de entrega e seu fragmento até a remoção do registro. A confirmação guarda um hash. Trate a outbox, os snapshots do banco e os backups como dados sensíveis. Restrinja o acesso aos operadores de entrega e recuperação, cifre os backups e defina uma política de retenção para o corpo e suas cópias. A rotina de retenção de auditoria não remove registros da outbox.


SMTP recebe uma tentativa de transporte por claim durável da outbox e preserva o UUID exato da outbox em `Message-ID` e `X-AuthKit-Message-Id` durante reclaim. Como SMTP não possui um comando portável de idempotência, o relay de produção precisa demonstrar deduplicação dessa identidade estável em um drill aceitação→crash→reclaim; o startup de produção exige a declaração explícita `AUTH_EMAIL_SMTP_DEDUPLICATION_GUARANTEED=true` do operador. Um relay que não passa no drill não é uma configuração SMTP de produção suportada na v0.1. Resend usa idempotência do provider com retries internos limitados. `ACCEPTED` e `accepted_at` significam apenas aceite do provider, nunca entrega, leitura ou localização na inbox/spam.
