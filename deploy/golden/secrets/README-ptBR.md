# Contrato de arquivos de segredos

[English](README.md) | [Português (Brasil)](README-ptBR.md)

O inglês é autoritativo quando houver divergência de tradução.

Crie o diretório com modo `0700` e os arquivos com modo `0444`. Mantenha o conteúdo fora do Git. No Compose local, a montagem somente leitura preserva o inode do arquivo. Os usuários internos do AuthKit, Redis e Caddy precisam conseguir ler a montagem. O diretório privado restringe o acesso no host. Em um orquestrador com segredos nativos, use o UID/GID interno e permissões mais restritas.

Crie os arquivos abaixo.

- `postgres_owner_password`, `postgres_app_password` e `postgres_retention_password`
- `redis_password`
- `jwt_public.pem` e `jwt_private.pem`
- `audit_hash_pepper`, `mfa_encryption_key` e `worker_token`
- `email_provider_credential`
- `tls_certificate.pem` e `tls_private_key.pem`

Gere valores aleatórios e independentes para cada senha e token. O par JWT deve ser RSA com pelo menos 2048 bits. O certificado TLS deve cobrir `AUTHKIT_PUBLIC_HOST`. O Flyway usa a credencial de owner. As consultas da aplicação usam `authkit_app`, e a retenção usa `authkit_retention_worker` e suas funções restritas.

Use a senha SMTP em `email_provider_credential` quando `AUTHKIT_EMAIL_PROVIDER_TYPE=smtp`, ou a chave da API Resend quando o tipo for `resend`. Crie um arquivo novo com a credencial do provedor selecionado ao trocar de provedor.

Gere `mfa_encryption_key` com 32 bytes aleatórios codificados em Base64. Para as senhas dos bancos, o pepper e o token do worker, gere valores hexadecimais independentes de 32 bytes. Por exemplo, use `openssl rand -base64 32` para a chave e `openssl rand -hex 32` para cada valor hexadecimal. Grave cada saída diretamente no arquivo privado correspondente antes de ajustar as permissões.
