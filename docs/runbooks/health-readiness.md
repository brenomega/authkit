# Health and readiness failure

[English](health-readiness.md) | [Português (Brasil)](health-readiness-ptBR.md)

English is authoritative when translations differ.

Capture the UTC interval and `/actuator/health` component statuses. Check PostgreSQL, Redis, disk, JVM memory and application startup validation in that order. Restore dependencies without disabling production validation or security controls. Readiness is recovered only after dependency health is green and authenticated smoke tests pass.
