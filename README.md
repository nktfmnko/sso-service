# SSO Service

Микросервис аутентификации и авторизации (Single Sign-On) на Go с gRPC API, JWT-токенами и хранением refresh-сессий в PostgreSQL.

## Возможности

- **Регистрация пользователей** с хешированием паролей (`bcrypt`).
- **Аутентификация (Login)** с выдачей короткоживущего JWT access-токена (подпись `HS256` секретом конкретного приложения) и криптостойкого refresh-токена.
- **Ротация refresh-токенов (Refresh)** в рамках транзакции PostgreSQL: старая сессия отзывается (`revoked_at`), одновременно создаётся новая. Refresh-токены хранятся в БД в виде `SHA-256`-хеша.
- **Выход из аккаунта (Logout)** с отзывом текущей или всех активных сессий пользователя.
- **Поддержка Web- и нативных клиентов**: при наличии заголовка `origin` или `content-type` (`application/grpc-web`, `application/json`) refresh-токен передаётся и очищается через `HttpOnly` cookie (`SameSite=Strict`).
- **Graceful shutdown** gRPC-сервера и пула подключений к БД по сигналам `SIGINT` и `SIGTERM`.

## Стек технологий

- **Язык:** Go 1.26
- **Транспорт:** gRPC, Protobuf (`github.com/nktfmnko/sso_protos`)
- **База данных:** PostgreSQL 18 (`pgx/v5`, `pgxpool`)
- **Аутентификация:** `golang-jwt/jwt/v5`, `golang.org/x/crypto/bcrypt`
- **Конфигурация:** `cleanenv` (YAML + переменные окружения)
- **Логирование:** стандартный `log/slog`
- **Инфраструктура:** Docker Compose, SQL-миграции
