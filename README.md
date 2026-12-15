# WMNMS — Warehouse Management & Network Monitoring System

Учебная система управления складом с программными симуляторами RFID, камер и сетевых устройств.

## Запуск

Установите Docker Desktop и выполните `docker compose up --build`. Откройте http://localhost:5173. Для локального учебного окружения аккаунт администратора: `admin@wmnms.local`, пароль `Admin123!`. Учётная запись создаётся при первом старте API, пароль сохраняется в Argon2-хеше.

Дополнительные локальные демо-учётные записи: `manager@wmnms.local` / `Manager123!` (Manager) и `employee@wmnms.local` / `Employee123!` (Employee). Они также создаются при первом запуске и предназначены только для локальной демонстрации.

Текущий начальный срез включает рабочий интерфейс с обзором склада, остатками и журналом, API на Rust/Axum, PostgreSQL и демонстрационные данные. Пароль демонстрационного пользователя задаётся конфигурацией seed, в базе хранится Argon2-хеш.

### Проверки

```powershell
cd backend
cargo fmt --check
cargo check --offline
cargo test --offline
cargo clippy --offline -- -D warnings
cd ..\frontend
npm.cmd run build
```

API доступно на `http://localhost:8080`, интерфейс — на `http://localhost:5173`. Основные маршруты: `/api/v1/auth/{login,me,logout}`, `/api/v1/products`, `/api/v1/inventory` и складские операции `/receive`, `/transfer`, `/write-off`; мониторинг — `/devices`, `/cameras`, `/network/devices`, `/rfid/{tags,events}`, ТСД — `/terminals` и `/terminals/scan`, аналитика — `/analytics/{dashboard,movements,devices}`, уведомления — `/notifications`, WebSocket — `/api/v1/ws`.

## Структура

- `backend/` — Rust API и бизнес-логика.
- `frontend/` — React + TypeScript интерфейс.
- `database/migrations/` — SQL миграции.
- `docs/` — архитектура, база данных и API.

Демо-система предназначена для локального запуска. Перед развёртыванием вне учебного окружения замените секреты и настройте TLS.
