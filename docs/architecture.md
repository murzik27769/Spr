# Архитектура

WMNMS — модульный монолит: SPA на React/TypeScript обращается к одному Rust/Axum API, который хранит состояние в PostgreSQL через SQLx. Compose запускает PostgreSQL, backend и Vite frontend.

## Runtime-модули

- Auth: Argon2, серверные сессии с HttpOnly cookie; роли Administrator, Manager, Employee.
- Inventory: операции приёмки, перемещения и списания атомарно изменяют inventory и stock_movements.
- Devices: общая таблица устройств, endpoints камер, сети, терминалов и RFID-считывателей.
- Simulators: фоновые Tokio-задачи переключаемы; генерируют статусы устройств и записи событий.
- Realtime: Axum WebSocket endpoint `/api/v1/ws` использует ограниченный broadcast-канал.
- Analytics: агрегаты читаются из PostgreSQL, а не формируются как mock-данные.

Все даты записываются PostgreSQL в UTC. Секреты конфигурируются окружением; демонстрационные пароли предназначены только для локального запуска.
