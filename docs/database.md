# База данных

`database/migrations/001_init.sql` — идемпотентный bootstrap schema, применяемый backend при старте. Используются UUID, внешние ключи, уникальные SKU/EPC/серийные номера и CHECK-ограничение неотрицательного inventory.

Основные таблицы: `users`, `sessions`, `categories`, `warehouses`, `warehouse_zones`, `products`, `inventory`, `stock_movements`, `devices`, `rfid_tags`, `rfid_events`, `device_events`, `notifications`.

Устройства разделяются по `kind`: `rfid_reader`, `terminal`, `camera`, `router`, `switch`. Для терминалов хранятся `battery_level` и `software_version`. Складские записи ссылаются на товар и зону; движение содержит тип, количество, исходную/целевую зоны, пользователя, комментарий и UTC timestamp. Приёмка, перемещение и списание выполняют изменение остатка и запись истории в одной SQL-транзакции.

Seed при старте создаёт шесть зон, 30 товаров, пять RFID-считывателей, пять терминалов, восемь камер, десять сетевых устройств, RFID-метки и три демо-пользователя с Argon2-хешами паролей.
