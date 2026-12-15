CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE IF NOT EXISTS categories(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text UNIQUE NOT NULL);
CREATE TABLE IF NOT EXISTS warehouses(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL);
CREATE TABLE IF NOT EXISTS warehouse_zones(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), warehouse_id uuid NOT NULL REFERENCES warehouses ON DELETE CASCADE, code text NOT NULL, UNIQUE(warehouse_id,code));
CREATE TABLE IF NOT EXISTS users(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), email text UNIQUE NOT NULL, full_name text NOT NULL, role text NOT NULL CHECK(role IN ('Administrator','Manager','Employee')), password_hash text NOT NULL);
ALTER TABLE users ADD COLUMN IF NOT EXISTS active boolean NOT NULL DEFAULT true;
CREATE TABLE IF NOT EXISTS employees(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),user_id uuid UNIQUE REFERENCES users ON DELETE SET NULL,full_name text NOT NULL,position text NOT NULL DEFAULT 'Сотрудник',phone text,active boolean NOT NULL DEFAULT true,created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS sessions(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE, token_hash text UNIQUE NOT NULL, expires_at timestamptz NOT NULL, created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS idx_sessions_token ON sessions(token_hash);
CREATE TABLE IF NOT EXISTS products(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL, sku text UNIQUE NOT NULL, barcode text, description text NOT NULL DEFAULT '', category_id uuid REFERENCES categories, unit text NOT NULL DEFAULT 'pcs', min_stock integer NOT NULL DEFAULT 0 CHECK(min_stock>=0), created_at timestamptz NOT NULL DEFAULT now());
ALTER TABLE products ADD COLUMN IF NOT EXISTS archived boolean NOT NULL DEFAULT false;
CREATE TABLE IF NOT EXISTS inventory(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), product_id uuid NOT NULL REFERENCES products, zone_id uuid NOT NULL REFERENCES warehouse_zones, quantity integer NOT NULL DEFAULT 0 CHECK(quantity>=0), UNIQUE(product_id,zone_id));
CREATE TABLE IF NOT EXISTS stock_movements(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), product_id uuid NOT NULL REFERENCES products, quantity integer NOT NULL CHECK(quantity>0), movement_type text NOT NULL, from_zone_id uuid REFERENCES warehouse_zones, to_zone_id uuid REFERENCES warehouse_zones, user_id uuid REFERENCES users, comment text NOT NULL DEFAULT '', created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS devices(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), name text NOT NULL, kind text NOT NULL, serial text UNIQUE NOT NULL, zone_id uuid REFERENCES warehouse_zones, status text NOT NULL DEFAULT 'online', last_seen timestamptz NOT NULL DEFAULT now());
ALTER TABLE devices ADD COLUMN IF NOT EXISTS battery_level integer NOT NULL DEFAULT 100 CHECK(battery_level BETWEEN 0 AND 100);
ALTER TABLE devices ADD COLUMN IF NOT EXISTS software_version text NOT NULL DEFAULT '1.0.0';
CREATE TABLE IF NOT EXISTS rfid_tags(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), epc text UNIQUE NOT NULL, product_id uuid NOT NULL REFERENCES products);
CREATE TABLE IF NOT EXISTS rfid_events(id uuid PRIMARY KEY DEFAULT gen_random_uuid(), epc text NOT NULL, reader_id uuid REFERENCES devices, zone_id uuid REFERENCES warehouse_zones, seen_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS device_events(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),device_id uuid NOT NULL REFERENCES devices ON DELETE CASCADE,event_type text NOT NULL,message text NOT NULL,created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS notifications(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),title text NOT NULL,message text NOT NULL,is_read boolean NOT NULL DEFAULT false,created_at timestamptz NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS audit_logs(id uuid PRIMARY KEY DEFAULT gen_random_uuid(),actor_id uuid REFERENCES users ON DELETE SET NULL,action text NOT NULL,entity text NOT NULL,entity_id text NOT NULL,details jsonb NOT NULL DEFAULT '{}'::jsonb,created_at timestamptz NOT NULL DEFAULT now());
CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_device_events_created ON device_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_movements_created ON stock_movements(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_inventory_product ON inventory(product_id);
INSERT INTO warehouses(name) SELECT 'Основной склад' WHERE NOT EXISTS(SELECT 1 FROM warehouses);
INSERT INTO warehouse_zones(warehouse_id,code) SELECT w.id,z.code FROM warehouses w CROSS JOIN (VALUES('A-01'),('A-02'),('B-01'),('C-01'),('D-01'),('E-01')) z(code) ON CONFLICT DO NOTHING;
INSERT INTO categories(name) VALUES ('Электроника'),('Комплектующие'),('Упаковка'),('Инструменты'),('Расходные материалы') ON CONFLICT DO NOTHING;
INSERT INTO products(name,sku,barcode,category_id,unit,min_stock)
SELECT 'Товар '||n, 'SKU-'||lpad(n::text,3,'0'), '460000'||lpad(n::text,7,'0'), (SELECT id FROM categories ORDER BY name LIMIT 1), 'шт.', 5 FROM generate_series(1,30)n ON CONFLICT DO NOTHING;
INSERT INTO inventory(product_id,zone_id,quantity) SELECT p.id,z.id, 12+(row_number() over())::int%80 FROM products p CROSS JOIN LATERAL(SELECT id FROM warehouse_zones ORDER BY code LIMIT 1) z ON CONFLICT DO NOTHING;
INSERT INTO devices(name,kind,serial,zone_id,status)
SELECT 'RFID считыватель '||n,'rfid_reader','RFID-'||lpad(n::text,3,'0'),(SELECT id FROM warehouse_zones ORDER BY code OFFSET ((n-1)%6) LIMIT 1),'online' FROM generate_series(1,5)n ON CONFLICT(serial) DO NOTHING;
INSERT INTO devices(name,kind,serial,zone_id,status)
SELECT 'Терминал ТСД '||n,'terminal','TSD-'||lpad(n::text,3,'0'),(SELECT id FROM warehouse_zones ORDER BY code OFFSET ((n-1)%6) LIMIT 1),'online' FROM generate_series(1,5)n ON CONFLICT(serial) DO NOTHING;
INSERT INTO devices(name,kind,serial,zone_id,status)
SELECT 'Камера склада '||n,'camera','CAM-'||lpad(n::text,3,'0'),(SELECT id FROM warehouse_zones ORDER BY code OFFSET ((n-1)%6) LIMIT 1),'online' FROM generate_series(1,8)n ON CONFLICT(serial) DO NOTHING;
INSERT INTO devices(name,kind,serial,zone_id,status)
SELECT 'Сетевое устройство '||n,CASE WHEN n<=2 THEN 'router' ELSE 'switch' END,'NET-'||lpad(n::text,3,'0'),(SELECT id FROM warehouse_zones ORDER BY code OFFSET ((n-1)%6) LIMIT 1),'online' FROM generate_series(1,10)n ON CONFLICT(serial) DO NOTHING;
INSERT INTO rfid_tags(epc,product_id) SELECT 'EPC-'||lpad(row_number() over()::text,6,'0'),id FROM products ORDER BY sku LIMIT 20 ON CONFLICT(epc) DO NOTHING;
