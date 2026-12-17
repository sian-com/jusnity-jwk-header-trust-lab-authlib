-- 教材用の最小ポータル（非公式・架空データ・脆弱な main ブランチ）
-- 利用者名・氏名・パスワードはすべて架空のデモ用の値です。

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE ROLE portal_app LOGIN PASSWORD 'portal_app_demo_pass';

CREATE TABLE lab_meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

-- 利用者と役割の台帳（サーバー側の正本）
CREATE TABLE portal_users (
    id            INTEGER PRIMARY KEY,
    username      TEXT NOT NULL UNIQUE,
    display_name  TEXT NOT NULL,
    role          TEXT NOT NULL CHECK (role IN ('admin', 'member')),
    password_hash TEXT NOT NULL
);

INSERT INTO lab_meta (key, value) VALUES ('seed', 'jwk-trust-v1');

-- パスワードは bcrypt（pgcrypto）で保管（デモ用の固定値。本番に流用しない）
INSERT INTO portal_users (id, username, display_name, role, password_hash) VALUES
    (101, 'alice', '山田 太郎', 'admin',  crypt('alice-demo-pass', gen_salt('bf', 8))),
    (102, 'bob',   '佐藤 花子', 'member', crypt('bob-demo-pass',   gen_salt('bf', 8))),
    (103, 'carol', '鈴木 一郎', 'member', crypt('carol-demo-pass', gen_salt('bf', 8))),
    (104, 'dave',  '田中 次郎', 'admin',  crypt('dave-demo-pass',  gen_salt('bf', 8)));

GRANT SELECT ON lab_meta TO portal_app;
GRANT SELECT ON portal_users TO portal_app;
GRANT UPDATE (role) ON portal_users TO portal_app;
