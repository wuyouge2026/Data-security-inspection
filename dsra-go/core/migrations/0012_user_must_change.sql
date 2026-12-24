-- 0012_user_must_change.sql
-- 审计修复 #4：默认口令强制改密。首次登录（must_change_password=1）禁止使用业务功能，
-- 须先完成改密（ChangePassword 成功后自动清零标志）。

ALTER TABLE users ADD COLUMN must_change_password INTEGER NOT NULL DEFAULT 0;
