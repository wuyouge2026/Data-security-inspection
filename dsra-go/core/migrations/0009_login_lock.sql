-- 0009_login_lock.sql
-- O11 对齐：登录失败锁定（连续 5 次失败锁 5 分钟）。
-- 兼容旧 Python 库（列已存在）：migrate runner 容忍 duplicate column。

ALTER TABLE users ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN locked_until TIMESTAMP;
