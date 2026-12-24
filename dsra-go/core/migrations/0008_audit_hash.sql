-- 0008_audit_hash.sql
-- O15 对齐：操作日志哈希链防篡改列（prev_hash + self_hash）。
-- 兼容旧 Python 库（列已存在）：migrate runner 逐语句执行并容忍 duplicate column 错误。

ALTER TABLE operation_logs ADD COLUMN prev_hash TEXT;
ALTER TABLE operation_logs ADD COLUMN self_hash TEXT;
