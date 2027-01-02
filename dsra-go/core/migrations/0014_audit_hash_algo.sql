-- 0014_audit_hash_algo.sql
-- AUD-P2-18：审计链哈希算法逐条标记——注入 HMAC 密钥后新条目为 hmac 模式，
-- 存量条目保持 sha256；VerifyChain 按逐条算法校验（混合链兼容）。

ALTER TABLE operation_logs ADD COLUMN hash_algo TEXT NOT NULL DEFAULT 'sha256';
