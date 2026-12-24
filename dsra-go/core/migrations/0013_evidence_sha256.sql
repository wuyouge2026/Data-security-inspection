-- 0013_evidence_sha256.sql
-- 证据完整性（修复 P2：证据密文无认证保护，落盘文件被篡改无留痕）。
-- 记录每个证据密文文件的 SHA-256；空串 = 历史数据（读取时跳过校验）。

ALTER TABLE evidence_materials ADD COLUMN file_sha256 TEXT NOT NULL DEFAULT '';
