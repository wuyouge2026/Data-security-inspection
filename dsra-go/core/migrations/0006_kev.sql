-- 0006_kev.sql
-- N16/D16 补齐：KEV（在野利用）标注列 + CNVD/CNNVD 兼容导入。
-- Python 版 nvd_cves 具备 kev 列（mark_kev 打标口径）；Go 版补齐。

ALTER TABLE nvd_cves ADD COLUMN kev INTEGER NOT NULL DEFAULT 0;
