Single-machine Data Security Risk Assessment Software (DSRA-Go) v2.0.0
Based on GB/T 45577-2025

START:    Double-click DSRA-Go.exe
SELFTEST: DSRA-Go.exe -selftest  (30-step end-to-end verification)
VERSION:  DSRA-Go.exe -version

NOTES:
1. The "rules" folder MUST stay next to DSRA-Go.exe (tech-check rule packs).
2. Runtime data lives in the "data" folder (database / evidence / reports).
   Back it up before uninstalling or migrating.
3. First launch auto-creates default admin "admin" with a RANDOM initial password,
   written to data/initial_admin_password.txt. You must change it at first login;
   the file is removed automatically after a successful password change.
4. Delivery bundles (.zip with password) use legacy PKWARE ZipCrypto for
   compatibility. For sensitive evidence prefer the EVI encrypted package
   (整改证据归档, AES-based) over network transfer.
5. See "使用手册.md" (user manual, UTF-8) for full instructions.
