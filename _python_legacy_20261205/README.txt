Python 版（v1.1.0）完整归档 —— 2026-12-05
=============================================

本目录保存了 Python 版数据安全风险评估软件的全部源代码与资源，
Go 版（dsra-go/）为本软件唯一维护版本。

归档内容：
- 全部 Python 源码（main.py 等 33 个模块 + test_*.py 14 个测试）
- ui/                    PySide 界面层
- repositories/          Python 数据层
- data/                  Python 版数据库（dsra.db）+ 证据密钥（evidence.key）
- report_templates/      Python 版报告模板
- release/               Python 版便携打包输出
- logs/ backups/         Python 版运行日志与备份
- requirements*.txt / install_dependencies.ps1 / dsra.spec / installer.iss / run*.bat
- 封装说明.md            PyInstaller 打包说明

恢复方法：将本目录内容移回上层目录即可（rules/ 为两版共用，未归档）。

彻底删除：确认不再需要后，直接删除本目录。
