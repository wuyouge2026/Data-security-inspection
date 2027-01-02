# 打包与发布流程（BUILD）

> ⚠️ **本文档描述 Python 遗留版（其源码已于 2027-01-02 删除，如需查阅可回溯提交 `22974ef` 前后的历史）。**
> 当前主交付为 Go 版（dsra-go/）：打包入口 `dsra-go/scripts/build_release.ps1`，
> 用户手册 `dsra-go/docs/使用手册_Go版.md`。下文仅适用于历史版本维护。

> P3 固化：本流程以仓库中**版本化管理的 `dsra.spec`** 为唯一构建配置，
> `build_package.py` 仅在 spec 缺失时重新生成兜底 spec（请勿手工编辑兜底生成器后直接发版）。

## 前置条件

0. 磁盘剩余空间 ≥1.5GB（build_package.py 会预检查）
1. Windows 10/11 64 位，Python 3.9+
2. 已安装运行依赖：`pip install -r requirements.txt`
3. PyInstaller：`pip install pyinstaller`（`build_package.py` 也会自动检查/安装）
4. （可选）Inno Setup 6：用于生成安装包，需 `ISCC.exe` 在 PATH 或默认安装路径

## 一、开发环境冒烟验证（打包前必做）

```bash
python test_risk_engine.py      # P0 风险引擎（80 断言）
python test_p1_features.py      # P1 日志审计/权限（24 断言）
python test_p2_features.py      # P2 改密/加密（28 断言）
python test_p3_features.py      # P3 批量保存/治理（15 断言）
python test_report_export.py    # 报告导出 Word/PDF（9 断言，无头）
```

全部 PASS 后再打包。也可一条命令全量回归（16 套：上述 5 套 + 其余回归
套件 + 4 个独立验收套件 + GUI 无头冒烟）：

```bash
pytest test_suites_pytest.py -v
```

集成功能测试器（8 类 55 项检查，覆盖环境/数据库/认证加密/风险引擎/业务链路/报告导出/GUI 冒烟/工具层，生成 Markdown/JSON 报告至 logs/）：

```bash
python dsra_tester.py           # 全量
python dsra_tester.py --quick   # 快速模式（跳过 Qt 类别）
python dsra_tester.py --list    # 查看类别
```

## 二、一键构建

```bash
python build_package.py
```

流程：检查 PyInstaller → 清理 build/dist → 使用 `dsra.spec` 构建
`dist/数据安全风险评估系统.exe` → 生成 `release/数据安全风险评估系统_便携版/`。

关键点：

- `dsra.spec` 的 `datas` 已包含 `ui/` 与 `interview_items_from_markdown.json`（题库）；
- `hiddenimports` 显式列出全部 `ui.*` 模块与 bcrypt 等（新增 UI 模块时**必须同步更新 spec**）；
- 历史构建产物备份保存在 `archive/dist-backup/`。

## 三、生成安装包（可选）

```bash
# 使用 Inno Setup 编译安装脚本
ISCC.exe installer.iss
# 产物：release/ 下的 setup 安装包
```

无 Inno Setup 时，`release/数据安全风险评估系统_便携版/` 即可直接分发的便携版。

## 四、发版检查清单

- [ ] 全量回归 `pytest test_suites_pytest.py -v` 全部 PASS（16 套，含 GUI 冒烟）
- [ ] 手工冒烟：admin 登录 → 强制改密弹窗 → 六大模块切换 → 日志审计导出 CSV
- [ ] 便携版在新机器（无 Python 环境）可启动、可创建项目、可导出报告
- [ ] 安装包/便携版命名含版本号，与 `config.py VERSION` 一致
- [ ] 提交 git tag（如 `v1.2.0`），记录构建所用 commit SHA
