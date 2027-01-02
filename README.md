# 单机版数据安全风险评估软件（Go 版）

## 项目简介

本软件是基于 GB/T 45577-2025《数据安全技术 数据安全风险评估方法》标准开发的单机版数据安全风险评估工具，为企业、第三方机构、监管部门提供轻量化数据安全风险评估解决方案。

**当前主版本为 Go 重写版（`dsra-go/`，v2.0.0-go）**。Python 遗留版（v1.1.0）源码已于 2027-01-02 删除，如需查阅可回溯提交 `22974ef` 前后的 git 历史。

### 核心功能

1. **系统管理**：用户登录认证（随机初始密码、首次强制改密、失败锁定）、日志审计、数据备份/恢复
2. **基础信息配置**：评估主体信息、评估参数、评估团队配置
3. **调研访谈**：169 项 GB/T 45577 评估题库、逐项判定录入、佐证材料上传（AES-256 加密落盘）
4. **技术核查（层次 A）**：数据库配置基线、Windows 密码策略、账号清单、审计日志样本、证书与 TLS 材料、敏感数据样本自动核查（结果为草稿，须人工确认后作为评估依据）
5. **风险识别**：多维度风险录入（管理/处理活动/技术/个人信息保护）
6. **风险分析**：危害程度与发生可能性评定、风险等级自动计算、AI 语义增强（智能评定/分类分级语义推荐，未配置模型时自动降级，不影响主流程）
7. **风险处置**：整改建议录入与关联
8. **报告生成**：按 GB/T 45577 章节装配、预览与 Word/PDF 导出

### 技术架构

- **桌面壳**：Wails（Go 1.24+，WebView2 渲染），前端构建产物经 go:embed 内置
- **业务逻辑层**：Go（core / crypto / models / riskengine / repositories / engines / execution / reportgen 分层，SQL 仅存在于 repositories）
- **数据存储层**：SQLite（WAL 模式，27 张表，user_version 迁移；bcrypt 密码哈希；证据材料 AES-256 加密落盘，与 Python 版 DSRA-ENC1 字节级兼容）
- **对等性保障**：黄金样例互验（风险算法矩阵、PBKDF2 派生密钥、证据包解密、bcrypt 哈希、Python 旧库打开升级），详见 `dsra-go/README.md`

### 运行环境

- **操作系统**：Windows 10/11（64 位，需 WebView2 运行时，系统一般自带）
- **硬件配置**：Intel i5 及以上，内存 ≥ 8GB，硬盘 ≥ 100GB
- **AI 语义功能（可选）**：本机 Python 3.10+ 与 NLP 模型目录；执行 `python dsra-go/scripts/download_model.py` 一键下载（自动按序尝试 ModelScope → hf-mirror → HuggingFace，逐文件 SHA-256 校验）；未配置时 AI 功能自动降级为规则模式

### 安装部署

#### 方法一：免安装包（推荐）

直接运行发布包中的 `DSRA-Go.exe`，软件在运行目录 `data/` 下自动完成初始化。

#### 方法二：从源码启动

1. 双击仓库根目录的 `run_go.bat`：自动进入 `dsra-go/`、检查/构建 `frontend/dist`、必要时自动执行 Go 构建并启动
2. 手动构建（完整流程）：
   ```bash
   cd dsra-go/frontend && npm install && npm run build
   cd ..
   go build -tags "desktop,production" -o build/bin/DSRA-Go.exe .
   ```
   发布整包可使用 `dsra-go/scripts/build_release.ps1`。

### 默认登录信息

- 用户名 `admin`，初始密码**随机生成**，见运行目录 `data\initial_admin_password.txt`
- 首次登录**强制修改密码**（≥8 位，含大小写字母、数字、特殊字符），改密成功后该文件自动删除
- 连续 5 次登录失败将锁定账号 5 分钟；日常通过左侧用户区"修改密码"自助修改

### 项目结构

```
dsra_software/
├── dsra-go/                 # Go 版（唯一维护版本）
│   ├── main.go / app.go     # 程序入口与 Wails 壳
│   ├── core/                # 连接管理（WAL/单写者）、migrations runner
│   ├── crypto/              # DSRA-ENC1 兼容加解密（PBKDF2）、bcrypt
│   ├── riskengine/          # 风险等级评定（唯一实现，双口径）
│   ├── repositories/        # 按域仓储（全项目唯一 SQL 所在地）
│   ├── engines/             # 引擎契约 + 注册表（layera/layerb/llm）
│   ├── reportgen/           # OOXML 报告序列化 + GB/T 章节装配
│   ├── ai_llm/ ai_nlp/      # AI sidecar（Python 子进程，NDJSON stdio）
│   ├── frontend/            # Web 前端源码（构建产物 dist/ 经 go:embed 内置）
│   ├── scripts/             # 构建/夹具/诊断脚本（含 download_model.py）
│   ├── docs/                # Go 版使用手册等文档
│   └── data/                # 运行数据目录（自动创建，不入版本库）
├── rules/                   # 技术核查规则库
├── run_go.bat               # 一键启动脚本
├── QUICKSTART.md            # 快速入门指南
└── BUILD.md / OVERVIEW.md / FINAL_REPORT.md / TROUBLESHOOTING.md / 产品使用手册.md
                             # Python 遗留版历史文档（已标注归档横幅）
```

### 快速开始

1. **启动**：双击 `run_go.bat`（或直接运行 `dsra-go\build\bin\DSRA-Go.exe`）
2. **登录**：使用 `admin` 与 `data\initial_admin_password.txt` 中的随机密码登录，首次登录后立即修改密码
3. **创建评估项目**：基础信息配置 → 评估主体/参数/团队
4. **调研访谈**：按 169 项题库逐项录入判定，上传佐证材料
5. **技术核查**：选择取证文件自动核查，逐条确认后入库
6. **识别与分析风险**：多维度录入 → 评定危害程度与可能性 → 查看等级与图表
7. **风险处置**：录入整改措施、优先级、负责人与期限
8. **生成报告**：预览、编辑并导出 Word/PDF

详细操作步骤见 `QUICKSTART.md` 与 `dsra-go/docs/使用手册_Go版.md`。

### 常见问题

**Q: 如何修改密码？**
A: 登录后通过左侧用户区"修改密码"修改；新密码要求长度不少于 8 位，包含大写字母、小写字母、数字和特殊字符。

**Q: 数据库文件在哪里？**
A: 位于 `dsra-go/data/dsra-go.db`（WAL 模式），建议定期通过"系统 → 数据备份"备份。

**Q: 程序无法启动怎么办？**
A: 确认 WebView2 运行时已安装；使用 `run_go.bat` 启动（工作目录必须为软件根目录）。更多排查项见 `QUICKSTART.md` 的"问题排查"一节。

**Q: 支持哪些操作系统？**
A: 目前支持 Windows 10/11（64 位）。

### 文档导航

| 文档 | 说明 |
|---|---|
| `QUICKSTART.md` | Go 版快速入门（首次使用/操作流程/问题排查） |
| `dsra-go/docs/使用手册_Go版.md` | Go 版完整用户手册 |
| `dsra-go/README.md` | Go 版开发文档（构建、目录结构、对等性验收） |
| `OVERVIEW.md` / `BUILD.md` / `产品使用手册.md` / `FINAL_REPORT.md` / `TROUBLESHOOTING.md` | Python 遗留版历史文档（已标注归档横幅，仅供查阅） |

### 版权说明

本软件遵循相关法律法规和标准规范：
- 《中华人民共和国网络安全法》
- 《中华人民共和国数据安全法》
- 《中华人民共和国个人信息保护法》
- GB/T 45577-2025 数据安全技术 数据安全风险评估方法

---

**开发团队**：数据安全风险评估软件开发组
**版本**：2.0.0-go
**更新日期**：2027-01-02
