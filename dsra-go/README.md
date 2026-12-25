# DSRA-Go

单机版数据安全风险评估软件 Go 重写版（开发方案：DSRA-PLAN-2026-001）。

## 当前状态

- **P0 Spike 进行中**：S1 报告引擎（OOXML 原型）、S3 数据层（迁移 runner + 旧库兼容）已实现并有互验测试；S2（Wails 壳）待接入。
- 黄金样例互验：风险算法矩阵、DSRA-ENC1 证据解密、bcrypt 哈希、Python 版真实库打开升级。

## 环境要求

- Go 1.24+（首次构建会按依赖要求自动切换工具链）
- Node.js 18+ / npm（P0-S2 Wails 前端阶段使用）
- Python 3.12 + pycryptodome/bcrypt（仅 `scripts/gen_fixtures.py` 生成夹具用）

## 常用命令

```bash
# 生成 Python 互操作黄金样例（需在 Python 版依赖环境中）
python scripts/gen_fixtures.py

# 构建 & 测试
go build ./...
go test ./...

# 运行
go run .

# 构建（重要：直接 go build 必须带 Wails 构建 tags，否则启动弹 "Error" 窗）
go build -tags "desktop,production" -o build/bin/DSRA-Go.exe .
```

## AI 语义模型获取（可选）

智能评定/语义降噪需要 RoBERTa 模型（hfl/chinese-roberta-wwm-ext，约 400MB）。模型权重不入 Git 仓库，克隆后执行：

```bash
python scripts/download_model.py
```

自动按序尝试 ModelScope（国内直连）→ hf-mirror 镜像 → HuggingFace 官方，下载必需文件到 `chinese-roberta-wwm-ext/` 并逐文件校验 SHA-256。未配置模型时 AI 功能自动降级为规则模式，不影响主流程。

## 目录结构（对应开发方案附录 A）

| 目录 | 职责 | 边界规则 |
|---|---|---|
| `core/` | 连接管理（WAL/单写者）、migrations runner（user_version） | 唯一持有 sqlite 驱动注册 |
| `crypto/` | DSRA-ENC1 兼容加解密（PBKDF2-HMAC-SHA1）、bcrypt | 与 Python 版字节级兼容 |
| `models/` | 领域模型 + 证据交换契约 | 纯数据 |
| `riskengine/` | 风险等级评定（唯一实现，双口径） | 纯函数，禁止依赖 DB/UI |
| `repositories/` | 按域仓储 | **全项目唯一 SQL 所在地** |
| `engines/` | 引擎契约 + 注册表；layera/layerb | 零 UI 依赖，可无头测试 |
| `execution/` | goroutine 工作池（取消/超时/panic 隔离） | 不感知业务 |
| `reportgen/` | OOXML 报告序列化 + GB/T 章节装配 | 章节数据与序列化分离 |
| `testdata/golden/` | Python 侧生成的互验夹具 | 由 `scripts/gen_fixtures.py` 生成 |

## 对等性验收（黄金样例）

| 夹具 | 验证内容 |
|---|---|
| `risk_matrix.json` | 标准矩阵 15 格 + 乘积法 25 组合与 Python 版逐格一致 |
| `pbkdf2_key.hex` | PBKDF2-HMAC-SHA1 派生密钥逐字节一致 |
| `enc1_sample.bin` | Python 加密文件可被 Go 解密（含中文） |
| `bcrypt_hash.txt` | Python bcrypt 哈希可被 Go 校验 |
| `dsra_python.db` | Python 版库可被 Go 打开并完成 schema 升级 |
| `interview_items.json` | 169 项题库导入幂等 |
