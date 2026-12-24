# 可选组件（F3）

组件形态：**独立 exe + stdio-json-v1 协议**（主程序二进制不携带组件二进制与重驱动）。

## 协议

- 请求：主程序将 JSON 写入组件 stdin（一行 JSON）
- 响应：组件将 JSON 写入 stdout（一行 JSON）
- manifest.json 声明 `{name, version, protocol:"stdio-json-v1", binary, capabilities}`
- 主程序启动/调用时探测：manifest 解析失败 / 二进制缺失 / 协议不符 → 诊断降级（UI 置灰），不崩溃

## 组件清单

| 组件 | 能力 | 依赖 | 交付状态 |
|---|---|---|---|
| `comp_sensitive` | 敏感模式扫描（自包含参考实现） | 无（零依赖） | ✅ 已交付，协议 E2E 测试通过 |
| `mysql_scan` | MySQL 直连弱口令/版本探测（真实登录，仅只读 SELECT VERSION()） | go-sql-driver/mysql（纯 Go） | 源码交付；`go mod tidy && go build` 后随包发布 |
| Oracle/DB2 直连 | — | cgo/CLI 客户端 | **不在组件范围**（交付降级矩阵，缺失时诊断提示） |

## 构建

```bash
cd components/comp_sensitive && go build -o comp_sensitive.exe .
cd components/mysql_scan  && go mod tidy && go build -o mysql_scan.exe .
```

构建产物放入 `components/<name>/` 目录（与 manifest.json 同级），主程序即可探测并调用。

## 非破坏性约束

所有组件不得执行写入/变更操作；mysql_scan 仅执行连接握手与 `SELECT VERSION()`。
