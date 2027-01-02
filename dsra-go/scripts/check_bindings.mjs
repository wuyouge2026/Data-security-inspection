// check_bindings.mjs —— 绑定一致性守卫（AUD-P1-01…05 防复发）：
// ① frontend/src/api.js 引用的每个 App 绑定方法必须在 app.go 中存在；
// ② app.go 绑定方法返回值个数必须 ≤2（Wails v2 BoundMethod.Call 仅处理 1/2 个
//    输出，三返回值会被静默丢弃为 null——ListAuditLogs 事故的根因）。
// 违例退出码 1 并列出清单；纳入 npm run build 前置。
import { readFileSync } from "fs";
import { join, dirname } from "path";
import { fileURLToPath } from "url";

const root = join(dirname(fileURLToPath(import.meta.url)), ".."); // dsra-go/
const appGo = readFileSync(join(root, "app.go"), "utf8");
const apiJs = readFileSync(join(root, "frontend", "src", "api.js"), "utf8");

// app.go 导出绑定方法：func (a *App) Name(...) ... 返回值 (a, b error) 等
const methods = new Map();
for (const m of appGo.matchAll(/func \(a \*App\) ([A-Z]\w*)\(([^)]*)\)\s*\(([^)]*)\)\s*\{/g)) {
  const rets = m[3].split(",").map(s => s.trim()).filter(s => s !== "");
  methods.set(m[1], rets.length);
}
// 单返回值/无返回值形态：func (a *App) Name(...) error / func (a *App) Name(...)
for (const m of appGo.matchAll(/func \(a \*App\) ([A-Z]\w*)\(([^)]*)\)\s*([^\s{]+)?\s*\{/g)) {
  const ret = (m[3] || "").trim();
  if (!methods.has(m[1])) methods.set(m[1], ret === "" ? 0 : 1);
}

// api.js 引用的绑定：A().Name(...)
const referenced = new Set();
for (const m of apiJs.matchAll(/A\(\)\.([A-Z]\w*)\(/g)) referenced.add(m[1]);

let bad = 0;
for (const name of referenced) {
  if (!methods.has(name)) {
    console.log(`[FAIL] api.js 引用的绑定不存在于 app.go: ${name}`);
    bad++;
  }
}
for (const [name, rets] of methods) {
  if (rets > 2) {
    console.log(`[FAIL] app.go 绑定 ${name} 返回值 ${rets} 个（Wails 仅支持 ≤2，前端将收到 null）`);
    bad++;
  }
}
if (bad > 0) {
  console.log(`\n共 ${bad} 处绑定不一致 —— 修复后再构建`);
  process.exit(1);
}
console.log(`[PASS] 绑定一致性：${methods.size} 个绑定 / ${referenced.size} 个前端引用 全部对齐`);
