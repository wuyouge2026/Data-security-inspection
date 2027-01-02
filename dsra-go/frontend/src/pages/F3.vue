<script setup>
import { ref } from "vue";
import { store, api } from "../api.js";

const nvdCount = ref(0);
const nvdPath = ref("");
const qProduct = ref("");
const qVersion = ref("");
const nvdHits = ref([]);
const msg = ref("");
const err = ref("");

// Web 探测
const webURL = ref("http://");
const webScope = ref("");
const webFindings = ref([]);
const webBusy = ref(false);

// 组件与规则包
const components = ref([]);
const ruleIssues = ref(null);

function verdictBadge(v) {
  return { pass: "b-pass", partial: "b-partial", fail: "b-fail", not_found: "b-nf", error: "b-err" }[v] || "b-nf";
}
function verdictName(v) {
  return { pass: "符合", partial: "部分符合", fail: "不符合", not_found: "需人工核查", error: "核查异常" }[v] || v;
}

// KEV 在野利用漏洞 → 风险草稿（NVDToDrafts 绑定此前为孤儿，补按钮）
const kevBusy = ref(false);
async function kevToDrafts() {
  msg.value = err.value = "";
  kevBusy.value = true;
  try {
    const n = await api.nvdToDrafts(store.projectId);
    msg.value = n > 0
      ? `已从 KEV 在野利用漏洞生成 ${n} 条风险草稿（风险识别页可查看，草稿待复核）`
      : "没有新的 KEV 漏洞可生成（可能已全部生成过或库为空，请先导入 KEV 数据）";
  } catch (e) {
    err.value = e.message;
  } finally {
    kevBusy.value = false;
  }
}

// KEV/CNVD 离线导入 + NVD 在线同步（AUD-P1-04：接线模板已有入口）
const cnvdBusy = ref(false);
const syncBusy = ref(false);
const syncProducts = ref("");
const syncReport = ref(null);

async function importKEVFile() {
  msg.value = err.value = "";
  kevBusy.value = true;
  try {
    const path = await api.openFileDialog();
    if (!path) return;
    const n = await api.importKEV(path);
    msg.value = `KEV 导入完成：${n} 条`;
    await refresh();
  } catch (e) {
    err.value = e.message;
  } finally {
    kevBusy.value = false;
  }
}

async function importCNVDFile() {
  msg.value = err.value = "";
  cnvdBusy.value = true;
  try {
    const path = await api.openFileDialog();
    if (!path) return;
    const n = await api.importCNVD(path);
    msg.value = `CNVD 导入完成：${n} 条`;
  } catch (e) {
    err.value = e.message;
  } finally {
    cnvdBusy.value = false;
  }
}

async function doSyncOnline() {
  msg.value = err.value = "";
  if (!syncProducts.value) { err.value = "请输入产品关键字（如 mysql:8.0.32, nginx:1.24）"; return; }
  syncBusy.value = true;
  try {
    syncReport.value = await api.syncNVDOnline(syncProducts.value);
    await refresh();
  } catch (e) {
    err.value = e.message;
  } finally {
    syncBusy.value = false;
  }
}

async function refresh() {
  err.value = msg.value = "";
  try {
    nvdCount.value = await api.nvdCount();
    components.value = await api.listComponents();
    const issues = await api.verifyRulesPack();
    ruleIssues.value = issues;
  } catch (e) {
    err.value = e.message;
  }
}
refresh();

async function importNVD() {
  err.value = msg.value = "";
  try {
    const path = await api.openFileDialog();
    if (!path) return;
    nvdPath.value = path;
    const n = await api.importNVD(path);
    msg.value = `NVD 离线导入完成：${n} 条 CVE`;
    nvdCount.value = await api.nvdCount();
  } catch (e) {
    err.value = e.message;
  }
}

async function queryNVD() {
  err.value = msg.value = "";
  try {
    nvdHits.value = await api.queryNVD(qProduct.value, qVersion.value);
    msg.value = `CPE 匹配命中 ${nvdHits.value.length} 条`;
  } catch (e) {
    err.value = e.message;
  }
}

async function runWebScan() {
  err.value = msg.value = "";
  webFindings.value = [];
  if (!store.projectId) { err.value = "请先选择项目"; return; }
  if (!webScope.value.trim()) {
    err.value = "授权凭证缺失：Web 探测必须在书面授权范围内执行";
    return;
  }
  webBusy.value = true;
  try {
    webFindings.value = await api.runWebVulnScan(store.projectId, webURL.value, webScope.value);
    msg.value = `Web 探测完成：${webFindings.value.length} 项判定已入库为证据草稿（待复核）`;
  } catch (e) {
    err.value = e.message;
  } finally {
    webBusy.value = false;
  }
}

async function verifyRules() {
  err.value = msg.value = "";
  try {
    const issues = await api.verifyRulesPack();
    ruleIssues.value = issues;
    msg.value = issues.length === 0 ? "规则包完整性校验通过" : `发现 ${issues.length} 处不一致（见下）`;
  } catch (e) {
    err.value = e.message;
  }
}
</script>

<template>
  <div>
    <div class="page-head"><h1>漏洞库与组件（F3）</h1></div>

    <div class="card">
      <h3>NVD 漏洞库（离线导入）</h3>
      <p class="dim">当前漏洞库：<b>{{ nvdCount }}</b> 条 CVE。支持离线导入（NVD feed / CVE API 1.1 JSON / KEV / CNVD）。</p>
      <div class="grid">
        <button @click="importNVD">选择 NVD JSON 并导入</button>
        <button @click="importKEVFile">导入 KEV</button>
        <button @click="importCNVDFile">导入 CNVD</button>
        <input v-model="qProduct" placeholder="product（如 log4j / mysql）" />
        <input v-model="qVersion" placeholder="version（如 2.14.1）" />
        <button class="primary" @click="queryNVD">CPE 匹配查询</button>
        <button class="primary" :disabled="kevBusy || !store.projectId" @click="kevToDrafts" title="将 KEV 在野利用漏洞批量生成为风险草稿（数据安全技术/漏洞与补丁）">
          {{ kevBusy ? "生成中…" : "⚡ KEV → 风险草稿" }}
        </button>
      </div>
      <table v-if="nvdHits.length">
        <thead><tr><th>CVE</th><th>描述</th></tr></thead>
        <tbody><tr v-for="h in nvdHits" :key="h.cve_id">
          <td class="mono">{{ h.cve_id }}</td><td class="detail">{{ h.description }}</td>
        </tr></tbody>
      </table>
      <div class="row" style="margin-top:10px">
        <input v-model="syncProducts" placeholder="在线同步组件（如 mysql:8.0.32, nginx:1.24，逗号分隔）" style="flex:1" />
        <button :disabled="syncBusy" @click="doSyncOnline">🌐 在线同步 NVD</button>
      </div>
      <table v-if="syncReport && syncReport.products && syncReport.products.length">
        <thead><tr><th>组件</th><th>同步结果</th><th>入库条数</th></tr></thead>
        <tbody><tr v-for="p in syncReport.products" :key="p.product">
          <td class="mono">{{ p.product }}</td>
          <td class="small">{{ p.error || "成功" }}</td>
          <td class="mono">{{ p.count ?? "—" }}</td>
        </tr></tbody>
      </table>
      <p v-if="syncReport && syncReport.warning" class="dim">{{ syncReport.warning }}</p>
    </div>

    <div class="card">
      <h3>Web 非破坏性漏洞探测</h3>
      <p class="dim">只读 GET 探测：安全响应头 / 目录遍历 / SQL 错误回显 / XSS 反射；请求上限 12 次 + 限速；结果入库为证据草稿。</p>
      <div class="grid">
        <input v-model="webURL" placeholder="基础 URL（http://host[:port]/path）" style="grid-column: span 2" />
        <input v-model="webScope" placeholder="授权凭证 *" />
        <button class="primary" :disabled="webBusy" @click="runWebScan">{{ webBusy ? "探测中…" : "开始探测" }}</button>
      </div>
      <table v-if="webFindings.length">
        <thead><tr><th>规则</th><th>判定</th><th>说明</th></tr></thead>
        <tbody><tr v-for="f in webFindings" :key="f.rule_id">
          <td class="mono">{{ f.rule_id }}</td>
          <td><span class="badge" :class="verdictBadge(f.verdict)">{{ verdictName(f.verdict) }}</span></td>
          <td class="detail">{{ f.summary }}</td>
        </tr></tbody>
      </table>
    </div>

    <div class="card">
      <h3>可选组件状态（components/）</h3>
      <table v-if="components.length">
        <thead><tr><th>组件</th><th>版本</th><th>能力</th><th>状态</th></tr></thead>
        <tbody><tr v-for="c in components" :key="c.name">
          <td class="mono">{{ c.name }}</td><td class="mono">{{ c.version || "-" }}</td>
          <td>{{ c.capabilities?.join("、") || "-" }}</td>
          <td>
            <span v-if="c.available" class="badge b-pass">可用</span>
            <span v-else class="badge b-nf" :title="c.diagnostic">缺失/降级</span>
          </td>
        </tr></tbody>
      </table>
      <p v-else class="empty">components/ 目录不存在（无可选组件）。</p>
    </div>

    <div class="card">
      <h3>规则包完整性（SHA256 manifest）</h3>
      <button @click="verifyRules">校验规则包</button>
      <p v-if="ruleIssues !== null && ruleIssues.length === 0" class="ok">全部规则文件校验通过。</p>
      <ul v-if="ruleIssues && ruleIssues.length">
        <li v-for="i in ruleIssues" :key="i" class="err">{{ i }}</li>
      </ul>
    </div>

    <p v-if="msg" class="ok">{{ msg }}</p>
    <p v-if="err" class="err">{{ err }}</p>
  </div>
</template>
