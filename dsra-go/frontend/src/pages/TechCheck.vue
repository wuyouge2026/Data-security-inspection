<script setup>
// TechCheck.vue —— 技术核查工具工作台（布局对齐 Python tools_workbench 多页签）：
//   层次A取证 | 深度工具链（威胁/出境/接口画像/pcap） | 批量任务单 | 策略模板
import { ref, computed, watch } from "vue";
import { store, api } from "../api.js";

const tab = ref("layera");

// ---- 现场核查模式（客户无需交原始文件；规则集→现场清单→逐项填写→复核→风险）----
const manualRuleSets = ref([]);
const manualFile = ref("");
const manualResultID = ref(null);
const manualItems = ref([]);
const manualStatus = ref("");
const manualBusy = ref(false);
const manualMsg = ref("");

async function loadManualRuleSets() {
  try { manualRuleSets.value = await api.listManualRuleSets() || []; } catch (e) { manualRuleSets.value = []; }
}
loadManualRuleSets();

async function genManualChecklist() {
  manualMsg.value = err.value = "";
  if (!manualFile.value || !store.projectId) { err.value = "请选择规则集并确认已选评估项目"; return; }
  manualBusy.value = true;
  try {
    const r = await api.generateManualChecklist(store.projectId, manualFile.value);
    manualResultID.value = r.result_id;
    manualItems.value = (r.items || []).map(x => ({ ...x, verdict: "", detail: "" }));
    manualStatus.value = "pending_review";
    manualMsg.value = `现场核查清单已生成（${r.count} 项，结果 #${r.result_id}）：按“核查位置/判定标准”现场逐项核对，填判定与备注后保存，再到下方“核查结果”复核确认。`;
    load();
  } catch (e) {
    err.value = e.message;
  } finally {
    manualBusy.value = false;
  }
}

async function loadManualChecklist() {
  if (!manualResultID.value) return;
  try {
    const r = await api.getManualChecklist(manualResultID.value);
    manualItems.value = (r.findings || []).map(x => ({
      rule_id: x.rule_id, rule_name: x.rule_name, item_code: x.item_code,
      location: x.location, standard: x.standard, advice: x.advice,
      verdict: x.verdict || "", detail: x.detail || "",
    }));
    manualStatus.value = r.review_status;
  } catch (e) { err.value = e.message; }
}

async function saveManualChecklist() {
  manualMsg.value = err.value = "";
  manualBusy.value = true;
  try {
    const r = await api.saveManualChecklist(manualResultID.value, JSON.stringify(manualItems.value));
    manualMsg.value = `已保存：判定 ${r.filled}/${r.total} 条（复核确认后可在风险识别页“三源生成风险”转入）`;
    load();
  } catch (e) {
    err.value = e.message;
  } finally {
    manualBusy.value = false;
  }
}

const verdictCNMap = { pass: "符合", partial: "部分符合", fail: "不符合", not_applicable: "不适用" };

// ---- 层次A取证（原有能力）----
const filePath = ref("");
const results = ref([]);
const cur = ref(null);
const msg = ref("");
const err = ref("");
const onlyPending = ref(false);

async function load() {
  if (!store.projectId) return;
  results.value = await api.listTechChecks(store.projectId);
}

async function pickAndRun() {
  err.value = msg.value = "";
  const path = await api.openFileDialog();
  if (!path) return;
  filePath.value = path;
  try {
    await api.runTechCheck(store.projectId, path);
    msg.value = "核查完成，结果已入库（草稿，待人工复核）";
    load();
  } catch (e) {
    err.value = e.message;
  }
}

async function review(id, status) {
  try {
    await api.reviewTechCheck(id, status);
    msg.value = `核查结果 ${id} 已${status === "confirmed" ? "确认生效" : "驳回"}`;
    load();
  } catch (e) {
    err.value = e.message;
  }
}

function verdictBadge(v) {
  return { pass: "b-pass", partial: "b-partial", fail: "b-fail", not_found: "b-nf", error: "b-err" }[v] || "b-nf";
}
function verdictName(v) {
  return { pass: "符合", partial: "部分符合", fail: "不符合", not_found: "需人工核查", error: "核查异常" }[v] || v;
}

const shown = computed(() =>
  onlyPending.value ? results.value.filter((r) => r.review_status === "pending_review") : results.value);

function openDetail(r) {
  cur.value = { ...r, findingList: JSON.parse(r.findings || "[]") };
}

// ---- 深度工具链（engines/depth 四件套）----
const depthEngines = ref([]);
const depthEngine = ref("outbound_check");
const depthFile = ref("");
const depthBusy = ref(false);
const depthResults = ref([]);

async function loadEngines() {
  try { depthEngines.value = await api.listDepthEngines(); } catch (e) { depthEngines.value = []; }
}
loadEngines();

const currentEngine = computed(() =>
  depthEngines.value.find((e) => e.id === depthEngine.value) || null);

async function pickDepthFile() {
  const path = await api.openFileDialog();
  if (path) depthFile.value = path;
}

async function runDepth() {
  err.value = msg.value = "";
  if (!depthFile.value) { err.value = "请先选择输入文件"; return; }
  depthBusy.value = true;
  try {
    const res = await api.runDepthEngine(store.projectId, depthEngine.value, depthFile.value);
    msg.value = `深度核查完成：finding ${res.findings} 条（草稿，证据批次 #${res.evidence_import_id}）`;
    depthResults.value.unshift({ engine: depthEngine.value, file: depthFile.value, ...res, at: new Date().toLocaleString() });
  } catch (e) {
    err.value = e.message;
  } finally {
    depthBusy.value = false;
  }
}

// ---- 策略模板（probe_level_cap / threat_rule_excludes）----
const policyCap = ref("standard");
const policyExcludes = ref("");
const policyMsg = ref("");

async function loadPolicy() {
  try {
    const p = await api.getToolPolicy();
    policyCap.value = p.probe_level_cap || "standard";
    policyExcludes.value = (p.threat_rule_excludes || []).join(",");
  } catch (e) { /* 默认策略 */ }
}
loadPolicy();

async function savePolicy() {
  policyMsg.value = "";
  try {
    const excludes = policyExcludes.value.split(/[,\s]+/).map((x) => x.trim()).filter(Boolean);
    await api.saveToolPolicy(policyCap.value, excludes);
    policyMsg.value = "策略已保存（下一次核查执行生效）";
  } catch (e) {
    policyMsg.value = e.message;
  }
}

// ---- 批量任务单 ----
const batchPath = ref("");
const batchReport = ref(null);
const batchBusy = ref(false);

async function pickBatchFile() {
  const path = await api.openFileDialog();
  if (path) batchPath.value = path;
}

async function runBatch() {
  err.value = msg.value = "";
  if (!batchPath.value) { err.value = "请先选择任务单 JSON 文件"; return; }
  batchBusy.value = true;
  try {
    batchReport.value = await api.runBatchTasks(store.projectId, batchPath.value);
    msg.value = `批量执行完成：${batchReport.value.done}/${batchReport.value.Results?.length || 0} 成功`;
  } catch (e) {
    err.value = e.message;
  } finally {
    batchBusy.value = false;
  }
}

watch(store, () => { if (store.projectId) load(); });
if (store.projectId) load();
</script>

<template>
  <div>
    <div class="page-head">
      <h1>技术核查</h1>
      <span class="dim" v-if="store.projectId">项目 #{{ store.projectId }}</span>
      <span class="dim warn" v-else>请先选择项目</span>
    </div>

    <div class="card" v-if="!store.projectId"><p class="empty">未选择评估项目。</p></div>

    <template v-else>
      <div class="tabs">
        <div class="tab" :class="{ on: tab === 'layera' }" @click="tab = 'layera'">层次A · 文件取证</div>
        <div class="tab" :class="{ on: tab === 'depth' }" @click="tab = 'depth'">深度工具链</div>
        <div class="tab" :class="{ on: tab === 'batch' }" @click="tab = 'batch'">批量任务单</div>
        <div class="tab" :class="{ on: tab === 'policy' }" @click="tab = 'policy'">策略模板</div>
      </div>

      <!-- ===== 层次A：文件取证（原有能力）===== -->
      <template v-if="tab === 'layera'">
        <div class="card">
          <h3>📝 现场核查模式（客户无需提供原始文件）</h3>
          <p class="dim">适用于客户不允许带走配置文件/日志的场景：选择规则集生成现场核查清单（含核查位置/判定标准/整改指引），到现场逐项核对后填判定与备注，保存并复核确认后即可在风险识别页“三源生成风险”转入。</p>
          <div class="grid">
            <select v-model="manualFile">
              <option value="">— 选择规则集 —</option>
              <option v-for="rs in manualRuleSets" :key="rs.file_name" :value="rs.file_name">{{ rs.rule_set }}（{{ rs.count }} 项）</option>
            </select>
            <button class="primary" :disabled="manualBusy" @click="genManualChecklist">{{ manualBusy ? "生成中…" : "📝 生成现场核查清单" }}</button>
          </div>
          <p v-if="manualMsg" class="ok">{{ manualMsg }}</p>
          <div v-if="manualItems.length" style="margin-top:10px">
            <div class="row">
              <span class="dim">结果 #{{ manualResultID }} · 状态：{{ manualStatus === 'confirmed' ? '已确认' : '待复核/填写中' }} · 共 {{ manualItems.length }} 项</span>
              <button class="primary" style="margin-left:auto" :disabled="manualBusy" @click="saveManualChecklist">💾 保存核查结果</button>
            </div>
            <table style="margin-top:6px">
              <thead><tr><th style="width:180px">检查项</th><th>核查位置</th><th>判定标准 / 整改指引</th><th style="width:130px">现场判定</th><th style="width:160px">现场备注</th></tr></thead>
              <tbody>
                <tr v-for="(it, i) in manualItems" :key="it.rule_id">
                  <td><b>{{ it.rule_name }}</b><div class="mono small">{{ it.item_code }}</div></td>
                  <td class="small">{{ it.location }}</td>
                  <td class="small">{{ it.standard }}<div class="dim" v-if="it.advice">{{ it.advice }}</div></td>
                  <td>
                    <select v-model="it.verdict">
                      <option value="">— 待填 —</option>
                      <option value="pass">符合</option>
                      <option value="partial">部分符合</option>
                      <option value="fail">不符合</option>
                      <option value="not_applicable">不适用</option>
                    </select>
                  </td>
                  <td><input v-model="it.detail" placeholder="现场情况/截图编号" /></td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <h3>导入取证文件</h3>
          <p class="dim">支持：数据库配置（.cnf/.ini/.conf）、密码策略导出（.inf/.txt）、账号清单（.csv/.tsv）、SQL 导出（.sql）、审计日志样本（.log/.csv）、证书/握手记录、敏感样本（.csv/.txt/.xlsx）。规则库复用层次 A 全部规则集，自动判定仅为草稿。</p>
          <div class="grid">
            <input v-model="filePath" placeholder="取证文件路径（可点击右侧按钮选择）" />
            <button class="primary" @click="pickAndRun">选择文件并核查</button>
          </div>
        </div>

        <div class="card">
          <h3>核查结果</h3>
          <label class="chk"><input type="checkbox" v-model="onlyPending" /> 仅看待复核</label>
          <table v-if="shown.length">
            <thead><tr><th>ID</th><th>文件</th><th>核查类型</th><th>规则集版本</th><th>复核状态</th><th>操作</th></tr></thead>
            <tbody>
              <tr v-for="r in shown" :key="r.id">
                <td class="mono">{{ r.id }}</td>
                <td>{{ r.file_name }}</td>
                <td>{{ r.check_type }}</td>
                <td class="mono small">{{ r.rule_set_version }}</td>
                <td>
                  <span class="badge" :class="r.review_status === 'confirmed' ? 'b-pass' : (r.review_status === 'rejected' ? 'b-fail' : 'b-partial')">
                    {{ r.review_status === "confirmed" ? "已确认" : (r.review_status === "rejected" ? "已驳回" : "待复核") }}
                  </span>
                </td>
                <td>
                  <a v-if="r.review_status === 'pending_review'" class="ok-link" @click="review(r.id, 'confirmed')">确认</a>
                  <a v-if="r.review_status === 'pending_review'" class="danger" @click="review(r.id, 'rejected')">驳回</a>
                  <a @click="openDetail(r)">明细</a>
                </td>
              </tr>
            </tbody>
          </table>
          <p v-else class="empty">暂无核查结果。</p>
        </div>
      </template>

      <!-- ===== 深度工具链 ===== -->
      <template v-else-if="tab === 'depth'">
        <div class="card">
          <h3>深度核查引擎（engines/depth）</h3>
          <p class="dim">威胁检测 / 数据出境分析 / 接口资产画像 / pcap 离线解析——结果入证据草批，须人工复核后方可作为评估依据。</p>
          <div class="grid five">
            <select v-model="depthEngine">
              <option v-for="e in depthEngines" :key="e.id" :value="e.id">{{ e.name }}</option>
            </select>
            <input v-model="depthFile" placeholder="输入文件路径（点击右侧按钮选择）" />
            <button class="primary" @click="pickDepthFile">选择文件</button>
            <button class="primary" :disabled="depthBusy" @click="runDepth">{{ depthBusy ? "执行中…" : "执行核查" }}</button>
          </div>
          <p v-if="currentEngine" class="dim">输入要求：{{ currentEngine.input }}<span v-if="currentEngine.requires_auth">；须授权范围内执行</span></p>
        </div>

        <div class="card">
          <h3>执行记录（本次会话）</h3>
          <table v-if="depthResults.length">
            <thead><tr><th>时间</th><th>引擎</th><th>文件</th><th>证据批次</th><th>草稿 finding</th></tr></thead>
            <tbody>
              <tr v-for="(r, i) in depthResults" :key="i">
                <td class="small">{{ r.at }}</td>
                <td>{{ r.engine }}</td>
                <td class="mono small">{{ r.file }}</td>
                <td class="mono">#{{ r.evidence_import_id }}</td>
                <td>{{ r.findings }}</td>
              </tr>
            </tbody>
          </table>
          <p v-else class="empty">暂无执行记录。</p>
        </div>
      </template>

      <!-- ===== 批量任务单 ===== -->
      <template v-else-if="tab === 'batch'">
        <div class="card">
          <h3>批量任务单编排</h3>
          <p class="dim">JSON 任务单（tool_task 格式：name/authorization/concurrency/tasks[]，tool 支持 outbound/api/pcap/threat 别名）。authorization 为必填授权凭证；未知工具自动跳过不中断批次。</p>
          <div class="grid">
            <input v-model="batchPath" placeholder="任务单 JSON 路径（点击右侧按钮选择）" />
            <button class="primary" @click="pickBatchFile">选择任务单</button>
            <button class="primary" :disabled="batchBusy" @click="runBatch">{{ batchBusy ? "执行中…" : "执行批次" }}</button>
          </div>
        </div>

        <div class="card" v-if="batchReport">
          <h3>执行汇总：{{ batchReport.name }}（{{ batchReport.duration_ms }}ms）</h3>
          <p class="dim">成功 {{ batchReport.done }} / 跳过 {{ batchReport.skipped }} / 失败 {{ batchReport.failed }}</p>
          <table v-if="batchReport.results">
            <thead><tr><th>#</th><th>工具</th><th>状态</th><th>证据批次</th><th>finding</th><th>错误</th></tr></thead>
            <tbody>
              <tr v-for="r in batchReport.results" :key="r.index">
                <td>{{ r.index }}</td>
                <td class="mono">{{ r.tool }}</td>
                <td>
                  <span class="badge" :class="r.status === 'done' ? 'b-pass' : (r.status === 'skipped' ? 'b-nf' : 'b-fail')">
                    {{ r.status === 'done' ? '完成' : (r.status === 'skipped' ? '跳过' : '失败') }}
                  </span>
                </td>
                <td class="mono">{{ r.evidence_import_id ? '#' + r.evidence_import_id : '-' }}</td>
                <td>{{ r.findings ?? '-' }}</td>
                <td class="detail">{{ r.error || '-' }}</td>
              </tr>
            </tbody>
          </table>
        </div>
      </template>

      <!-- ===== 策略模板 ===== -->
      <template v-else-if="tab === 'policy'">
        <div class="card">
          <h3>策略模板（rules/policy.json）</h3>
          <p class="dim">约束深度核查与层次B的侵入性上限、排除威胁检测规则——策略优先于调用方参数。</p>
          <div class="grid">
            <label class="chk">侵入性上限
              <select v-model="policyCap" style="margin-left:8px">
                <option value="passive">passive（仅被动读）</option>
                <option value="standard">standard（标准协议报文）</option>
                <option value="deep">deep（全量主动）</option>
              </select>
            </label>
          </div>
          <label class="chk">威胁规则排除（逗号分隔规则 ID，如 IDS-MINER,IDS-C2）</label>
          <input v-model="policyExcludes" placeholder="IDS-MINER,IDS-C2（留空 = 全部启用）" style="width:100%" />
          <div class="row">
            <button class="primary" @click="savePolicy">保存策略</button>
          </div>
          <p v-if="policyMsg" class="ok">{{ policyMsg }}</p>
        </div>
      </template>
    </template>

    <p v-if="msg" class="ok">{{ msg }}</p>
    <p v-if="err" class="err">{{ err }}</p>

    <div class="modal-mask" v-if="cur" @click.self="cur = null">
      <div class="modal wide">
        <h3>核查明细：{{ cur.file_name }}（{{ cur.check_type }}）</h3>
        <table>
          <thead><tr><th>规则</th><th>题项</th><th>判定</th><th>说明</th></tr></thead>
          <tbody>
            <tr v-for="(f, i) in cur.findingList" :key="i">
              <td class="mono">{{ f.rule_id }}</td>
              <td class="mono">{{ f.item_code }}</td>
              <td><span class="badge" :class="verdictBadge(f.verdict)">{{ verdictName(f.verdict) }}</span></td>
              <td class="detail">{{ f.detail }}</td>
            </tr>
          </tbody>
        </table>
        <div class="row"><button class="ghost" @click="cur = null">关闭</button></div>
      </div>
    </div>
  </div>
</template>
