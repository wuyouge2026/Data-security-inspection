<script setup>
import { ref, computed, watch } from "vue";
import { store, api, HAZARD_NAMES, LIKELIHOOD_NAMES, DIMENSIONS } from "../api.js";
import { PieChart, BarChart } from "../components/charts.js";

const tab = ref("identify");
// 导航三入口（风险识别/风险分析/风险处置）共用本页：布局对齐 Python 三独立导航项
watch(() => store.riskTab, (v) => { if (v) tab.value = v; }, { immediate: true });

// 识别
const rForm = ref({ risk_dimension: DIMENSIONS[0], risk_category: "", risk_description: "", risk_source: "", current_measures: "" });
const risks = ref([]);
const dimFilter = ref("");

// 分析
const aRisk = ref("");            // 单条："id:5"；大类："dim:数据安全管理"
const scope = ref("single");      // 评定范围：single | dimension | all
const hazard = ref(3);
const likelihood = ref(2);
const outcome = ref(null);        // 单条评定结果
const batchOutcome = ref([]);     // 大类批量评定明细（用户需求项）
const analysis = ref([]);
watch(scope, () => { aRisk.value = ""; }); // 切范围时清残留值

// 风险按维度分组（下拉 optgroup + 大类评定入口）
const risksByDim = computed(() => {
  const g = {};
  for (const r of risks.value) (g[r.risk_dimension] ||= []).push(r);
  return g;
});
const riskDesc = (id) => { const r = risks.value.find(x => x.id === id); return r ? r.risk_description : ""; };
const LEVEL_CN = { high: "高", medium: "中", low: "低" };

// 已识别风险列表的评定结果映射（替代原“项目分析汇总”独立表：逐条就地显示）
const analysisMap = computed(() => {
  const m = {};
  for (const a of analysis.value) {
    m[a.risk_id] = { score: a.risk_score, level: LEVEL_CN[a.risk_level] || a.risk_level };
  }
  return m;
});

// 图表数据（修复：模板引用 levelPie/dimBars 但从未定义 → 图表永远“暂无数据”）
const levelPie = computed(() => {
  const cnt = {};
  for (const a of analysis.value) {
    const k = LEVEL_CN[a.risk_level] || a.risk_level || "未知";
    cnt[k] = (cnt[k] || 0) + 1;
  }
  const colorMap = { "低": "#27ae60", "中": "#d4a017", "高": "#e67e22" };
  return Object.entries(cnt).map(([label, value]) => ({ label, value, color: colorMap[label] || "#64748b" }));
});
const DIM_COLORS = {
  "数据安全管理": "#3b82f6", "数据处理活动": "#10b981",
  "数据安全技术": "#8b5cf6", "个人信息保护": "#f59e0b",
};
const dimBars = computed(() => {
  const cnt = {};
  for (const r of risks.value) {
    const d = r.risk_dimension || "未分类";
    cnt[d] = (cnt[d] || 0) + 1;
  }
  return Object.entries(cnt).map(([label, value]) => ({ label, value, color: DIM_COLORS[label] || "#64748b" }));
});

// 统计概览 chips（已识别/已评定/高风险/已处置）
const statChips = computed(() => {
  const assessed = new Set(analysis.value.map(a => a.risk_id));
  let high = 0;
  for (const a of analysis.value) {
    if (a.risk_score >= 9) high++;
  }
  return {
    total: risks.value.length,
    assessed: assessed.size,
    high,
    disposed: risks.value.filter(r => (r.current_measures || "").trim() !== "").length,
  };
});

// 批量分析（重算全部已评定记录）
const batchBusy = ref(false);
const batchMsg = ref("");
async function batchAnalyze() {
  err.value = msg.value = "";
  batchBusy.value = true;
  try {
    const r = await api.batchAnalyzeRisks(store.projectId);
    batchMsg.value = `批量重算完成：更新 ${r.updated ?? 0} 条 / 跳过 ${r.skipped ?? 0} 条（草稿口径不变）`;
    loadRisks();
  } catch (e) {
    batchMsg.value = e.message;
  } finally {
    batchBusy.value = false;
  }
}

// 处置
const dRisk = ref(null);
const disposal = ref({ disposal_measures: "", priority: "高", responsible_person: "", deadline: "" });
const dMsg = ref("");

const err = ref("");
const msg = ref("");

async function loadRisks() {
  if (!store.projectId) return;
  risks.value = await api.listRisks(store.projectId, dimFilter.value || "");
  analysis.value = await api.listAnalysis(store.projectId);
}
watch(store, () => { if (store.projectId) loadRisks(); });
watch(store, () => { if (store.projectId) loadRisks(); }, { immediate: true });

async function submitIdentify() {
  err.value = msg.value = "";
  if (!rForm.value.risk_category || !rForm.value.risk_description) {
    err.value = "风险类别与描述为必填";
    return;
  }
  try {
    await api.identifyRisk({ ...rForm.value, project_id: store.projectId });
    msg.value = "风险识别已记录";
    rForm.value.risk_category = rForm.value.risk_description = "";
    loadRisks();
  } catch (e) {
    err.value = e.message;
  }
}

async function doAnalyze() {
  err.value = msg.value = "";
  try {
    let ids = [];
    if (scope.value === "single") {
      const v = aRisk.value || "";
      if (!v.startsWith("id:")) { err.value = "请选择风险"; return; }
      ids = [Number(v.slice(3))];
    } else if (scope.value === "dimension") {
      const v = aRisk.value || "";
      if (!v.startsWith("dim:")) { err.value = "请选择大类"; return; }
      ids = (risksByDim.value[v.slice(4)] || []).map(r => r.id);
    } else {
      ids = risks.value.map(r => r.id);
    }
    if (!ids.length) { err.value = "评定范围为空（当前项目暂无风险，请先在识别页签生成）"; return; }
    if (scope.value === "single") {
      outcome.value = await api.analyzeRisk(ids[0], hazard.value, likelihood.value);
      batchOutcome.value = [];
      msg.value = "分析完成（草稿，请人工确认后作为评估依据）";
    } else {
      batchOutcome.value = await api.analyzeRiskBatch(ids, hazard.value, likelihood.value);
      smartOutcome.value = [];
      outcome.value = null;
      const label = scope.value === "dimension" ? `「${aRisk.value.slice(4)}」大类` : "全部风险";
      msg.value = `已评定 ${label} 共 ${ids.length} 条（草稿，可在明细表后逐条重新评定修正）`;
    }
    loadRisks();
  } catch (e) {
    err.value = e.message;
  }
}

// NLP 智能评定（逐条判定危害/可能性，解决大类批量同值化；草稿待复核）
const smartBusy = ref(false);
const smartOutcome = ref([]);
async function doAnalyzeSmart() {
  err.value = msg.value = "";
  try {
    let ids = [];
    let label = "";
    if (scope.value === "dimension") {
      const v = aRisk.value || "";
      if (!v.startsWith("dim:")) { err.value = "请选择大类"; return; }
      ids = (risksByDim.value[v.slice(4)] || []).map(r => r.id);
      label = `「${v.slice(4)}」大类`;
    } else if (scope.value === "all") {
      ids = risks.value.map(r => r.id);
      label = "全部风险";
    } else {
      const v = aRisk.value || "";
      if (!v.startsWith("id:")) { err.value = "智能评定适用于大类/全部范围；单条请用评定"; return; }
      ids = [Number(v.slice(3))];
      label = "单条风险";
    }
    if (!ids.length) { err.value = "评定范围为空"; return; }
    smartBusy.value = true;
    smartOutcome.value = await api.analyzeRiskSmart(ids);
    batchOutcome.value = [];
    outcome.value = null;
    const nlpCount = smartOutcome.value.filter(o => o.method === "nlp").length;
    msg.value = `智能评定完成：${label} 共 ${ids.length} 条（NLP 语义判定 ${nlpCount} 条 / 规则词表 ${ids.length - nlpCount} 条；结果为草稿初值，请复核）`;
    loadRisks();
  } catch (e) {
    err.value = e.message;
  } finally {
    smartBusy.value = false;
  }
}

watch(dRisk, async (rid) => {
  if (!rid) return;
  dMsg.value = "";
  const d = await api.getDisposal(rid).catch(() => null);
  disposal.value = d || { risk_id: rid, disposal_measures: "", priority: "高", responsible_person: "", deadline: "" };
  disposal.value.risk_id = rid;
});

async function submitDisposal() {
  if (!dRisk.value) { err.value = "请选择风险"; return; }
  disposal.value.risk_id = dRisk.value;
  try {
    await api.saveDisposal({ ...disposal.value });
    dMsg.value = "处置建议已保存";
  } catch (e) {
    dMsg.value = e.message;
  }
}

// L2 风险描述规范化（AI 改写对照 → 勾选应用）
const rewrites = ref([]);
const rewriteBusy = ref(false);
async function doRewrite() {
  err.value = msg.value = "";
  if (!risks.value.length) { err.value = "当前范围无风险"; return; }
  rewriteBusy.value = true;
  try {
    const ids = risks.value.map(r => r.id);
    rewrites.value = await api.rewriteRiskDescriptions(ids);
    const llmCount = rewrites.value.filter(x => x.method === "llm").length;
    msg.value = `规范化对照已生成 ${rewrites.value.length} 条（LLM 改写 ${llmCount} 条 / 降级保持原文 ${rewrites.value.length - llmCount} 条）；请逐条核对后应用`;
  } catch (e) {
    err.value = e.message;
  } finally {
    rewriteBusy.value = false;
  }
}
async function applyRewrite(item) {
  err.value = msg.value = "";
  try {
    await api.applyRiskRewrite(item.risk_id, item.rewritten);
    msg.value = `风险 #${item.risk_id} 已应用 AI 改写`;
    rewrites.value = rewrites.value.filter(x => x.risk_id !== item.risk_id);
    loadRisks();
  } catch (e) {
    err.value = e.message;
  }
}
function discardRewrite(item) {
  rewrites.value = rewrites.value.filter(x => x.risk_id !== item.risk_id);
}

// L1 处置建议生成（AI 填充表单，评估员确认保存）
const disposalBusy = ref(false);
async function aiDisposal() {
  err.value = msg.value = "";
  dMsg.value = "";
  if (!dRisk.value) { err.value = "请先选择风险"; return; }
  disposalBusy.value = true;
  try {
    const adv = await api.generateDisposalSuggestion(dRisk.value);
    disposal.value.disposal_measures = adv.suggestion;
    dMsg.value = `处置建议已生成（${adv.method === "llm" ? "🤖 LLM" : "📏 风险源模板"}${adv.risk_source_id ? " · 风险源 " + adv.risk_source_id : ""}）——请核对后保存`;
  } catch (e) {
    dMsg.value = e.message;
  } finally {
    disposalBusy.value = false;
  }
}

// 复评计划（WP7）：创建/到期列表/风险重算
const replanDate = ref("");
const replanScope = ref("");
const duePlans = ref([]);
const recomputeBusy = ref(false);
const recomputeMsg = ref("");

async function loadDuePlans() {
  if (!store.projectId) return;
  try {
    duePlans.value = await api.listDueReassessmentPlans(new Date().toISOString().slice(0, 10)) || [];
  } catch (e) { duePlans.value = []; }
}
watch(store, () => loadDuePlans(), { immediate: true });

async function createReplan() {
  err.value = msg.value = "";
  if (!replanDate.value) { err.value = "请选择计划复评日期"; return; }
  try {
    const id = await api.createReassessmentPlan(store.projectId, replanDate.value, replanScope.value || "");
    msg.value = `复评计划已创建（#${id}，${replanDate.value}）`;
    replanDate.value = replanScope.value = "";
    loadDuePlans();
  } catch (e) { err.value = e.message; }
}

async function doRecompute() {
  err.value = msg.value = recomputeMsg.value = "";
  recomputeBusy.value = true;
  try {
    const r = await api.recomputeRisks(store.projectId);
    recomputeMsg.value = `重算完成：更新 ${r.updated ?? "?"} 条 / 跳过 ${r.skipped ?? 0} 条`;
    loadRisks();
  } catch (e) {
    recomputeMsg.value = e.message;
  } finally {
    recomputeBusy.value = false;
  }
}

// 标准定性等级 → 颜色类（修复：模板引用 riskClass 但未定义，首次分析
// 渲染 outcome 时 ReferenceError → 组件崩溃页面冻结）
function riskClass(level) {
  const map = { "重大": "lv-critical", "高": "lv-high", "中": "lv-medium", "低": "lv-low" };
  return map[level] || "lv-low";
}

// 三源统一风险生成（管理访谈/文档查验/安全核查 → 风险草稿，幂等去重）
const genBusy = ref(false);
async function doGenerateAll() {
  err.value = msg.value = "";
  if (!store.projectId) { err.value = "请先选择项目"; return; }
  genBusy.value = true;
  try {
    const r = await api.generateRisksFromAllSources(store.projectId);
    msg.value = `三源生成完成：管理访谈 ${r.interview} 条 · 文档查验 ${r.tech_check} 条 · 安全核查 ${r.evidence} 条（跳过已存在 ${r.skipped} 条，均为草稿待复核）`;
    loadRisks();
  } catch (e) {
    err.value = e.message;
  } finally {
    genBusy.value = false;
  }
}

const riskOptions = computed(() => risks.value);
</script>

<template>
  <div>
    <div class="page-head">
      <h1>风险识别与分析</h1>
      <span class="dim" v-if="store.projectId">项目 #{{ store.projectId }}</span>
      <span class="dim warn" v-else>请先选择项目</span>
    </div>

    <div class="card" v-if="!store.projectId"><p class="empty">未选择评估项目。</p></div>

    <template v-else>
      <div class="tabs">
        <span class="tab" :class="{ on: tab === 'identify' }" @click="tab = 'identify'">识别</span>
        <span class="tab" :class="{ on: tab === 'analyze' }" @click="tab = 'analyze'">分析</span>
        <span class="tab" :class="{ on: tab === 'disposal' }" @click="tab = 'disposal'">处置</span>
      </div>

      <div class="card" v-if="tab === 'identify'">
        <div class="row" style="margin-bottom:8px">
          <button class="primary" :disabled="genBusy" @click="doGenerateAll">⚡ 三源生成风险（访谈/文档查验/安全核查）</button>
          <span class="dim">从已复核确认的评估证据自动生成风险草稿，重复生成自动去重</span>
        </div>
        <h3 v-show="tab === 'identify'">新增风险识别</h3>
        <div class="grid">
          <select v-model="rForm.risk_dimension">
            <option v-for="d in DIMENSIONS" :key="d" :value="d">{{ d }}</option>
          </select>
          <input v-model="rForm.risk_category" placeholder="风险类别 *" />
          <input v-model="rForm.risk_source" placeholder="风险来源（访谈/技术核查/…）" />
          <input v-model="rForm.risk_type" placeholder="风险类型（可选）" />
        </div>
        <textarea v-model="rForm.risk_description" rows="2" placeholder="风险描述 *"></textarea>
        <textarea v-model="rForm.current_measures" rows="2" placeholder="现有安全措施（可选）"></textarea>
        <div class="row"><button class="primary" @click="submitIdentify">记录风险</button></div>

        <h3 style="margin-top:16px">已识别风险</h3>
        <div class="filter">
          <select v-model="dimFilter" @change="loadRisks()">
            <option value="">全部维度</option>
            <option v-for="d in DIMENSIONS" :key="d" :value="d">{{ d }}</option>
          </select>
          <button :disabled="rewriteBusy" @click="doRewrite" style="margin-left:12px">
            {{ rewriteBusy ? "🤖 规范化中…（6 路并发，条数多时约 1-3 分钟）" : "✏️ AI 规范化描述（当前列表）" }}
          </button>
        </div>
        <div v-if="rewrites.length" class="card" style="margin-top:8px;max-width:100%">
          <h4>AI 规范化对照（{{ rewrites.length }} 条待核对）</h4>
          <table>
            <thead><tr><th>#ID</th><th>原始描述</th><th>AI 改写（GB/T 45577 口径）</th><th>操作</th></tr></thead>
            <tbody><tr v-for="it in rewrites" :key="it.risk_id">
              <td class="mono">#{{ it.risk_id }}</td>
              <td class="dim">{{ it.original }}</td>
              <td>{{ it.rewritten }} <span v-if="it.method === 'keep'" class="dim">（未启用 LLM，保持原文）</span></td>
              <td>
                <button class="primary" :disabled="it.method === 'keep'" @click="applyRewrite(it)">应用</button>
                <button @click="discardRewrite(it)" style="margin-left:4px">丢弃</button>
              </td>
            </tr></tbody>
          </table>
          <p class="dim" style="margin-top:4px">AI 改写仅供核对：确认不改变风险事实后逐条应用，也可全部丢弃。</p>
        </div>
        <table v-if="risks.length">
          <thead><tr><th>ID</th><th>维度</th><th>类别</th><th>描述</th><th>评定（得分/等级）</th></tr></thead>
          <tbody><tr v-for="r in risks" :key="r.id">
            <td class="mono">{{ r.id }}</td><td>{{ r.risk_dimension }}</td>
            <td>{{ r.risk_category }}</td><td>{{ r.risk_description }}</td>
            <td>{{ analysisMap[r.id] ? analysisMap[r.id].score + " / " + analysisMap[r.id].level : "—" }}</td>
          </tr></tbody>
        </table>
        <p v-else class="empty">暂无风险记录。</p>
      </div>

      <div class="card" v-if="tab === 'analyze'">
        <h3 v-show="tab === 'analyze'">风险分析（危害程度 × 发生可能性，自动判定为草稿）</h3>
        <div class="grid">
          <select v-model="scope">
            <option value="single">评定范围：单条风险</option>
            <option value="dimension">评定范围：按大类批量</option>
            <option value="all">评定范围：全部风险（{{ risks.length }} 条）</option>
          </select>
          <select v-if="scope === 'single'" v-model="aRisk">
            <option value="">— 选择风险 —</option>
            <option v-for="r in riskOptions" :key="r.id" :value="'id:' + r.id">#{{ r.id }} {{ r.risk_description }}</option>
          </select>
          <select v-if="scope === 'dimension'" v-model="aRisk">
            <option value="">— 选择大类 —</option>
            <option v-for="(group, dim) in risksByDim" :key="dim" :value="'dim:' + dim">「{{ dim }}」大类（{{ group.length }} 条）</option>
          </select>
          <span v-else-if="scope === 'all'" class="dim" style="align-self:center">将评定全部 {{ risks.length }} 条风险</span>
          <select v-model.number="hazard">
            <option v-for="(n, v) in HAZARD_NAMES" :key="v" :value="Number(v)">危害：{{ n }}（{{ v }}）</option>
          </select>
          <select v-model.number="likelihood">
            <option v-for="(n, v) in LIKELIHOOD_NAMES" :key="v" :value="Number(v)">可能性：{{ n }}（{{ v }}）</option>
          </select>
          <button class="primary" @click="doAnalyze">评定</button>
          <button class="primary" :disabled="smartBusy" @click="doAnalyzeSmart" style="margin-left:8px">
            {{ smartBusy ? "智能评定中…" : "⭐ NLP 智能评定（逐条判定）" }}
          </button>
        </div>
        <p class="dim" style="margin:4px 0">「评定」按同一组危害×可能性批量入库；「⭐ NLP 智能评定」逐条判定每条风险的危害与可能性（RoBERTa 语义判定，不可用时降级规则词表），解决大类批量同值化。两种结果均为草稿，可单条重评修正。</p>
        <div v-if="outcome" class="outcome">
          <div><span class="k">乘积法得分</span><b>{{ outcome.score }}</b>（{{ LEVEL_CN[outcome.level] || outcome.level }}）</div>
          <div><span class="k">标准定性等级（GB/T 45577 9.3）</span><b class="lv" :class="riskClass(outcome.standard_level)">{{ outcome.standard_level }}</b></div>
          <div><span class="k">危害程度</span>{{ outcome.hazard_name }}　<span class="k">发生可能性</span>{{ outcome.likelihood_name }}</div>
        </div>
        <div v-if="smartOutcome.length">
          <h4>智能评定明细（{{ smartOutcome.length }} 条，逐条判定）</h4>
          <table>
            <thead><tr><th>#ID</th><th>风险描述</th><th>危害</th><th>可能性</th><th>得分</th><th>乘积等级</th><th>标准等级</th><th>判定方式/依据</th><th>匹配风险源</th></tr></thead>
            <tbody><tr v-for="o in smartOutcome" :key="o.risk_id">
              <td class="mono">#{{ o.risk_id }}</td>
              <td>{{ riskDesc(o.risk_id) }}</td>
              <td>{{ HAZARD_NAMES[o.hazard] || o.hazard }}</td>
              <td>{{ LIKELIHOOD_NAMES[o.likelihood] || o.likelihood }}</td>
              <td><b>{{ o.score }}</b></td>
              <td>{{ LEVEL_CN[o.level] || o.level }}</td>
              <td><span class="lv" :class="riskClass(o.standard_level)">{{ o.standard_level }}</span></td>
              <td class="dim">{{ o.method === "nlp" ? "🧠 NLP" : "📏 规则" }} · {{ o.reason }}</td>
              <td class="mono dim">{{ (o.matched_sources || []).join("、") || "—" }}</td>
            </tr></tbody>
          </table>
        </div>
        <div v-if="batchOutcome.length">
          <h4>本次大类评定明细（{{ batchOutcome.length }} 条）</h4>
          <table>
            <thead><tr><th>#ID</th><th>风险描述</th><th>危害</th><th>可能性</th><th>得分</th><th>乘积等级</th><th>标准等级</th></tr></thead>
            <tbody><tr v-for="o in batchOutcome" :key="o.risk_id">
              <td class="mono">#{{ o.risk_id }}</td>
              <td>{{ riskDesc(o.risk_id) }}</td>
              <td>{{ o.hazard_name }}</td>
              <td>{{ o.likelihood_name }}</td>
              <td><b>{{ o.score }}</b></td>
              <td>{{ LEVEL_CN[o.level] || o.level }}</td>
              <td><span class="lv" :class="riskClass(o.standard_level)">{{ o.standard_level }}</span></td>
            </tr></tbody>
          </table>
        </div>
      </div>

      <div class="card" v-if="tab === 'analyze'">
        <div style="display:flex;align-items:baseline;gap:12px">
          <h3 style="margin:0">风险统计图表</h3>
          <button class="primary" style="padding:6px 14px" :disabled="batchBusy" @click="batchAnalyze">
            {{ batchBusy ? "批量重算中…" : "⚡ 批量重算" }}
          </button>
          <span v-if="batchMsg" class="ok">{{ batchMsg }}</span>
        </div>
        <div class="stat-chips">
          <div class="chip"><div class="chip-num">{{ statChips.total }}</div><div class="chip-label">已识别风险</div></div>
          <div class="chip"><div class="chip-num">{{ statChips.assessed }}</div><div class="chip-label">已评定</div></div>
          <div class="chip"><div class="chip-num warn">{{ statChips.high }}</div><div class="chip-label">高风险（≥9 分）</div></div>
          <div class="chip"><div class="chip-num">{{ statChips.disposed }}</div><div class="chip-label">已有处置建议</div></div>
        </div>
        <div class="chart-grid">
          <div class="chart-box">
            <h4>风险等级分布</h4>
            <PieChart :data="levelPie" :size="200" />
          </div>
          <div class="chart-box">
            <h4>维度分布（全部已识别风险）</h4>
            <BarChart :data="dimBars" :height="200" />
          </div>
        </div>
      </div>

      <div class="card" v-if="tab === 'disposal'">
        <h3 v-show="tab === 'disposal'">风险处置建议（含整改跟踪）</h3>
        <div class="grid">
          <select v-model.number="dRisk">
            <option :value="null">— 选择风险 —</option>
            <option v-for="r in riskOptions" :key="r.id" :value="r.id">#{{ r.id }} {{ r.risk_description }}</option>
          </select>
          <select v-model="disposal.priority"><option>高</option><option>中</option><option>低</option></select>
          <input v-model="disposal.responsible_person" placeholder="责任人" />
          <input v-model="disposal.deadline" placeholder="整改期限（如 2026-12-31）" />
        </div>
        <textarea v-model="disposal.disposal_measures" rows="3" placeholder="处置措施"></textarea>
        <div class="grid">
          <select v-model="disposal.completion_status">
            <option value="pending">整改状态：未开始</option>
            <option value="in_progress">整改状态：进行中</option>
            <option value="completed">整改状态：已完成</option>
          </select>
          <input v-model="disposal.completion_date" placeholder="完成日期（如 2026-06-30）" />
          <select v-model="disposal.recheck_level">
            <option value="未复查">复查等级：未复查</option>
            <option value="一级复查">复查等级：一级复查</option>
            <option value="二级复查">复查等级：二级复查</option>
            <option value="三级复查">复查等级：三级复查</option>
          </select>
          <input v-model="disposal.residual_risk" placeholder="残余风险描述" />
        </div>
        <div class="row">
          <button :disabled="disposalBusy || !dRisk" @click="aiDisposal">{{ disposalBusy ? "🤖 AI 生成中…（单条约 5-30 秒）" : "🤖 AI 生成处置建议" }}</button>
          <button class="primary" @click="submitDisposal">保存处置建议</button>
        </div>
        <p v-if="dMsg" :class="dMsg.includes('失败') ? 'err' : 'ok'">{{ dMsg }}</p>
      </div>

      <div class="card" v-if="tab === 'disposal'">
        <h3>复评计划（到期提醒 · 风险重算）</h3>
        <p class="dim">按整改期限创建复评计划；到期自动提醒，可一键按现值重算全部风险得分（草稿口径不变）。</p>
        <div class="grid">
          <input v-model="replanDate" type="date" placeholder="计划复评日期" />
          <input v-model="replanScope" placeholder="复评范围说明（如：重要数据相关风险 / 全量）" />
          <button class="primary" @click="createReplan">创建复评计划</button>
        </div>
        <div class="row" style="margin-top:8px">
          <button :disabled="recomputeBusy" @click="doRecompute">{{ recomputeBusy ? "重算中…" : "🔄 重算全部风险得分" }}</button>
          <span v-if="recomputeMsg" class="ok">{{ recomputeMsg }}</span>
        </div>
        <table v-if="duePlans.length">
          <thead><tr><th>ID</th><th>计划日期</th><th>范围说明</th><th>状态</th></tr></thead>
          <tbody><tr v-for="p in duePlans" :key="p.id">
            <td class="mono">{{ p.id }}</td><td class="mono">{{ p.planned_date }}</td>
            <td class="small">{{ p.scope_note || "—" }}</td>
            <td><span class="badge" :class="p.status === 'open' ? 'b-partial' : 'b-pass'">{{ p.status }}</span></td>
          </tr></tbody>
        </table>
      </div>
    </template>

    <p v-if="msg" class="ok">{{ msg }}</p>
    <p v-if="err" class="err">{{ err }}</p>
  </div>
</template>

<style scoped>
.stat-chips {
  display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px;
  margin: 14px 0 6px;
}
.chip {
  background: linear-gradient(180deg, #f8fafc 0%, #eef2f7 100%);
  border: 1px solid #e2e8f0; border-radius: 8px; padding: 10px 14px; text-align: center;
}
.chip-num { font-size: 22px; font-weight: 700; color: #1e3a8a; }
.chip-num.warn { color: #c0392b; }
.chip-label { font-size: 12px; color: #64748b; margin-top: 2px; }
.chart-grid { display: grid; grid-template-columns: 1fr 1.4fr; gap: 16px; margin-top: 4px; }
.chart-box { border: 1px solid #e8eef6; border-radius: 8px; padding: 12px 16px; background: #fcfdff; }
.chart-box h4 { margin: 0 0 6px; color: #334155; }
.lv-critical { color: #c0392b; font-weight: 700; }
.lv-high     { color: #e67e22; font-weight: 700; }
.lv-medium   { color: #d4a017; font-weight: 600; }
.lv-low      { color: #27ae60; font-weight: 600; }

/* 统计概览 chips（分析页） */
.stat-chips {
  display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px;
  margin: 14px 0 4px;
}
.chip {
  background: linear-gradient(135deg, #f8faff 0%, #eff3ff 100%);
  border: 1px solid #dbe4f8; border-radius: 10px;
  padding: 12px 16px; text-align: center;
}
.chip-num { font-size: 26px; font-weight: 700; color: #0032b4; line-height: 1.2; }
.chip-num.warn { color: #e67e22; }
.chip-label { font-size: 12px; color: #64748b; margin-top: 2px; }

/* 图表双列布局（消除右侧空白） */
.chart-grid {
  display: grid; grid-template-columns: 1fr 1fr; gap: 16px;
  margin-top: 14px;
}
.chart-box {
  border: 1px solid #eef2f9; border-radius: 10px;
  padding: 12px 16px; background: #fcfdff;
}
.chart-box h4 { margin: 0 0 8px; }
</style>
