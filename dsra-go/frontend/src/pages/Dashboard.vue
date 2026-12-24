<script setup>
import { ref, computed, watch } from "vue";
import { store, api } from "../api.js";
import { PieChart, BarChart, LineChart } from "../components/charts.js";

const status = ref("检查中…");
api.dbStatus().then((s) => (status.value = s)).catch((e) => (status.value = e.message));

// 仪表盘统计（风险分布/访谈进度/待复核）
const stats = ref(null);
async function loadStats() {
  try {
    stats.value = await api.dashboardStats();
  } catch (e) {
    stats.value = null;
  }
}
loadStats();
watch(() => store.projectId, () => loadStats());

// 第七轮：到期调度任务（惰性执行）+ 资产评分 + 合规映射视图
const dueJobs = ref(null);
const assetScores = ref(null);
const complianceRows = ref(null);

async function loadRound7() {
  try {
    dueJobs.value = await api.runDueScheduledJobs();
  } catch (e) { dueJobs.value = null; }
  if (store.projectId) {
    try { assetScores.value = await api.getAssetRiskScores(store.projectId); } catch (e) { assetScores.value = null; }
    try { complianceRows.value = await api.getComplianceReport(store.projectId); } catch (e) { complianceRows.value = null; }
  }
}
loadRound7();
watch(() => store.projectId, () => loadRound7());

// 跨评估趋势（第七轮 C-8）
const trend = ref(null);
const nlpInfo = ref(null);
async function loadTrend() {
  try { trend.value = await api.getTrend(store.projectId || 0, 12); } catch (e) { trend.value = null; }
  try { nlpInfo.value = await api.nlpStatus(); } catch (e) { nlpInfo.value = null; }
}
loadTrend();

const trendSeries = computed(() => {
  if (!trend.value || !trend.value.points?.length) return [];
  const mk = (name, color, key) => ({
    name, color, data: trend.value.points.map((p) => ({ month: p.month, value: p[key] })),
  });
  return [
    mk("风险", "#B91C1C", "risks"), mk("技术核查", "#0032B4", "tech_checks"),
    mk("发现", "#D97706", "findings"), mk("操作", "#ADADAD", "operations"),
  ];
});

const riskPieData = computed(() => {
  // RISK_COLORS.chart 口径（与 Python ui_styles.py 一致）
  const colors = { "重大": "#B91C1C", "高": "#EF4444", "中": "#F59E0B", "低": "#10B981", "轻微": "#ADADAD" };
  if (!stats.value) return [];
  return Object.entries(stats.value.risk_levels || {}).map(([label, value]) => ({
    label, value, color: colors[label] || "#64748b",
  }));
});
const progressBars = computed(() => {
  if (!stats.value) return [];
  return [
    { label: "访谈已评", value: stats.value.interview_done, color: "#0032B4" },
    { label: "访谈题库", value: stats.value.interview_items, color: "#D9E2F7" },
    { label: "待复核发现", value: stats.value.evidence_pending, color: "#D97706" },
    { label: "技术核查", value: stats.value.tech_checks, color: "#047857" },
  ];
});

const currentName = computed(() => {
  const p = store.projects.find((x) => x.id === store.projectId);
  return p ? p.name : "未选择";
});

function go(page) {
  store.page = page;
}

// 报告生成
const reportBusy = ref(false);
const reportMsg = ref("");
const reportErr = ref("");
const reportHistory = ref([]);

async function generateReport(format) {
  reportErr.value = reportMsg.value = "";
  if (!store.projectId) { reportErr.value = "请先选择评估项目"; return; }
  reportBusy.value = true;
  try {
    const outDir = "data/reports";
    let path;
    if (format === "docx") {
      path = await api.generateDocx(store.projectId, outDir);
    } else if (format === "xlsx") {
      path = await api.generateExcel(store.projectId, outDir);
    } else {
      path = await api.generatePDF(store.projectId, outDir);
    }
    reportMsg.value = `报告已生成：${path}`;
    loadHistory();
  } catch (e) {
    reportErr.value = e.message;
  } finally {
    reportBusy.value = false;
  }
}

async function loadHistory() {
  if (!store.projectId) return;
  try {
    reportHistory.value = await api.listReportHistory(store.projectId);
  } catch (e) {
    reportHistory.value = [];
  }
}

watch(() => store.projectId, () => loadHistory(), { immediate: true });
</script>

<template>
  <div>
    <div class="page-head"><h1>仪表盘</h1></div>

    <div class="cards">
      <div class="stat"><div class="k">当前用户</div><div class="v">{{ store.user.username }}</div></div>
      <div class="stat"><div class="k">评估项目</div><div class="v">{{ store.projects.length }}</div></div>
      <div class="stat"><div class="k">当前项目</div><div class="v small">{{ currentName }}</div></div>
    </div>

    <div class="card" v-if="store.projects.length === 0">
      <h3>开始使用：三步完成第一次评估</h3>
      <div class="guide">
        <div class="g-step"><span class="g-num">1</span><b>基础信息配置</b><span class="g-d">创建评估项目、录入评估团队</span>
          <button class="primary" @click="go('basicinfo')">去创建项目</button></div>
        <div class="g-step"><span class="g-num">2</span><b>调研访谈 / 技术核查</b><span class="g-d">录入访谈判定与佐证，导入取证文件自动核查（结果为草稿，需人工复核）</span>
          <button class="primary" @click="go('interview')">去访谈</button></div>
        <div class="g-step"><span class="g-num">3</span><b>风险识别与分析</b><span class="g-d">评定危害程度与发生可能性，生成标准定性等级</span>
          <button class="primary" @click="go('risk')">去分析</button></div>
        <div class="g-step"><span class="g-num">4</span><b>报告生成</b><span class="g-d">生成 GB/T 45577 标准报告（Word/PDF）</span>
          <button class="primary" @click="go('report')">去生成</button></div>
      </div>
    </div>

    <div class="cards" v-if="stats">
      <div class="stat"><div class="k">风险分析</div><div class="v">{{ stats.analyses_total }}</div></div>
      <div class="stat"><div class="k">证据导入批次</div><div class="v">{{ stats.evidence_imports }}</div></div>
      <div class="stat"><div class="k">待人工复核</div><div class="v">{{ stats.evidence_pending }}</div></div>
      <div class="stat"><div class="k">已生成报告</div><div class="v">{{ stats.reports_generated }}</div></div>
    </div>

    <div class="card">
      <h3>风险等级分布（标准定性矩阵）</h3>
      <div style="display:flex;gap:24px;flex-wrap:wrap;align-items:center">
        <PieChart :data="riskPieData" :size="170" />
        <div style="flex:1;min-width:260px">
          <h4>核查与进度</h4>
          <BarChart :data="progressBars" :height="150" />
        </div>
      </div>
    </div>

    <div class="card">
      <h3>运行状态</h3>
      <p>{{ status }}</p>
    </div>

    <div class="card" v-if="dueJobs && dueJobs.length">
      <h3>⏰ 到期发现任务（已自动执行）</h3>
      <table>
        <thead><tr><th>任务</th><th>类型</th><th>结果</th></tr></thead>
        <tbody>
          <tr v-for="r in dueJobs" :key="r.id">
            <td>{{ r.name }}</td><td class="mono">{{ r.kind }}</td>
            <td>{{ r.status }}：{{ r.result }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="card" v-if="assetScores && assetScores.length">
      <h3>📊 资产级风险聚合评分（敏感0.30/风险0.30/核查0.20/暴露0.20）</h3>
      <table>
        <thead><tr><th>资产/应用系统</th><th>评分</th><th>等级</th><th>扣分明细</th></tr></thead>
        <tbody>
          <tr v-for="a in assetScores" :key="a.app_system">
            <td>{{ a.app_system }}</td>
            <td><b>{{ a.score }}</b></td>
            <td><span class="badge" :class="a.score >= 80 ? 'b-fail' : (a.score >= 60 ? 'b-partial' : 'b-pass')">{{ a.level }}</span></td>
            <td class="small">{{ a.detail?.join("；") }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="card">
      <h3>📈 跨评估趋势（近 12 个月）</h3>
      <LineChart v-if="trendSeries.length" :series="trendSeries" :height="200" />
      <p v-else class="empty">暂无历史数据（完成评估活动后生成趋势）。</p>
      <p v-if="nlpInfo" class="small dim">
        NLP 语义检测（RoBERTa-wwm-ext）：{{ nlpInfo.enabled ? "模型就绪（启用后敏感扫描自动降噪）" : "模型目录未找到（已降级纯规则，INV-1）" }}
      </p>
    </div>

    <div class="card" v-if="complianceRows && complianceRows.length">
      <h3>⚖️ 合规映射视图（等保 2.0 / DSMM / 密码应用 / 数安法 / 个保法）</h3>
      <table>
        <thead><tr><th>标准</th><th>条款/过程域</th><th>覆盖评估项</th><th>符合</th><th>部分</th><th>不符合</th><th>未评定</th></tr></thead>
        <tbody>
          <tr v-for="r in complianceRows" :key="r.standard + r.clause">
            <td>{{ r.standard }}</td><td>{{ r.clause }}</td>
            <td>{{ r.item_codes?.length || 0 }}</td>
            <td>{{ r.pass }}</td><td>{{ r.partial }}</td><td>{{ r.fail }}</td><td>{{ r.unknown }}</td>
          </tr>
        </tbody>
      </table>
    </div>

    <div class="card muted">
      <h3>模块说明</h3>
      <p>调研访谈：169 项题库逐项判定并挂接佐证材料（AES-256 加密存储）。</p>
      <p>技术核查：层次 A 离线取证核查（配置基线/账号权限/敏感样本/证书日志），自动判定为草稿。</p>
      <p>主动核查（层次B）：授权范围内的网段资产发现与端口识别（管理员功能，须录入授权凭证）。</p>
      <p>证据导入：检测工具箱证据交换 JSON 导入，逐条人工复核后转为风险识别记录。</p>
    </div>
  </div>
</template>
