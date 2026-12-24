<script setup>
import { ref, computed, watch } from "vue";
import { store, api } from "../api.js";

const msg = ref("");
const err = ref("");
const busy = ref(false);
const history = ref([]);

// 报告预览与章节编辑（对齐 Python report_generation_widget 的预览/编辑）
const preview = ref(null);
const previewLoading = ref(false);
const chapters = ["1", "2", "3", "4", "5", "6", "7", "8", "9", "10"];
const editDrafts = ref({});

async function loadPreview() {
  if (!store.projectId) { preview.value = null; return; }
  previewLoading.value = true;
  err.value = "";
  try {
    preview.value = await api.getReportPreview(store.projectId);
    editDrafts.value = { ...(preview.value?.editor_notes || {}) };
  } catch (e) {
    err.value = e.message;
  } finally {
    previewLoading.value = false;
  }
}
watch(() => store.projectId, () => loadPreview(), { immediate: true });

async function saveEdit(chapter) {
  err.value = msg.value = "";
  try {
    await api.saveReportEdit(store.projectId, chapter, editDrafts.value[chapter] || "");
    msg.value = `第 ${chapter} 章补充说明已保存（生成报告时并入）`;
    loadPreview();
  } catch (e) {
    err.value = e.message;
  }
}

const previewStats = computed(() => {
  const p = preview.value;
  if (!p) return null;
  return {
    risks: (p.risks || []).length,
    interviews: (p.interview_results || []).length,
    techChecks: (p.tech_check_results || []).length,
    evidenceFindings: (p.evidence_findings || []).length,
  };
});

const currentName = computed(() => {
  const p = store.projects.find((x) => x.id === store.projectId);
  return p ? p.name : "未选择";
});
const hasProject = computed(() => !!store.projectId);

async function loadHistory() {
  if (!store.projectId) return;
  try {
    history.value = await api.listReportHistory(store.projectId);
  } catch (e) {
    history.value = [];
  }
}
loadHistory();

watch(() => store.projectId, () => loadHistory());

async function generate(format) {
  err.value = msg.value = "";
  if (!hasProject.value) { err.value = "请先选择评估项目"; return; }
  busy.value = true;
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
    msg.value = `报告已生成：${path}`;
    loadHistory();
  } catch (e) {
    err.value = e.message;
  } finally {
    busy.value = false;
  }
}

function go(page) {
  store.page = page;
}

// ---- 专项报告类型体系（WP8 AC-021/022，P3 补入口）----
const reportTypes = ref([]);
const typedType = ref("");
const typedBusy = ref(false);
const typedPath = ref("");

async function loadReportTypes() {
  try {
    reportTypes.value = await api.listReportTypes() || [];
    if (reportTypes.value.length && !typedType.value) typedType.value = reportTypes.value[0].type || reportTypes.value[0].id;
  } catch (e) { reportTypes.value = []; }
}
loadReportTypes();

async function genTyped() {
  err.value = msg.value = typedPath.value = "";
  if (!typedType.value) { err.value = "请选择报告类型"; return; }
  typedBusy.value = true;
  try {
    const outPath = `data/reports/${typedType.value}_${Date.now()}.docx`;
    typedPath.value = await api.generateTypedReport(store.projectId, typedType.value, outPath);
    msg.value = `专项报告已生成：${typedPath.value}`;
    loadHistory();
  } catch (e) {
    err.value = e.message;
  } finally {
    typedBusy.value = false;
  }
}

// ---- M2：AI 报告素材生成（L3 风险分析章叙述 / L6 核查发现综述）+ 章节编辑区启用 ----
const aiBusy = ref(false);
const aiKind = ref("");
const aiText = ref("");
const aiRes = ref(null);
const aiTargetChapter = ref("7");
const editChapter = ref("7");

async function genNarrative() {
  err.value = msg.value = "";
  aiBusy.value = true; aiKind.value = "risk_narrative";
  try {
    const r = await api.generateRiskNarrative(store.projectId);
    aiText.value = r.text; aiRes.value = r; aiKind.value = "risk_narrative";
    aiTargetChapter.value = "7";
    msg.value = r.method === "llm" ? "风险分析章叙述已生成（未入库，请核对后写入章节）" : r.reason;
  } catch (e) { err.value = e.message; } finally { aiBusy.value = false; }
}

async function genSummary() {
  err.value = msg.value = "";
  aiBusy.value = true; aiKind.value = "findings_summary";
  try {
    const r = await api.generateFindingsSummary(store.projectId);
    aiText.value = r.text; aiRes.value = r; aiKind.value = "findings_summary";
    msg.value = r.method === "llm" ? "核查发现综述已生成（未入库，请选择目标章节写入）" : r.reason;
  } catch (e) { err.value = e.message; } finally { aiBusy.value = false; }
}

async function applyAIText() {
  if (!aiText.value) { err.value = "无可写入内容"; return; }
  editDrafts.value[aiTargetChapter.value] = aiText.value;
  await saveEdit(aiTargetChapter.value);
}

async function loadChapter() {
  // 切换章节时载入已保存内容到编辑框
  editDrafts.value[editChapter.value] = (preview.value?.editor_notes || {})[editChapter.value] || "";
}
</script>

<template>
  <div>
    <div class="page-head"><h1>报告生成</h1>
      <span class="dim" v-if="hasProject">项目：{{ currentName }}</span>
      <span class="dim warn" v-else>请先选择评估项目</span>
    </div>

    <div class="card" v-if="!hasProject"><p class="empty">未选择评估项目。请先在基础信息配置中创建项目。</p></div>

    <template v-else>
      <div class="card">
        <h3>专项报告（类型化生成）</h3>
        <p class="dim">按注册的报告类型生成专项报告（管理类/技术类/合规类等，走同一数据链路）。</p>
        <div class="row">
          <select v-model="typedType">
            <option v-for="t in reportTypes" :key="t.type || t.id" :value="t.type || t.id">{{ t.name || t.type }}{{ t.description ? "——" + t.description : "" }}</option>
          </select>
          <button :disabled="typedBusy || !hasProject" @click="genTyped">{{ typedBusy ? "生成中…" : "生成专项报告" }}</button>
        </div>
        <p v-if="typedPath" class="ok">已生成：{{ typedPath }}</p>
      </div>

      <div class="card">
        <h3>生成报告（GB/T 45577-2025）</h3>
        <p class="dim">报告结构：封面/声明/基本信息表 + 10 章正文 + 附录 A/B。基于当前项目的调研访谈、风险识别与分析、技术核查数据自动装配。</p>
        <div class="row">
          <button class="primary" :disabled="busy" @click="generate('docx')">📄 生成 Word 报告</button>
          <button :disabled="busy" @click="generate('xlsx')">📊 生成 Excel 底稿</button>
      <button :disabled="busy" @click="generate('pdf')">📄 生成 PDF 报告</button>
          <span v-if="busy" class="dim">生成中…</span>
        </div>
        <p class="dim" style="margin-top:8px">报告输出至 data/reports/ 目录，可在文件管理器中打开。</p>
      </div>

      <div class="card">
        <h3>🤖 AI 报告素材生成（LLM）</h3>
        <p class="dim">生成结果为草稿文本，核对后写入目标章节“补充说明”（生成报告时并入），可直接编辑后再写入。</p>
        <div class="row">
          <button class="primary" :disabled="aiBusy" @click="genNarrative">{{ aiBusy && aiKind === 'risk_narrative' ? "生成中…（约 30-60 秒）" : "🧠 风险分析章叙述（第 7 章）" }}</button>
          <button :disabled="aiBusy" @click="genSummary">{{ aiBusy && aiKind === 'findings_summary' ? "生成中…" : "🔍 核查发现综述" }}</button>
        </div>
        <div v-if="aiText">
          <div class="row" style="margin-top:8px">
            <select v-model="aiTargetChapter">
              <option v-for="c in chapters" :key="c" :value="c">第 {{ c }} 章</option>
            </select>
            <button class="primary" @click="applyAIText">写入该章补充说明</button>
          </div>
          <textarea v-model="aiText" rows="9" style="width:100%;margin-top:6px"></textarea>
          <p class="dim" v-if="aiRes">{{ aiRes.reason }} · 输入统计：{{ aiRes.stats }}</p>
        </div>
      </div>

      <div class="card">
        <h3>章节补充说明编辑</h3>
        <p class="dim">按章节维护补充说明（已保存内容自动载入），生成报告时并入对应章节。</p>
        <div class="row">
          <select v-model.number="editChapter" @change="loadChapter">
            <option v-for="c in chapters" :key="c" :value="c">第 {{ c }} 章</option>
          </select>
          <button class="primary" @click="saveEdit(String(editChapter))">保存本章补充说明</button>
        </div>
        <textarea v-if="editChapter" v-model="editDrafts[editChapter]" rows="5" style="width:100%;margin-top:6px" placeholder="本章节补充说明（可留空）"></textarea>
      </div>

      <div class="card" v-if="history.length">
        <h3>报告历史（{{ history.length }} 份）</h3>
        <table>
          <thead><tr><th>版本</th><th>文件路径</th><th>生成时间</th></tr></thead>
          <tbody>
            <tr v-for="h in history" :key="h.id">
              <td class="mono">{{ h.version }}</td>
              <td class="small">{{ h.path }}</td>
              <td class="mono small">{{ (h.generated_at || "").replace("T", " ").slice(0, 19) }}</td>
            </tr>
          </tbody>
        </table>
      </div>
      <div class="card" v-else>
        <p class="empty">暂无报告。请先完成调研访谈和风险分析后生成。</p>
      </div>
    </template>

    <p v-if="msg" class="ok">{{ msg }}</p>
    <p v-if="err" class="err">{{ err }}</p>
  </div>
</template>
