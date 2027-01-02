<script setup>
import { ref, computed, watch } from "vue";
import GenericTable from "../components/GenericTable.vue";
import { store, api, RESULT_OPTIONS } from "../api.js";

const items = ref([]);
const results = ref([]);
const draft = ref({});
const evidenceCounts = ref({});
const msg = ref("");
const err = ref("");

const catList = computed(() => {
  const seen = [];
  for (const it of items.value) {
    if (it.major_category && !seen.includes(it.major_category)) seen.push(it.major_category);
  }
  return seen;
});
const curCat = ref("");

function splitContent(content) {
  const trimmed = (content || "").trim();
  if (!/^\d+[.、]/.test(trimmed)) return [trimmed];
  const markers = [];
  const re = /(\d+)[.、]\s*/g;
  let m;
  while ((m = re.exec(trimmed)) !== null) {
    const num = parseInt(m[1]);
    const prevNum = markers.length > 0 ? markers[markers.length - 1].num : 0;
    if (num === prevNum + 1 || (num === 1 && markers.length === 0)) {
      markers.push({ start: m.index, num: num });
    }
  }
  if (markers.length <= 1) return [trimmed];
  const parts = [];
  for (let i = 0; i < markers.length; i++) {
    const start = markers[i].start;
    const end = i + 1 < markers.length ? markers[i + 1].start : trimmed.length;
    const text = trimmed.slice(start, end).trim();
    if (text) parts.push(text);
  }
  return parts.length > 0 ? parts : [trimmed];
}

const levelFilter = ref(""); // 层面筛选："" 全部 | 企业层面 | 系统层面

const displayRows = computed(() => {
  const rows = [];
  for (const it of catItems(curCat.value)) {
    if (levelFilter.value && it.level !== levelFilter.value) continue;
    const questions = splitContent(it.content);
    if (questions.length <= 1) {
      rows.push({ item: it, question: it.content, sub: 0,
        draftKey: it.id + "_0", code: it.item_code });
    } else {
      questions.forEach((q, qi) => {
        rows.push({ item: it, question: q, sub: qi,
          draftKey: it.id + "_" + qi, code: it.item_code + "-" + (qi + 1) });
      });
    }
  }
  return rows;
});

const resultByKey = computed(() => {
  const m = {};
  for (const r of results.value) m[r.item_id + "_" + r.sub_index] = r;
  return m;
});

async function load() {
  if (!store.projectId) return;
  err.value = msg.value = "";
  try {
    items.value = (await api.listItems("")) || [];
    results.value = (await api.getResults(store.projectId)) || [];
    if (!curCat.value && items.value.length) curCat.value = items.value[0].major_category;
    const d = {};
    for (const r of results.value) {
      const key = r.item_id + "_" + r.sub_index;
      d[key] = { result: r.result, notes: r.notes || "" };
    }
    draft.value = d;
    const ec = {};
    for (const r of results.value) {
      const evs = await api.listEvidence(r.id);
      ec[r.id] = (evs || []).length;
    }
    evidenceCounts.value = ec;
  } catch (e) {
    err.value = "访谈数据加载失败：" + e.message;
  }
}

function ensureDraft(key) {
  if (!draft.value[key]) draft.value[key] = { result: "", notes: "" };
  return draft.value[key];
}

async function autoSave(row) {
  const d = ensureDraft(row.draftKey);
  if (!d.result) return;
  try {
    await api.saveResults(pid(), [{
      item_id: row.item.id, item_code: row.item.item_code, sub_index: row.sub,
      target_type: "企业", result: d.result, notes: d.notes || ""
    }]);
    results.value = await api.getResults(pid());
    msg.value = "✓ " + row.code + " 已保存";
    setTimeout(() => { if (msg.value.startsWith("✓")) msg.value = ""; }, 1500);
  } catch (e) {
    err.value = e.message;
  }
}

async function saveAllNotes() {
  const payload = [];
  for (const row of displayRows.value) {
    const d = draft.value[row.draftKey];
    if (d && d.result) {
      payload.push({ item_id: row.item.id, sub_index: row.sub,
        target_type: "企业", result: d.result, notes: d.notes || "" });
    }
  }
  if (payload.length === 0) return;
  try {
    await api.saveResults(pid(), payload);
    msg.value = "全部备注已保存";
  } catch (e) {
    err.value = e.message;
  }
}

function pid() { return store.projectId; }

async function uploadEvidence(row) {
  const key = row.item.id + "_" + row.sub;
  const rec = resultByKey.value[key];
  if (!rec) { err.value = "请先选择判定"; return; }
  err.value = msg.value = "";
  try {
    const path = await api.openFileDialog();
    if (!path) return;
    await api.addEvidence(store.projectId, rec.id, path);
    msg.value = "佐证材料已加密上传（" + row.code + "）";
    const evs = await api.listEvidence(rec.id);
    evidenceCounts.value[rec.id] = (evs || []).length;
  } catch (e) {
    err.value = e.message;
  }
}

function evidenceCount(row) {
  const key = row.item.id + "_" + row.sub;
  const rec = resultByKey.value[key];
  return rec ? (evidenceCounts.value[rec.id] || 0) : 0;
}

function hasResult(row) {
  const key = row.item.id + "_" + row.sub;
  return !!resultByKey.value[key];
}

function catItems(cat) {
  return items.value.filter((x) => !cat || x.major_category === cat);
}

async function saveCurrentCategory() {
  if (!store.projectId) { err.value = "请先选择项目"; return; }
  const rows = displayRows.value.filter((r) => r.item.major_category === curCat.value);
  const payload = [];
  for (const row of rows) {
    const d = draft.value[row.draftKey];
    if (d && d.result) {
      payload.push({ item_id: row.item.id, sub_index: row.sub,
        target_type: "企业", result: d.result, notes: d.notes || "" });
    }
  }
  if (payload.length === 0) { err.value = "当前大项尚无判定结果"; return; }
  try {
    await api.saveResults(pid(), payload);
    msg.value = "✓ [" + curCat.value + "] 已保存 " + payload.length + " 条判定结果和备注";
    setTimeout(() => { if (msg.value.startsWith("✓ [")) msg.value = ""; }, 3000);
  } catch (e) {
    err.value = e.message;
  }
}

watch(store, () => { if (store.projectId) load(); }, { deep: false });
if (store.projectId) load();
// 页签（布局对齐 Python interview_widget：调研说明/调研问卷/数据资产调研/访谈评估）
const surveyTab = ref("intro");

// 调研问卷五类列定义（对齐 Python 各调研子表单字段）
const SURVEY_KINDS = {
  business_system: { name: "业务系统", cols: [
    { key: "name", label: "系统名称", required: true }, { key: "description", label: "描述" },
    { key: "data_types", label: "数据类型" }, { key: "user_scale", label: "用户规模" }] },
  data_classification: { name: "数据分类分级", cols: [
    { key: "data_name", label: "数据名称", required: true }, { key: "data_category", label: "类别" },
    { key: "data_level", label: "级别", options: ["核心", "重要", "一般"] },
    { key: "data_volume", label: "体量" }, { key: "storage_location", label: "存储位置" }] },
  data_activity: { name: "处理活动", cols: [
    { key: "activity_type", label: "活动类型", required: true, options: ["收集", "存储", "使用和加工", "传输", "提供", "公开", "删除", "出境", "委托处理", "共同处理"] },
    { key: "activity_description", label: "描述" }, { key: "data_subject", label: "数据主体" },
    { key: "data_content", label: "数据内容" }, { key: "processing_purpose", label: "处理目的" },
    { key: "legal_basis", label: "合法依据" }] },
  security_measure: { name: "安全防护措施", cols: [
    { key: "measure_type", label: "措施类型", required: true, options: ["管理", "技术", "物理"] },
    { key: "measure_name", label: "措施名称", required: true },
    { key: "implementation_status", label: "落实情况" }, { key: "description", label: "描述" }] },
  security_incident: { name: "安全事件", cols: [
    { key: "incident_name", label: "事件名称", required: true }, { key: "incident_date", label: "日期" },
    { key: "incident_content", label: "内容" }, { key: "incident_result", label: "结果" },
    { key: "handling_measures", label: "处置措施" }] },
};
const surveyKind = ref("business_system");
const surveyCols = computed(() => SURVEY_KINDS[surveyKind.value].cols);

// 数据资产七类列定义（对齐 Python data_asset_dialog）
const ASSET_KINDS = {
  structured: { name: "结构化资产", cols: [
    { key: "app_system", label: "应用系统", required: true }, { key: "database_name", label: "数据库" },
    { key: "table_name", label: "表" }, { key: "field_name", label: "字段" },
    { key: "field_description", label: "字段描述" }, { key: "data_volume", label: "数据量" },
    { key: "data_owner", label: "责任者" }] },
  unstructured: { name: "非结构化资产", cols: [
    { key: "file_name", label: "文件名称", required: true }, { key: "file_path", label: "路径" },
    { key: "file_format", label: "格式" }, { key: "file_volume", label: "体量" },
    { key: "file_owner", label: "责任者" }] },
  business_mapping: { name: "业务映射", cols: [
    { key: "business_category", label: "业务分类" }, { key: "business_line", label: "业务条线" },
    { key: "business_activity", label: "业务活动" }, { key: "business_info_name", label: "业务信息项" },
    { key: "structured_mapping", label: "结构化映射" }] },
  assignment: { name: "资产赋值", cols: [
    { key: "data_name", label: "数据名称", required: true }, { key: "data_code", label: "编号" },
    { key: "data_owner", label: "责任者" }, { key: "location", label: "位置" },
    { key: "security_level", label: "安全等级" }, { key: "importance_level", label: "重要程度" }] },
  processing_scene: { name: "处理场景", cols: [
    { key: "scene_code", label: "场景编号" }, { key: "business_activity", label: "业务活动", required: true },
    { key: "subject", label: "主体" }, { key: "environment", label: "环境" },
    { key: "data_processing_activity", label: "处理活动" }] },
  flow: { name: "数据流向", cols: [
    { key: "data_source", label: "数据源", required: true }, { key: "data_destination", label: "目的", required: true },
    { key: "data_structure", label: "数据结构" }, { key: "exchange_protocol", label: "协议" },
    { key: "exchange_type", label: "交换类型" }] },
  security_measures: { name: "资产安全措施", cols: [
    { key: "measure_name", label: "措施名称", required: true }, { key: "measure_code", label: "编号" },
    { key: "measure_type", label: "类型" }, { key: "measure_effectiveness", label: "有效性" },
    { key: "rectification_status", label: "整改状态" }] },
};
const assetKind = ref("structured");
const assetCols = computed(() => ASSET_KINDS[assetKind.value].cols);

function surveyFileBase(kind) {
  return (SURVEY_KINDS[kind]?.name || kind) + ".csv";
}
function assetFileBase(kind) {
  return (ASSET_KINDS[kind]?.name || kind) + ".csv";
}

async function downloadSurveyTemplate() {
  msg.value = err.value = "";
  try {
    const path = await api.saveFileDialog(surveyFileBase(surveyKind.value));
    if (!path) return;
    const n = await api.exportSurveyTemplate(store.projectId, surveyKind.value, path);
    msg.value = `空白模板已导出（${n} 列表头，线下填写后导入）：${path}`;
  } catch (e) { err.value = e.message; }
}

async function exportSurveyKind() {
  msg.value = err.value = "";
  try {
    const path = await api.saveFileDialog(surveyFileBase(surveyKind.value));
    if (!path) return;
    const n = await api.exportSurveyData(store.projectId, surveyKind.value, path);
    msg.value = `已导出 ${n} 条：${path}`;
  } catch (e) { err.value = e.message; }
}

async function importSurveyKind() {
  msg.value = err.value = "";
  const path = await api.openFileDialog();
  if (!path) return;
  try {
    const res = await api.importSurveyCSV(store.projectId, surveyKind.value, path);
    if (res.fail_lines && res.fail_lines.length) {
      err.value = `导入完成：成功 ${res.ok} 条，失败 ${res.fail_lines.length} 条 —— ` + res.fail_lines.join("；");
    } else {
      msg.value = `导入成功 ${res.ok} 条`;
    }
  } catch (e) { err.value = e.message; }
}

async function downloadAssetTemplate() {
  msg.value = err.value = "";
  try {
    const path = await api.saveFileDialog(assetFileBase(assetKind.value));
    if (!path) return;
    const n = await api.exportAssetTemplate(store.projectId, assetKind.value, path);
    msg.value = `空白模板已导出（${n} 列表头）：${path}`;
  } catch (e) { err.value = e.message; }
}

async function exportAssetKindData() {
  msg.value = err.value = "";
  try {
    const path = await api.saveFileDialog(assetFileBase(assetKind.value));
    if (!path) return;
    const n = await api.exportAssetKindData(store.projectId, assetKind.value, path);
    msg.value = `已导出 ${n} 条：${path}`;
  } catch (e) { err.value = e.message; }
}

async function importAssetKind() {
  msg.value = err.value = "";
  const path = await api.openFileDialog();
  if (!path) return;
  try {
    const res = await api.importAssetCSV(store.projectId, assetKind.value, path);
    if (res.fail_lines && res.fail_lines.length) {
      err.value = `导入完成：成功 ${res.ok} 条，失败 ${res.fail_lines.length} 条 —— ` + res.fail_lines.join("；");
    } else {
      msg.value = `导入成功 ${res.ok} 条`;
    }
  } catch (e) { err.value = e.message; }
}

async function exportAssetCsv() {
  msg.value = "";
  const path = await api.saveFileDialog("数据资产台账.csv");
  if (!path) return;
  try {
    const n = await api.exportAssetCSV(store.projectId, path);
    msg.value = `台账已导出（${n} 行）：${path}`;
  } catch (e) {
    err.value = e.message;
  }
}

// 统一导出/导入（用户需求项：四大项统一导出填写，填写完成后统一导入，判定结果随导入生效）
async function exportAllWorksheet() {
  msg.value = err.value = "";
  const path = await api.saveFileDialog("访谈判定填写表_四大项.csv");
  if (!path) return;
  try {
    const n = await api.exportAllInterviewWorksheet(store.projectId, path);
    msg.value = `判定填写表已导出（${n} 行，含四大项全部题项与当前判定/备注）：${path}\n在 Excel 中填写判定列（符合/部分符合/不符合/不适用）与备注后，点“📥 导入判定结果”统一生效。`;
  } catch (e) {
    err.value = e.message;
  }
}

async function importWorksheet() {
  msg.value = err.value = "";
  const path = await api.openFileDialog();
  if (!path) return;
  try {
    const r = await api.importInterviewWorksheet(store.projectId, path);
    msg.value = `导入完成：判定生效 ${r.imported} 条 / 跳过 ${r.skipped} 条` +
      ((r.warnings && r.warnings.length) ? `（警告：${r.warnings.slice(0, 3).join("；")}${r.warnings.length > 3 ? " 等" : ""}）` : "") +
      "。判定结果已随导入更新（自动保存，无需再点保存当前大项）。";
    await load(); // 刷新判定显示
  } catch (e) {
    err.value = e.message;
  }
}

// 题库包导入（WP6 AC-017：题号/内容/风险描述替换内置题库，写审计）
async function importQuestionBank() {
  msg.value = err.value = "";
  const path = await api.openFileDialog();
  if (!path) return;
  try {
    const r = await api.importQuestionBank(path);
    const meta = r.meta || {};
    msg.value = `题库包导入成功：标准 ${meta.std_id || meta.StdID || ""} v${meta.version || ""}，${meta.item_count || meta.ItemCount || "?"} 项` +
      ((r.errors && r.errors.length) ? `；警告 ${r.errors.length} 条：${r.errors.slice(0, 2).join("；")}` : "；无校验警告");
    await load();
  } catch (e) { err.value = e.message; }
}

async function exportEnterpriseOutline() {
  msg.value = err.value = "";
  const path = await api.saveFileDialog("企业层面访谈提纲.xlsx");
  if (!path) return;
  try {
    const n = await api.exportEnterpriseOutlineXlsx(store.projectId, path);
    msg.value = `企业层面访谈提纲已导出（${n} 条 xlsx，判定列空白+下拉可选）：${path}`;
  } catch (e) { err.value = e.message; }
}

async function exportSystemChecklist() {
  msg.value = err.value = "";
  const path = await api.saveFileDialog("系统层面核查清单.xlsx");
  if (!path) return;
  try {
    const n = await api.exportSystemChecklistXlsx(store.projectId, path);
    msg.value = `系统层面核查清单已导出（${n} 条 xlsx，判定列空白+下拉可选）：${path}`;
  } catch (e) { err.value = e.message; }
}

async function exportWorksheet() {
  msg.value = "";
  const path = await api.saveFileDialog("评估底稿.csv");
  if (!path) return;
  try {
    const n = await api.exportInterviewWorksheet(store.projectId, path);
    msg.value = `评估底稿已导出（${n} 行）：${path}`;
  } catch (e) {
    err.value = e.message;
  }
}

</script>

<template>
  <div>
    <div class="page-head">
      <h1>调研访谈</h1>
      <span class="dim" v-if="store.projectId">项目 #{{ store.projectId }}</span>
      <span class="dim warn" v-else>请先在基础信息配置中选择项目</span>
    </div>

    <div class="card" v-if="!store.projectId"><p class="empty">未选择评估项目。</p></div>

    <template v-else>
      <div class="tabs">
        <div class="tab" :class="{ on: surveyTab === 'intro' }" @click="surveyTab = 'intro'">调研说明</div>
        <div class="tab" :class="{ on: surveyTab === 'survey' }" @click="surveyTab = 'survey'">调研问卷</div>
        <div class="tab" :class="{ on: surveyTab === 'asset' }" @click="surveyTab = 'asset'">数据资产调研</div>
        <div class="tab" :class="{ on: surveyTab === 'interview' }" @click="surveyTab = 'interview'">访谈评估</div>
        <button class="mini" @click="importQuestionBank">📚 导入题库包</button>
        <button class="mini" style="margin-left:auto" @click="exportAllWorksheet">📤 导出判定填写表（四大项）</button>
        <button class="mini" @click="importWorksheet">📥 导入判定结果</button>
        <button class="mini" @click="exportEnterpriseOutline">📋 企业层面访谈提纲</button>
        <button class="mini" @click="exportSystemChecklist">🖥️ 系统层面核查清单</button>
        <button class="mini" @click="exportWorksheet">📄 导出评估底稿(CSV)</button>
      </div>

      <div class="card" v-if="surveyTab === 'intro'">
        <h3>调研说明</h3>
        <p>1. <b>调研问卷</b>：录入业务系统、数据分类分级、处理活动、防护措施与安全事件五类调研数据（报告第 3 章数据源）。</p>
        <p>2. <b>数据资产调研</b>：结构化/非结构化资产台账、业务映射、资产赋值、处理场景、数据流向与安全措施（GB/T 45577 第 3 章资产识别，支持 CSV 导出）。</p>
        <p>3. <b>访谈评估</b>：169 项题库逐项判定并挂接佐证材料（AES-256 加密存储），结果可一键生成风险识别记录。</p>
        <p>4. 数据流图画布入口在本页右上角「编辑数据流图」（布局持久化后报告 3.4 节呈现）。</p>
      </div>

      <div class="card" v-if="surveyTab === 'survey'">
        <h3>调研问卷</h3>
        <div class="cats" style="margin-bottom:12px">
          <span v-for="(v, k) in SURVEY_KINDS" :key="k" class="cat" :class="{ on: surveyKind === k }" @click="surveyKind = k">{{ v.name }}</span>
        </div>
        <div class="row" style="margin-bottom:10px">
          <button class="ghost" @click="downloadSurveyTemplate">📥 下载空白模板</button>
          <button class="ghost" @click="importSurveyKind">📥 导入 CSV</button>
          <button class="ghost" @click="exportSurveyKind">📤 导出数据</button>
          <span class="dim small">线下批量填写后导入；导入逐行校验，失败行明细提示</span>
        </div>
        <GenericTable :kind="surveyKind" :cols="surveyCols" source="survey" :row-key="'name'" />
      </div>

      <div class="card" v-if="surveyTab === 'asset'">
        <h3>数据资产调研</h3>
        <div class="row" style="margin-bottom:12px">
          <div class="cats" style="flex:1">
            <span v-for="(v, k) in ASSET_KINDS" :key="k" class="cat" :class="{ on: assetKind === k }" @click="assetKind = k">{{ v.name }}</span>
          </div>
          <button class="mini" @click="downloadAssetTemplate">📥 空白模板</button>
          <button class="mini" @click="importAssetKind">📥 导入 CSV</button>
          <button class="mini" @click="exportAssetKindData">📤 导出本类</button>
          <button class="mini" @click="exportAssetCsv">📤 导出全部清单</button>
        </div>
        <GenericTable :kind="assetKind" :cols="assetCols" source="asset" :row-key="'name'" />
      </div>

      <div class="card" v-show="surveyTab === 'interview'">
        <h3>评估大项</h3>
        <div class="cats">
          <span v-for="c in catList" :key="c" class="cat" :class="{ on: c === curCat }" @click="curCat = c">{{ c }}</span>
          <button class="primary" style="margin-left:16px;padding:6px 18px" @click="saveCurrentCategory">💾 保存当前大项</button>
        </div>
        <div class="row" style="margin-top:8px">
          <span class="dim">层面筛选：</span>
          <select v-model="levelFilter" style="max-width:220px">
            <option value="">全部层面</option>
            <option value="企业层面">企业层面（找管理层/归口部门访谈）</option>
            <option value="系统层面">系统层面（找系统管理员/DBA 核查）</option>
          </select>
          <span class="dim">当前显示 {{ displayRows.length }} 条（筛选叠加于大项）</span>
        </div>
      </div>

      <div class="card" v-show="surveyTab === 'interview'">
        <table>
          <thead><tr>
            <th style="width:110px">题号</th><th>评估内容</th>
            <th style="width:90px">层面</th>
            <th style="width:130px">判定</th><th style="width:100px">佐证材料</th>
            <th style="width:170px">备注</th>
          </tr></thead>
          <tbody>
            <tr v-for="row in displayRows" :key="row.draftKey">
              <td class="mono">{{ row.code }}</td>
              <td>{{ row.question }}</td>
              <td><span class="dim" :style="row.item.level === '系统层面' ? 'color:#0e7490' : 'color:#92400e'">{{ row.item.level || "—" }}</span></td>
              <td>
                <select v-model="ensureDraft(row.draftKey).result" @change="autoSave(row)">
                  <option value="">— 待填 —</option>
                  <option v-for="o in RESULT_OPTIONS" :key="o" :value="o">{{ o }}</option>
                </select>
              </td>
              <td class="evidence-cell">
                <template v-if="hasResult(row)">
                  <button class="ev-btn" @click="uploadEvidence(row)" title="上传佐证材料">📎</button>
                  <span v-if="evidenceCount(row)" class="ev-count">{{ evidenceCount(row) }}件</span>
                </template>
                <span v-else class="dim small">⏳</span>
              </td>
              <td><input v-model="ensureDraft(row.draftKey).notes" placeholder="备注（可选）" /></td>
            </tr>
          </tbody>
        </table>
        <div class="row">
          <button class="primary" @click="saveAllNotes">保存全部备注</button>
          <span class="dim" style="align-self:center">💡 选定判定后自动保存 → 📎 激活</span>
        </div>
      </div>
    </template>

    <p v-if="msg" class="ok">{{ msg }}</p>
    <p v-if="err" class="err">{{ err }}</p>
  </div>
</template>
