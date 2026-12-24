<script setup>
import { ref, computed, watch } from "vue";
import { store, api } from "../api.js";

const imports = ref([]);
const findings = ref([]);
const curImport = ref(0);
const statusFilter = ref("");
const msg = ref("");
const err = ref("");
const lastImport = ref(null);

function verdictBadge(v) {
  return { pass: "b-pass", partial: "b-partial", fail: "b-fail", not_found: "b-nf", error: "b-err" }[v] || "b-nf";
}
function verdictName(v) {
  return { pass: "符合", partial: "部分符合", fail: "不符合", not_found: "需人工核查", error: "核查异常" }[v] || v;
}
function statusName(s) {
  return { pending: "待复核", confirmed: "已确认", rejected: "已驳回" }[s] || s;
}

async function load() {
  if (!store.projectId) return;
  err.value = msg.value = "";
  imports.value = await api.listEvidenceImports(store.projectId);
  findings.value = await api.listEvidenceFindings(store.projectId, curImport.value, statusFilter.value);
}

async function importBundle() {
  err.value = msg.value = "";
  try {
    const path = await api.openFileDialog();
    if (!path) return;
    lastImport.value = await api.importEvidence(store.projectId, path);
    msg.value = `导入完成：findings ${lastImport.value.findings} 条（草稿，待逐条人工复核），` +
      `资产 ${lastImport.value.assets} 条，跳过 ${lastImport.value.skipped} 条；原始件已加密留存。`;
    load();
  } catch (e) {
    err.value = e.message;
  }
}

async function review(f, status) {
  err.value = msg.value = "";
  try {
    const risk = await api.reviewEvidenceFinding(f.id, status);
    if (status === "confirmed" && risk) {
      msg.value = `已确认并生成风险 #${risk.id}（可在风险识别与分析页查看，溯源 item_code=${f.item_code || "-"}）`;
    } else if (status === "confirmed") {
      msg.value = "已确认：核对无风险，不生成风险项";
    } else {
      msg.value = "已驳回，不作为评估依据";
    }
    load();
  } catch (e) {
    err.value = e.message;
  }
}

async function fillAssets(importID) {
  try {
    const n = await api.importEvidenceAssets(importID);
    msg.value = `资产清单已填充数据资产台账（${n} 条）`;
  } catch (e) {
    err.value = e.message;
  }
}

const pendingCount = computed(() =>
  imports.value.reduce((s, i) => s + i.pending, 0));

watch(store, () => { if (store.projectId) load(); });
if (store.projectId) load();
</script>

<template>
  <div>
    <div class="page-head">
      <h1>证据导入</h1>
      <span class="dim" v-if="store.projectId">项目 #{{ store.projectId }}</span>
      <span class="dim warn" v-else>请先选择项目</span>
    </div>

    <div class="card" v-if="!store.projectId"><p class="empty">未选择评估项目。</p></div>

    <template v-else>
      <div class="card">
        <h3>导入工具箱检测证据（JSON 交换格式）</h3>
        <p class="dim">证据 finding 仅作为风险识别<b>草稿</b>，须逐条人工复核确认后方可进入评估结论；原始证据 JSON 以 AES-256 加密留存。</p>
        <div v-if="pendingCount" class="warn-line">待复核 finding：<b>{{ pendingCount }}</b> 条</div>
        <button class="primary" @click="importBundle">选择证据 JSON 并导入</button>
      </div>

      <div class="card">
        <h3>导入批次</h3>
        <table v-if="imports.length">
          <thead><tr><th>批次</th><th>来源文件</th><th>Schema</th><th>findings</th><th>待复核</th><th>已确认</th><th>已驳回</th><th>资产</th></tr></thead>
          <tbody>
            <tr v-for="i in imports" :key="i.id" :class="{ selrow: curImport === i.id }" @click="curImport = i.id">
              <td class="mono">#{{ i.id }}</td>
              <td class="small">{{ i.source_name }}</td>
              <td class="mono">{{ i.schema_ver }}</td>
              <td>{{ i.findings }}</td><td>{{ i.pending }}</td><td>{{ i.confirmed }}</td><td>{{ i.rejected }}</td>
              <td><a @click.stop="fillAssets(i.id)">填充资产台账</a></td>
            </tr>
          </tbody>
        </table>
        <p v-else class="empty">暂无导入批次。</p>
      </div>

      <div class="card">
        <div class="grid">
          <select v-model="statusFilter" @change="load()">
            <option value="">全部状态</option>
            <option value="pending">待复核</option>
            <option value="confirmed">已确认</option>
            <option value="rejected">已驳回</option>
          </select>
          <span class="dim" style="align-self:center">批次筛选：{{ curImport === 0 ? "全部" : "#" + curImport }}（点击批次行切换）</span>
        </div>
        <table v-if="findings.length">
          <thead><tr><th>ID</th><th>规则</th><th>类别</th><th>题项</th><th>判定</th><th>摘要</th><th>状态</th><th>操作</th></tr></thead>
          <tbody>
            <tr v-for="f in findings" :key="f.id">
              <td class="mono">{{ f.id }}</td>
              <td class="mono">{{ f.rule_id }}</td>
              <td>{{ f.category || "-" }}</td>
              <td class="mono">{{ f.item_code || "需人工挂接" }}</td>
              <td><span class="badge" :class="verdictBadge(f.verdict)">{{ verdictName(f.verdict) }}</span></td>
              <td class="detail">{{ f.summary_text }}</td>
              <td><span class="badge" :class="f.review_status === 'confirmed' ? 'b-pass' : (f.review_status === 'rejected' ? 'b-fail' : 'b-partial')">{{ statusName(f.review_status) }}</span></td>
              <td>
                <template v-if="f.review_status === 'pending'">
                  <a class="ok-link" @click="review(f, 'confirmed')">确认</a>
                  <a class="danger" @click="review(f, 'rejected')">驳回</a>
                </template>
                <span v-if="f.risk_id" class="mono small">→ 风险 #{{ f.risk_id }}</span>
              </td>
            </tr>
          </tbody>
        </table>
        <p v-else class="empty">暂无 finding。</p>
      </div>
    </template>

    <p v-if="msg" class="ok">{{ msg }}</p>
    <p v-if="err" class="err">{{ err }}</p>
  </div>
</template>

<style scoped>
.warn-line { color: #fbbf24; font-size: 13px; margin: 8px 0; }
.selrow { background: #EFF3FF; }
</style>
