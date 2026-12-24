<script setup>
// Classification.vue —— 数据分类分级（评估主流程第 2 步，评估前置）：
// 选模板 → 录入数据项智能推荐定级（引擎 + NLP 语义补盲区）→ 草稿确认 → 一致性校验。
// 定位（用户确认）：分类分级在风险评估**之前**完成——评估对象的数据级别决定危害判定。

import { ref, computed, watch } from "vue";
import { store, api } from "../api.js";

const templates = ref([]);
const tpl = ref("");
const drafts = ref([]);
const dataName = ref("");
const dataCategory = ref("");
const rec = ref(null);
const consistency = ref(null);
const busy = ref(false);
const err = ref("");
const msg = ref("");

async function loadAll() {
  if (!store.projectId) { drafts.value = []; return; }
  err.value = "";
  try {
    if (!templates.value.length) templates.value = await api.listClassificationTemplates() || [];
    drafts.value = await api.listClassificationDrafts(store.projectId) || [];
  } catch (e) {
    err.value = e.message;
  }
}
watch(store, () => loadAll(), { immediate: true });

async function addDraft() {
  err.value = msg.value = rec.value = null;
  if (!dataName.value.trim()) { err.value = "请填写数据名称"; return; }
  busy.value = true;
  try {
    rec.value = await api.saveClassificationDraftRec(store.projectId, tpl.value || (templates.value[0] || {}).id, dataName.value.trim(), dataCategory.value.trim());
    msg.value = `「${dataName.value.trim()}」智能推荐级别：${rec.value.level}（${rec.value.confidence} 置信，${rec.value.reason}）——草稿已落库，请确认`;
    dataName.value = dataCategory.value = "";
    await loadAll();
  } catch (e) {
    err.value = e.message;
  } finally {
    busy.value = false;
  }
}

async function confirmDraft(id) {
  err.value = msg.value = "";
  try {
    await api.confirmClassification(store.projectId, id);
    msg.value = `草稿 #${id} 已确认（正式纳入分类分级台账）`;
    await loadAll();
  } catch (e) {
    err.value = e.message;
  }
}

async function deleteDraft(id) {
  try {
    await api.deleteClassificationDraft(store.projectId, id);
    await loadAll();
  } catch (e) {
    err.value = e.message;
  }
}

async function runConsistency() {
  err.value = msg.value = consistency.value = null;
  try {
    consistency.value = await api.classificationConsistencyCheck(store.projectId);
    msg.value = "一致性校验完成";
  } catch (e) {
    err.value = e.message;
  }
}

const confirmedCount = computed(() => drafts.value.filter(d => d.status === "confirmed").length);
</script>

<template>
  <div>
    <div class="page-head">
      <h1>数据分类分级</h1>
      <span class="dim">评估前置 · 数据级别决定风险危害判定</span>
    </div>

    <div class="card">
      <h3>① 选择分级模板</h3>
      <div class="grid">
        <select v-model="tpl">
          <option value="">— 选择标准模板 —</option>
          <option v-for="t in templates" :key="t.id" :value="t.id">{{ t.name }}（{{ (t.data_levels || []).join("/") }}，{{ (t.match_rules || []).length }} 条规则）</option>
        </select>
      </div>
    </div>

    <div class="card">
      <h3>② 录入数据项 · 智能推荐定级</h3>
      <p class="dim">填写数据名称后自动推荐级别（敏感样本检出 &gt; 字段名关键词 &gt; RoBERTa 语义匹配 &gt; 默认档），落草稿待确认。</p>
      <div class="grid">
        <input v-model="dataName" placeholder="数据名称 *（如：客户信息表 / 运营分析库）" />
        <input v-model="dataCategory" placeholder="数据类别（可选，如：个人信息 / 业务数据）" />
      </div>
      <div class="row"><button class="primary" :disabled="busy || !tpl" @click="addDraft">{{ busy ? "推荐中…" : "🧠 智能推荐定级并落草稿" }}</button></div>
      <p v-if="rec" class="ok">推荐结果：{{ rec.level }}（置信度 {{ rec.confidence }}）· {{ rec.reason }}</p>
    </div>

    <div class="card">
      <h3>③ 分类分级台账（草稿 {{ drafts.length - confirmedCount }} 待确认 / 已确认 {{ confirmedCount }}）</h3>
      <table v-if="drafts.length">
        <thead><tr><th>ID</th><th>数据名称</th><th>类别</th><th>级别</th><th>推荐依据</th><th>状态</th><th>操作</th></tr></thead>
        <tbody>
          <tr v-for="d in drafts" :key="d.id">
            <td class="mono">{{ d.id }}</td>
            <td>{{ d.data_name }}</td>
            <td class="dim">{{ d.data_category || "—" }}</td>
            <td><b>{{ d.data_level }}</b></td>
            <td class="dim small">{{ d.recommend_reason }}（{{ d.recommend_confidence }}）</td>
            <td>
              <span class="badge" :class="d.status === 'confirmed' ? 'b-pass' : 'b-partial'">
                {{ d.status === "confirmed" ? "已确认" : "待确认" }}
              </span>
            </td>
            <td>
              <a v-if="d.status === 'pending_review'" class="ok-link" @click="confirmDraft(d.id)">确认</a>
              <a v-if="d.status === 'pending_review'" class="danger" style="margin-left:6px" @click="deleteDraft(d.id)">删除</a>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">暂无数据项。请选择模板后录入。</p>
    </div>

    <div class="card">
      <h3>④ 一致性校验（访谈结论 ↔ 分类分级台账）</h3>
      <p class="dim">访谈声称"已建立分类分级制度"但台账无已确认记录、或已确认级别与访谈判定矛盾时输出发现（挂题号溯源）。</p>
      <div class="row"><button :disabled="!store.projectId" @click="runConsistency">🔍 运行一致性校验</button></div>
      <table v-if="consistency && consistency.length">
        <thead><tr><th>发现</th><th>关联题号</th></tr></thead>
        <tbody><tr v-for="(f, i) in consistency" :key="i">
          <td class="small">{{ f.detail || f.description || JSON.stringify(f) }}</td>
          <td class="mono">{{ f.item_code || "—" }}</td>
        </tr></tbody>
      </table>
      <p v-else-if="consistency" class="ok">无不一致发现。</p>
    </div>

    <p v-if="msg" class="ok">{{ msg }}</p>
    <p v-if="err" class="err">{{ err }}</p>
  </div>
</template>
