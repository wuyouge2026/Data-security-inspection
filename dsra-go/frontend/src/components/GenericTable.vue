<script setup>
// GenericTable.vue —— 通用台账编辑表格（调研问卷五类 / 数据资产七类共用）。
// 对齐 Python data_asset_dialog / interview_widget 的"新增/编辑/删除"台账交互。
import { ref, watch } from "vue";
import { store, api } from "../api.js";

const props = defineProps({
  kind: { type: String, required: true },
  cols: { type: Array, required: true },      // [{key, label, required, options?}]
  source: { type: String, required: true },   // "survey" | "asset"
  rowKey: { type: String, default: "name" },  // 行摘要列
});

const rows = ref([]);
const editing = ref(null); // 当前编辑行（副本）
const isNew = ref(false);
const msg = ref("");
const err = ref("");
const loading = ref(false);

const requiredOk = (r) => props.cols.filter((c) => c.required).every((c) => (r[c.key] || "").trim?.() !== "");

async function load() {
  if (!store.projectId || !props.kind) { rows.value = []; return; }
  loading.value = true;
  err.value = "";
  try {
    if (props.source === "survey") {
      const data = await api.getSurveyData(store.projectId);
      const key = { business_system: "business_systems", data_classification: "data_classification",
        data_activity: "data_activities", security_measure: "security_measures",
        security_incident: "security_incidents" }[props.kind];
      rows.value = data[key] || [];
    } else {
      rows.value = (await api.listAssetRows(store.projectId, props.kind)) || [];
    }
  } catch (e) {
    err.value = e.message;
  } finally {
    loading.value = false;
  }
}
watch(() => [store.projectId, props.kind], load, { immediate: true, deep: false });

function startNew() {
  isNew.value = true;
  editing.value = { id: 0 };
  props.cols.forEach((c) => {
    if (c.options) editing.value[c.key] = c.options[0];
    else editing.value[c.key] = "";
  });
}
function startEdit(row) {
  isNew.value = false;
  editing.value = { ...row };
}
function cancelEdit() { editing.value = null; }

async function save() {
  err.value = msg.value = "";
  for (const c of props.cols) {
    if (c.required && !(editing.value[c.key] || "").trim()) {
      err.value = `${c.label}为必填项`;
      return;
    }
  }
  try {
    const rec = { ...editing.value, project_id: store.projectId };
    if (props.source === "survey") {
      await api.saveSurveyRecord(store.projectId, props.kind, rec);
    } else {
      await api.saveAssetRow(store.projectId, props.kind, rec);
    }
    msg.value = isNew.value ? "已新增" : "已保存";
    editing.value = null;
    load();
  } catch (e) {
    err.value = e.message;
  }
}

async function del(row) {
  try {
    if (props.source === "survey") {
      await api.deleteSurveyRecord(store.projectId, props.kind, row.id);
    } else {
      await api.deleteAssetRow(store.projectId, props.kind, row.id);
    }
    msg.value = "已删除";
    load();
  } catch (e) {
    err.value = e.message;
  }
}
</script>

<template>
  <div>
    <div class="toolbar-row">
      <button class="primary" @click="startNew">＋ 新增</button>
      <span class="dim">共 {{ rows.length }} 条</span>
      <span v-if="msg" class="ok" style="margin-left:12px">{{ msg }}</span>
      <span v-if="err && !editing" class="err" style="margin-left:12px">{{ err }}</span>
    </div>

    <table v-if="rows.length && !editing">
      <thead>
        <tr>
          <th v-for="c in cols" :key="c.key">{{ c.label }}</th>
          <th style="width:130px">操作</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="r in rows" :key="r.id">
          <td v-for="c in cols" :key="c.key">{{ r[c.key] }}</td>
          <td>
            <a @click="startEdit(r)">编辑</a>
            <a class="danger" @click="del(r)">删除</a>
          </td>
        </tr>
      </tbody>
    </table>
    <p v-else-if="!editing" class="empty">{{ loading ? "加载中…" : "暂无记录，点击「新增」开始录入。" }}</p>

    <div v-if="editing" class="edit-form">
      <h3>{{ isNew ? "新增" : "编辑" }}记录</h3>
      <div class="grid">
        <div v-for="c in cols" :key="c.key">
          <label class="chk">{{ c.label }}<span v-if="c.required" style="color:#DC2626"> *</span></label>
          <select v-if="c.options" v-model="editing[c.key]">
            <option v-for="o in c.options" :key="o" :value="o">{{ o }}</option>
          </select>
          <input v-else v-model="editing[c.key]" :placeholder="c.label" />
        </div>
      </div>
      <div class="row">
        <button class="ghost" @click="cancelEdit">取消</button>
        <button class="primary" @click="save">保存</button>
      </div>
      <p v-if="err" class="err">{{ err }}</p>
    </div>
  </div>
</template>

<style scoped>
.toolbar-row { display: flex; align-items: center; gap: 12px; margin-bottom: 10px; }
.edit-form { background: var(--subtle, #F7F8FA); border: 1px solid var(--border, #E0E0E1); border-radius: 8px; padding: 14px 18px; }
.edit-form h3 { color: var(--primary, #0032B4); font-size: 14px; margin-bottom: 10px; }
.edit-form .chk { color: var(--text-secondary, #4E4E4E); font-size: 12px; display: block; margin-bottom: 4px; }
.grid { grid-template-columns: 1fr 1fr; }
</style>
