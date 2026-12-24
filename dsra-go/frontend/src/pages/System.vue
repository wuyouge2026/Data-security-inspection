<script setup>
import { ref } from "vue";
import { store, api } from "../api.js";

const msg = ref("");
const err = ref("");

// 备份
const backupBusy = ref(false);
async function doBackup() {
  err.value = msg.value = "";
  try {
    const date = new Date().toISOString().slice(0, 10).replace(/-/g, "");
    const path = await api.saveFileDialog(`dsra_backup_${date}.dbbak`);
    if (!path) return;
    backupBusy.value = true;
    await api.backupDatabase(path);
    msg.value = `备份完成：${path}`;
  } catch (e) {
    err.value = e.message;
  } finally {
    backupBusy.value = false;
  }
}

// 恢复 / 旧库导入
const restoreBusy = ref(false);
const restoreInfo = ref(null);
async function doRestore() {
  err.value = msg.value = restoreInfo.value = null;
  try {
    const path = await api.openFileDialog();
    if (!path) return;
    const v = await api.validateRestoreFile(path);
    if (!v.valid) { err.value = "文件校验未通过"; return; }
    if (!confirm(`确认用该文件覆盖当前数据库？\n项目 ${v.projects} · 用户 ${v.users} · 题项 ${v.interview_items}\n当前数据库将自动备份。`)) return;
    restoreBusy.value = true;
    const out = await api.restoreDatabase(path);
    restoreInfo.value = out;
    msg.value = `恢复成功（项目 ${out.projects}、用户 ${out.users}）。恢复前备份：${out.current_backup}。建议重启应用。`;
    store.projects = await api.listProjects();
  } catch (e) {
    err.value = e.message;
  } finally {
    restoreBusy.value = false;
  }
}

// 审计 CSV 导出
async function exportCSV() {
  err.value = msg.value = "";
  try {
    const path = await api.saveFileDialog("audit_export.csv");
    if (!path) return;
    await api.exportAuditCSV(path);
    msg.value = `审计日志已导出：${path}`;
  } catch (e) {
    err.value = e.message;
  }
}

// 阈值与保留天数
const high = ref(15);
const medium = ref(6);
const retention = ref(365);
async function loadCfg() {
  const t = await api.getThresholds();
  high.value = t.high; medium.value = t.medium;
  retention.value = await api.getRetentionDays();
}
api.getThresholds().then((t) => { high.value = t.high; medium.value = t.medium; });
api.getRetentionDays().then((d) => (retention.value = d));

async function saveThresholds() {
  err.value = msg.value = "";
  try {
    await api.setThresholds(Number(high.value), Number(medium.value));
    msg.value = "风险等级阈值已保存（自动判定草稿与报告将按新阈值口径展示量化分）";
  } catch (e) {
    err.value = e.message;
  }
}
async function saveRetention() {
  err.value = msg.value = "";
  try {
    await api.setRetentionDays(Number(retention.value));
    msg.value = `日志保留天数已更新为 ${retention.value} 天`;
  } catch (e) {
    err.value = e.message;
  }
}

// 孤立证据清理
const cleanDays = ref(7);
const cleanResult = ref(null);
async function cleanup() {
  err.value = msg.value = "";
  try {
    cleanResult.value = await api.cleanupOrphans(Number(cleanDays.value));
    msg.value = `清理完成：删除 ${cleanResult.value.removed} 个孤立文件，保留 ${cleanResult.value.kept} 个在库文件`;
  } catch (e) {
    err.value = e.message;
  }
}

// 重启提示
function restart() { window.location.reload(); }

// ---- 调度任务管理（P3）----
const jobs = ref([]);
const jobName = ref("");
const jobKind = ref("recompute");
const jobTarget = ref("");
const jobInterval = ref(168);

async function loadJobs() {
  if (!store.projectId) { jobs.value = []; return; }
  try { jobs.value = await api.listScheduledJobs(store.projectId) || []; } catch (e) { jobs.value = []; }
}
watch(() => store.projectId, () => loadJobs(), { immediate: true });

async function createJob() {
  err.value = msg.value = "";
  if (!jobName.value.trim()) { err.value = "请填写任务名称"; return; }
  try {
    await api.createScheduledJob(store.projectId, jobName.value.trim(), jobKind.value, jobTarget.value || "", jobInterval.value);
    msg.value = `调度任务「${jobName.value.trim()}」已创建（默认 ${jobInterval.value || 168} 小时周期）`;
    jobName.value = jobTarget.value = "";
    loadJobs();
  } catch (e) { err.value = e.message; }
}

async function toggleJob(j) {
  try { await api.setScheduledJobEnabled(j.id, !j.enabled); loadJobs(); } catch (e) { err.value = e.message; }
}

async function removeJob(id) {
  try { await api.deleteScheduledJob(id); loadJobs(); } catch (e) { err.value = e.message; }
}

// ---- 规则包工程化（P3）----
const kpPriv = ref("");
const kpPub = ref("");
const pkName = ref("");
const pkVersion = ref("");
const pkFiles = ref("");
const pkOut = ref("");
const packResult = ref("");

async function genKeypair() {
  err.value = msg.value = "";
  if (!kpPriv.value || !kpPub.value) { err.value = "请填写私钥/公钥输出路径"; return; }
  try {
    const r = await api.rulePackGenerateKeypair(kpPriv.value, kpPub.value);
    packResult.value = JSON.stringify(r, null, 2);
    msg.value = "密钥对已生成";
  } catch (e) { err.value = e.message; }
}

async function buildPack() {
  err.value = msg.value = packResult.value = "";
  if (!pkName.value || !pkVersion.value || !pkFiles.value || !pkOut.value) {
    err.value = "包名/版本/规则文件/输出路径为必填"; return;
  }
  try {
    const files = pkFiles.value.split(/[，,]/).map(x => x.trim()).filter(Boolean);
    const r = await api.rulePackBuild(pkName.value, pkVersion.value, files, pkOut.value, kpPriv.value, kpPub.value, true);
    packResult.value = JSON.stringify(r, null, 2);
    msg.value = `规则包已生成：${pkOut.value}`;
  } catch (e) { err.value = e.message; }
}

async function verifyPack() {
  err.value = msg.value = packResult.value = "";
  if (!pkOut.value) { err.value = "请填写 zip 路径"; return; }
  try {
    const r = await api.rulePackVerify(pkOut.value, kpPriv.value);
    packResult.value = JSON.stringify(r, null, 2);
    msg.value = r.ok === false ? "校验发现不一致（见结果）" : "校验通过";
  } catch (e) { err.value = e.message; }
}

async function installPack() {
  err.value = msg.value = packResult.value = "";
  if (!pkOut.value) { err.value = "请填写 zip 路径"; return; }
  try {
    const r = await api.rulePackInstall(pkOut.value);
    packResult.value = JSON.stringify(r, null, 2);
    msg.value = "规则包已安装到 rules/ 目录（重启后生效）";
  } catch (e) { err.value = e.message; }
}

async function rollbackPack() {
  err.value = msg.value = packResult.value = "";
  try {
    const r = await api.rulePackRollback();
    packResult.value = JSON.stringify(r, null, 2);
    msg.value = "已回滚到上一版本";
  } catch (e) { err.value = e.message; }
}

async function packStatus() {
  err.value = msg.value = packResult.value = "";
  try {
    packResult.value = JSON.stringify(await api.rulePackStatus(), null, 2);
  } catch (e) { err.value = e.message; }
}
</script>

<template>
  <div>
    <div class="page-head"><h1>系统管理</h1><span class="dim">仅管理员可见</span></div>

    <div class="card">
      <h3>数据库备份</h3>
      <p class="dim">备份前自动执行 WAL 检查点，确保包含全部已提交数据。</p>
      <button class="primary" :disabled="backupBusy" @click="doBackup">
        {{ backupBusy ? "备份中…" : "选择位置并备份（.dbbak）" }}
      </button>
    </div>

    <div class="card">
      <h3>恢复 / 旧版数据库导入</h3>
      <p class="dim">选择 .dbbak 备份或旧版格式数据库（导入时自动升级 schema）。恢复前自动备份当前数据库；恢复后建议重启应用。</p>
      <button :disabled="restoreBusy" @click="doRestore">{{ restoreBusy ? "恢复中…" : "选择备份/旧库文件并恢复" }}</button>
      <div v-if="restoreInfo" class="outcome">
        <div><span class="k">恢复前自动备份</span>{{ restoreInfo.current_backup }}</div>
        <div><span class="k">项目</span>{{ restoreInfo.projects }}　<span class="k">用户</span>{{ restoreInfo.users }}　<span class="k">题项</span>{{ restoreInfo.interview_items }}</div>
        <button class="primary" @click="restart">重启应用</button>
      </div>
    </div>

    <div class="card">
      <h3>审计日志 CSV 导出</h3>
      <button @click="exportCSV">选择位置并导出</button>
    </div>

    <div class="card">
      <h3>风险等级阈值（乘积法 1–25 分制）</h3>
      <div class="grid">
        <input v-model.number="high" type="number" min="1" max="25" placeholder="高风险阈值" />
        <input v-model.number="medium" type="number" min="1" max="25" placeholder="中风险阈值" />
        <button class="primary" @click="saveThresholds">保存阈值</button>
      </div>
      <p class="dim">当前：高 ≥ {{ high }} 分，中 ≥ {{ medium }} 分（中阈值须小于高阈值，越界自动回退默认 15/6）。</p>
    </div>

    <div class="card">
      <h3>日志保留天数</h3>
      <div class="grid">
        <input v-model.number="retention" type="number" min="30" />
        <button class="primary" @click="saveRetention">保存</button>
      </div>
      <p class="dim">不少于 30 天（默认 365 天）。</p>
    </div>

    <div class="card">
      <h3>孤立证据文件清理</h3>
      <p class="dim">清理证据目录中超过指定天数且未在库中登记的文件（在库文件不受影响）。</p>
      <div class="grid">
        <input v-model.number="cleanDays" type="number" min="1" placeholder="天数" />
        <button @click="cleanup">执行清理</button>
      </div>
      <p v-if="cleanResult" class="ok">已删除 {{ cleanResult.removed }} 个，保留 {{ cleanResult.kept }} 个。</p>
    </div>

    <div class="card">
      <h3>调度任务管理（当前项目）</h3>
      <p class="dim">创建定时任务（如周期性风险重算/扫描），支持启停与删除。</p>
      <div class="grid">
        <input v-model="jobName" placeholder="任务名称 *" />
        <select v-model="jobKind">
          <option value="recompute">风险重算</option>
          <option value="scan">主动扫描</option>
          <option value="report">报告生成</option>
        </select>
        <input v-model="jobTarget" placeholder="目标（扫描 URL / 报告类型）" />
        <input v-model.number="jobInterval" type="number" min="1" placeholder="间隔（小时，默认 168）" />
      </div>
      <div class="row"><button class="primary" @click="createJob">创建任务</button></div>
      <table v-if="jobs.length">
        <thead><tr><th>ID</th><th>名称</th><th>类型</th><th>间隔(h)</th><th>状态</th><th>操作</th></tr></thead>
        <tbody><tr v-for="j in jobs" :key="j.id">
          <td class="mono">{{ j.id }}</td><td>{{ j.name }}</td><td>{{ j.kind }}</td>
          <td class="mono">{{ j.interval_hours }}</td>
          <td><span class="badge" :class="j.enabled ? 'b-pass' : 'b-nf'">{{ j.enabled ? "启用" : "停用" }}</span></td>
          <td>
            <a class="ok-link" @click="toggleJob(j)">{{ j.enabled ? "停用" : "启用" }}</a>
            <a class="danger" style="margin-left:8px" @click="removeJob(j.id)">删除</a>
          </td>
        </tr></tbody>
      </table>
      <p v-else class="empty">当前项目暂无调度任务。</p>
    </div>

    <div class="card">
      <h3>规则包工程化（制包 / 校验 / 安装 / 回滚）</h3>
      <p class="dim">规则集离线分发：①生成签名密钥对 ②将规则 JSON 打包为签名 zip ③校验完整性 ④安装到 rules/ 目录（可回滚）。</p>
      <div class="grid">
        <input v-model="kpPriv" placeholder="私钥输出路径" />
        <input v-model="kpPub" placeholder="公钥输出路径" />
        <button @click="genKeypair">① 生成密钥对</button>
      </div>
      <div class="grid" style="margin-top:6px">
        <input v-model="pkName" placeholder="包名 *" />
        <input v-model="pkVersion" placeholder="版本 *（如 1.0.0）" />
        <input v-model="pkFiles" placeholder="规则文件路径（逗号分隔多个）" />
        <input v-model="pkOut" placeholder="输出 zip 路径" />
      </div>
      <div class="row">
        <button @click="buildPack">② 制包</button>
        <button @click="verifyPack">③ 校验 zip</button>
        <button @click="installPack">④ 安装到 rules/</button>
        <button @click="rollbackPack">⑤ 回滚</button>
        <button @click="packStatus">查询状态</button>
      </div>
      <pre v-if="packResult" class="small" style="background:#f6f8fa;border:1px solid #e2e8f0;border-radius:6px;padding:8px;white-space:pre-wrap">{{ packResult }}</pre>
    </div>

    <p v-if="msg" class="ok">{{ msg }}</p>
    <p v-if="err" class="err">{{ err }}</p>
  </div>
</template>
