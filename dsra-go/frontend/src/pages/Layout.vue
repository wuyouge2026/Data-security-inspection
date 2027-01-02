<script setup>
import { ref, computed, watch } from "vue";
import { store, api } from "../api.js";
import Dashboard from "./Dashboard.vue";
import BasicInfo from "./BasicInfo.vue";
import Interview from "./Interview.vue";
import Risk from "./Risk.vue";
import TechCheck from "./TechCheck.vue";
import LayerB from "./LayerB.vue";
import F3Page from "./F3.vue";
import EvidenceImport from "./EvidenceImport.vue";
import Audit from "./Audit.vue";
import System from "./System.vue";
import ReportGen from "./ReportGen.vue";
import FlowDiagram from "./FlowDiagram.vue";
import PrivacyGraph from "./PrivacyGraph.vue";
import AiEnhance from "./AiEnhance.vue";
import Classification from "./Classification.vue";

// 导航结构对齐 Python main_window.py（十项主流程 + 管理区 + 隐藏入口）
const pages = {
  dashboard:     { name: "仪表盘", comp: Dashboard },
  basicinfo:     { name: "基础信息配置", comp: BasicInfo },
  classification:{ name: "数据分类分级", comp: Classification },
  interview:     { name: "调研访谈", comp: Interview },
  risk:          { name: "风险识别", comp: Risk, tab: "identify" },
  risk_analysis: { name: "风险分析", comp: Risk, tab: "analyze" },
  risk_disposal: { name: "风险处置", comp: Risk, tab: "disposal" },
  evidence:      { name: "证据导入", comp: EvidenceImport },
  f3:            { name: "漏洞库", comp: F3Page, adminOnly: true },
  techcheck:     { name: "技术核查", comp: TechCheck, adminOnly: true },
  report:        { name: "报告生成", comp: ReportGen },
  // 管理区（Python 对应系统菜单：日志审计/系统配置/备份恢复）
  audit:         { name: "审计日志", comp: Audit, adminOnly: true },
  system:        { name: "系统管理", comp: System, adminOnly: true },
  layerb:        { name: "主动核查（层次B）", comp: LayerB, adminOnly: true },
  privgraph:     { name: "权限图谱", comp: PrivacyGraph, adminOnly: true },
  ai:            { name: "AI 增强", comp: AiEnhance, adminOnly: true },
  // 隐藏入口：数据流图画布经调研访谈页按钮进入（Python data_flow_editor 口径）
  flowdiagram:   { name: "数据流图画布", comp: FlowDiagram, hidden: true },
};

// 导航分组（功能审计建议：主流程/深度核查/情报与素材/管理与 AI——纯 UI 分组不改功能）
const navGroups = [
  { title: "评估主流程", keys: ["dashboard", "basicinfo", "classification", "interview", "risk", "risk_analysis", "risk_disposal", "report"] },
  { title: "深度核查", keys: ["techcheck", "layerb", "evidence", "privgraph"] },
  { title: "情报与素材", keys: ["f3", "flowdiagram"] },
  { title: "管理与 AI", keys: ["audit", "system", "ai"] },
];

// 全局页面路由（空态引导可跨页跳转）
const page = computed({
  get: () => store.page,
  set: (v) => {
    const def = pages[v];
    if (def && def.tab) store.riskTab = def.tab;
    store.page = v;
  },
});

const showPwd = ref(false);
const showAbout = ref(false);
const appVersion = ref("");
async function openAbout() {
  try { appVersion.value = await api.version(); } catch (e) { appVersion.value = ""; }
  showAbout.value = true;
}
const pwdOld = ref("");
const pwdNew = ref("");
const pwdNew2 = ref("");
const pwdMsg = ref("");

// 全局错误浮层（页面组件渲染/调用异常可视化，便于诊断）
const globalError = ref("");

function reportError(err) {
  globalError.value = err?.message || String(err);
  setTimeout(() => {
    if (globalError.value === (err?.message || String(err))) globalError.value = "";
  }, 8000);
}

import { onErrorCaptured } from "vue";
onErrorCaptured((err) => {
  reportError(err);
  return false; // 阻止向上传播（全局浮层已呈现）
});

// ---- ③ 闲置自动锁屏（整改 O13 对齐：15 分钟无输入回登录页）----
const IDLE_TIMEOUT_MINUTES = 15;
const idleMsg = ref("");
let idleTimer = null;
function resetIdleTimer() {
  if (idleTimer) clearTimeout(idleTimer);
  if (!store.user) return;
  idleTimer = setTimeout(async () => {
    idleMsg.value = `已闲置超过 ${IDLE_TIMEOUT_MINUTES} 分钟，请重新登录`;
    try { await api.logout(); } catch (e) { /* 后端会话失效即可，前端必须回登录页 */ }
    store.user = null; // 回登录页
  }, IDLE_TIMEOUT_MINUTES * 60 * 1000);
}
["mousemove", "keydown", "click", "wheel"].forEach((ev) =>
  window.addEventListener(ev, () => { if (store.user) resetIdleTimer(); }, { passive: true }));
if (store.user) resetIdleTimer();
watch(() => store.user, (u) => { if (u) { idleMsg.value = ""; resetIdleTimer(); } else if (idleTimer) clearTimeout(idleTimer); });

// ---- ⑤ 流程步骤徽章（评估流程 · 第 N 步，非流程页不显示）----
// 流程步骤徽章（用户确认：分类分级在风险评估之前完成 = 第 2 步）
const FLOW_MODULES = ["基础信息配置", "数据分类分级", "调研访谈", "风险识别", "风险分析", "风险处置", "报告生成"];
const stepChip = computed(() => {
  const def = pages[page.value];
  if (!def) return null;
  const idx = FLOW_MODULES.indexOf(def.name);
  return idx >= 0 ? { step: idx + 1, name: def.name } : null;
});

async function loadProjects() {
  try {
    store.projects = await api.listProjects();
    if (!store.projectId && store.projects.length > 0) {
      store.projectId = store.projects[0].id;
    }
  } catch (e) {
    reportError(e);
  }
}
loadProjects();

const currentProjectName = computed(() => {
  const p = store.projects.find((x) => x.id === store.projectId);
  return p ? p.name : "未选择项目";
});

function pickProject(id) {
  store.projectId = Number(id) || null;
}

function goCreate() {
  store.page = "basicinfo";
}

async function openPwd() {
  showPwd.value = true;
  pwdMsg.value = "";
}
async function submitPwd() {
  pwdMsg.value = "";
  if (pwdNew.value !== pwdNew2.value) {
    pwdMsg.value = "两次输入的新密码不一致";
    return;
  }
  try {
    await api.changePassword(pwdOld.value, pwdNew.value);
    pwdMsg.value = "修改成功，下次登录请使用新密码";
    pwdOld.value = pwdNew.value = pwdNew2.value = "";
    // 强制改密流程：成功后解除业务拦截
    if (store.forceChangePassword) {
      store.forceChangePassword = false;
      store.user = store.user ? { ...store.user, must_change_password: false } : store.user;
    }
  } catch (e) {
    pwdMsg.value = e.message;
  }
}
async function logout() {
  try { await api.logout(); } catch (e) { /* 忽略：后端已尽力失效会话 */ }
  store.user = null;
  store.forceChangePassword = false;
}
const pwdDialogOpen = computed(() => showPwd.value || store.forceChangePassword);
</script>

<template>
  <div class="shell">
    <aside>
      <div class="brand">数据安全风险评估软件<span class="sub">DSRA-Go · GB/T 45577-2025</span></div>
      <nav>
        <template v-for="g in navGroups" :key="g.title">
          <div class="nav-group-title">{{ g.title }}</div>
          <template v-for="key in g.keys" :key="key">
            <div
              v-if="pages[key] && !pages[key].hidden && (!pages[key].adminOnly || store.user.role === 'admin')"
              class="nav-item" :class="{ active: page === key }"
              @click="page = key"
            >{{ pages[key].name }}</div>
          </template>
        </template>
      </nav>
      <div class="user-area">
        <div class="uname">{{ store.user.username }}（{{ store.user.role === "admin" ? "管理员" : "评估员" }}）</div>
        <div class="ulinks">
          <a @click="openPwd">修改密码</a>
          <a @click="openAbout">关于</a>
          <a @click="logout">退出登录</a>
        </div>
      </div>
    </aside>

    <div class="main-col">
      <!-- 全局项目选择器 -->
      <div class="topbar">
        <span class="tl">当前评估项目：</span>
        <select class="proj-select" :value="store.projectId || ''" @change="pickProject($event.target.value)">
          <option value="" disabled>— 请选择项目 —</option>
          <option v-for="p in store.projects" :key="p.id" :value="p.id">{{ p.name }}</option>
        </select>
        <button class="mini" @click="goCreate">＋ 新建项目</button>
        <span v-if="stepChip" class="step-chip">评估流程 · 第 {{ stepChip.step }} 步 · {{ stepChip.name }}</span>
        <span v-if="store.projects.length === 0" class="hint-line">尚无项目：创建后各功能模块即可使用</span>
        <span v-if="idleMsg" class="hint-line">{{ idleMsg }}</span>
      </div>

      <main class="content">
        <component :is="pages[page].comp" />
      </main>
    </div>

    <div v-if="showAbout" class="modal-mask" @click.self="showAbout = false">
      <div class="modal">
        <h3>关于本软件</h3>
        <p style="line-height:1.9;color:#4E4E4E;font-size:13px">
          <b>单机版数据安全风险评估软件</b>（{{ appVersion || "DSRA-Go" }}）<br/>
          依据 GB/T 45577-2025《数据安全技术 数据安全风险评估方法》开发，<br/>
          为企业、第三方机构、监管部门提供轻量化数据安全风险评估解决方案。<br/>
          运行环境：Windows 10/11（64 位）· 数据存储：SQLite（WAL）· 证据加密：AES-256-CBC<br/>
          默认口令为公开值，正式使用前必须修改。
        </p>
        <div class="row"><button class="primary" @click="showAbout = false">关闭</button></div>
      </div>
    </div>

    <div v-if="globalError" class="err-float" @click="globalError = ''">{{ globalError }}（点击关闭）</div>

    <!-- 改密弹窗：强制改密（forceChangePassword）时不可关闭，普通入口可取消 -->
    <div v-if="pwdDialogOpen" class="modal-mask" @click.self="() => { if (!store.forceChangePassword) showPwd = false; }">
      <div class="modal">
        <h3>{{ store.forceChangePassword ? "首次登录 · 必须修改初始密码" : "修改密码" }}</h3>
        <p v-if="store.forceChangePassword" class="msg warn">
          当前账户使用初始口令，修改密码前无法执行任何评估业务操作。
        </p>
        <label>原密码</label>
        <input v-model="pwdOld" type="password" />
        <label>新密码（≥8 位，含大小写字母/数字/特殊字符；不超过 72 字节）</label>
        <input v-model="pwdNew" type="password" maxlength="72" />
        <label>确认新密码</label>
        <input v-model="pwdNew2" type="password" maxlength="72" />
        <p v-if="pwdMsg" class="msg">{{ pwdMsg }}</p>
        <div class="row">
          <button v-if="!store.forceChangePassword" class="ghost" @click="showPwd = false">取消</button>
          <button class="primary" @click="submitPwd">提交</button>
        </div>
      </div>
    </div>
  </div>
</template>

<style scoped>
.shell { display: flex; min-height: 100vh; }
aside {
  width: 220px; background: var(--sidebar-bg, #ffffff); border-right: 1px solid var(--sidebar-border, #E0E0E1);
  display: flex; flex-direction: column;
}
.brand {
  color: var(--primary, #0032B4); font-weight: 700; padding: 22px 20px;
  letter-spacing: 1px; font-size: 15px;
}
.brand .sub { display: block; color: var(--sidebar-muted, #ADADAD); font-size: 11px; letter-spacing: 0; margin-top: 4px; font-weight: 400; }
nav { flex: 1; }
.nav-group-title {
  padding: 10px 20px 2px; color: #94a3b8; font-size: 11px; letter-spacing: 1px;
  border-top: 1px solid rgba(0,0,0,.06); margin-top: 4px;
}
.nav-group-title:first-child { border-top: none; margin-top: 0; }
.nav-item {
  padding: 12px 20px; color: var(--sidebar-text, #4E4E4E); cursor: pointer; font-size: 14px;
  border-left: 3px solid transparent;
}
.nav-item:hover { color: var(--text-primary, #1D1D1D); background: var(--sidebar-hover, #F2F4F8); }
.nav-item.active {
  color: var(--primary, #0032B4); border-left-color: var(--primary, #0032B4);
  background: var(--primary-lighter, #EFF3FF); font-weight: 600;
}
.user-area { padding: 16px 20px; border-top: 1px solid var(--sidebar-border, #E0E0E1); }
.uname { color: var(--sidebar-text, #4E4E4E); font-size: 13px; margin-bottom: 8px; }
.ulinks a { color: var(--sidebar-muted, #ADADAD); font-size: 12px; cursor: pointer; margin-right: 12px; }
.ulinks a:hover { color: var(--primary, #0032B4); }
.main-col { flex: 1; display: flex; flex-direction: column; min-width: 0; }
.topbar {
  background: var(--card, #ffffff); border-bottom: 1px solid var(--border, #E0E0E1); padding: 10px 32px;
  display: flex; align-items: center; gap: 12px;
}
.tl { color: var(--sidebar-text, #4E4E4E); font-size: 13px; }
.step-chip {
  margin-left: auto; padding: 3px 14px; border-radius: 20px; font-size: 12px; font-weight: 600;
  color: var(--primary, #0032B4); background: var(--primary-lighter, #EFF3FF); border: 1px solid var(--primary-light, #D9E2F7);
}
.proj-select { min-width: 280px; }
.mini {
  padding: 4px 10px; font-size: 12px; min-height: 26px;
  background: var(--primary-lighter, #EFF3FF); color: var(--primary, #0032B4);
  border: 1px solid var(--primary-light, #D9E2F7);
}
.hint-line { color: var(--warning, #D97706); font-size: 12px; }
.content { flex: 1; padding: 24px 32px; overflow-y: auto; }
.err-float {
  position: fixed; bottom: 16px; left: 50%; transform: translateX(-50%);
  background: var(--danger-light, #FEF2F2); color: var(--danger, #DC2626);
  border: 1px solid var(--risk-critical-border, #FCA5A5);
  padding: 10px 18px; border-radius: 8px; font-size: 13px; z-index: 100;
  max-width: 70vw; cursor: pointer;
}
.modal-mask {
  position: fixed; inset: 0; background: rgba(29, 29, 29, 0.35);
  display: flex; align-items: center; justify-content: center;
}
.modal {
  width: 380px; background: var(--card, #ffffff); border: 1px solid var(--border, #E0E0E1);
  border-radius: var(--radius-xl, 12px); padding: 24px;
}
.modal h3 { color: var(--text-primary, #1D1D1D); margin-bottom: 8px; }
.modal label { color: var(--sidebar-text, #4E4E4E); font-size: 12px; margin: 10px 0 4px; display: block; }
.modal input {
  width: 100%; background: #ffffff; border: 1px solid var(--border-strong, #C9CDD1); color: var(--text-primary, #1D1D1D);
  padding: 9px 10px; border-radius: var(--radius-md, 6px);
}
.msg { color: var(--primary, #0032B4); font-size: 12px; margin-top: 8px; }
.row { display: flex; gap: 10px; justify-content: flex-end; margin-top: 16px; }
.row button { padding: 8px 18px; border-radius: var(--radius-md, 6px); border: none; cursor: pointer; }
.primary { background: var(--primary, #0032B4); color: #ffffff; font-weight: 600; }
.ghost { background: var(--light, #F2F4F8); color: var(--sidebar-text, #4E4E4E); }
</style>
