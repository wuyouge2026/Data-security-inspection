<script setup>
import { ref, computed } from "vue";
import { store, api } from "../api.js";

const targets = ref("127.0.0.1");
const scopeRef = ref("");
const portsText = ref("");
const running = ref(false);
const progressPct = ref(0);
const progressMsg = ref("");
const doneInfo = ref(null);
const failMsg = ref("");
const taskID = ref("");
const msg = ref("");
const err = ref("");

const engines = ref([]);

// 白名单
const wlRules = ref([]);
const wlForm = ref({ type: "port", pattern: "", note: "" });

async function loadWhitelist() {
  if (!store.projectId) return;
  wlRules.value = await api.listWhitelist(store.projectId);
}
function loadEngines() {
  api.listEngineSpecs("layer_b").then((s) => (engines.value = s || []));
}
loadWhitelist();
loadEngines();

// Wails 事件桥（进度/完成/失败）
if (window.runtime && window.runtime.EventsOn) {
  window.runtime.EventsOn("layerb:progress", (d) => {
    progressPct.value = d.done || 0;
    progressMsg.value = d.message || "";
  });
  window.runtime.EventsOn("layerb:done", (d) => {
    running.value = false;
    progressPct.value = 100;
    doneInfo.value = d;
    msg.value = `扫描完成：发现 ${d.assets?.length || 0} 台主机，finding ${d.findings_count} 条已入库为证据草稿（待人工复核）。耗时 ${d.duration_ms}ms。`;
    loadWhitelist();
  });
  window.runtime.EventsOn("layerb:failed", (d) => {
    running.value = false;
    failMsg.value = `扫描失败：${d.error}`;
  });
}

async function startScan() {
  err.value = msg.value = failMsg.value = "";
  doneInfo.value = null;
  if (!store.projectId) { err.value = "请先选择项目"; return; }
  if (!scopeRef.value.trim()) { err.value = "授权凭证缺失：主动核查必须在书面授权范围内执行"; return; }
  const ports = portsText.value.split(/[,，\s]+/).map(Number).filter((n) => n > 0 && n < 65536);
  running.value = true;
  progressPct.value = 0;
  try {
    taskID.value = await api.startLayerBScan(store.projectId, targets.value, scopeRef.value, ports);
    progressMsg.value = "已入队…";
  } catch (e) {
    running.value = false;
    err.value = e.message;
  }
}
function cancelScan() {
  if (taskID.value) api.cancelLayerBScan(taskID.value);
}

async function addRule() {
  err.value = msg.value = "";
  try {
    await api.addWhitelist(wlForm.value.type, wlForm.value.pattern, wlForm.value.note);
    msg.value = "白名单规则已添加";
    wlForm.value.pattern = wlForm.value.note = "";
    loadWhitelist();
  } catch (e) {
    err.value = e.message;
  }
}
async function delRule(id) {
  await api.deleteWhitelist(id, store.projectId || 0);
  loadWhitelist();
}
</script>

<template>
  <div>
    <div class="page-head">
      <h1>层次 B 主动核查</h1>
      <span class="dim" v-if="store.projectId">项目 #{{ store.projectId }}</span>
      <span class="dim warn" v-else>请先选择项目</span>
    </div>

    <div class="card" v-if="!store.projectId"><p class="empty">未选择评估项目。</p></div>

    <template v-else>
      <div class="card" style="border-color:#f59e0b;background:#fffbeb">
        <h3 style="color:#b45309">授权声明（必填）</h3>
        <p class="dim">主动核查属于侵入性探测，必须在书面授权范围内执行。授权凭证将写入审计日志并与扫描结果关联。</p>
        <input v-model="scopeRef" placeholder="授权范围凭证（如：委托书编号 2026-041 / 现场授权单编号）" />
      </div>

      <div class="card">
        <h3>扫描配置</h3>
        <textarea v-model="targets" rows="2" placeholder="目标（单 IP / IPv4 CIDR，逗号或空格分隔，如 192.168.1.0/24, 10.0.0.5）"></textarea>
        <input v-model="portsText" placeholder="自定义端口（可选，逗号分隔；留空使用常见数据库/Web 端口）" style="margin-top:8px" />
        <div class="row">
          <button class="primary" :disabled="running" @click="startScan">{{ running ? "扫描中…" : "开始扫描" }}</button>
          <button class="ghost" :disabled="!running" @click="cancelScan">取消</button>
          <span v-if="running" class="dim">{{ progressPct }}% {{ progressMsg }}</span>
        </div>
        <div v-if="running" class="bar"><div class="bar-in" :style="{ width: progressPct + '%' }"></div></div>
        <p v-if="failMsg" class="err">{{ failMsg }}</p>
      </div>

      <div class="card" v-if="doneInfo">
        <h3>扫描结果摘要（已入库为证据草稿，请到“证据导入”页逐条复核）</h3>
        <div class="cards">
          <div class="stat"><div class="k">发现主机</div><div class="v">{{ doneInfo.assets?.length || 0 }}</div></div>
          <div class="stat"><div class="k">finding 草稿</div><div class="v">{{ doneInfo.findings_count }}</div></div>
          <div class="stat"><div class="k">白名单抑制</div><div class="v">{{ doneInfo.suppressed }} 主机</div></div>
          <div class="stat"><div class="k">耗时</div><div class="v">{{ doneInfo.duration_ms }}ms</div></div>
        </div>
        <table v-if="doneInfo.assets?.length">
          <thead><tr><th>IP</th><th>开放服务</th></tr></thead>
          <tbody>
            <tr v-for="a in doneInfo.assets" :key="a.ip">
              <td class="mono">{{ a.ip }}</td>
              <td>
                <span v-for="s in a.services" :key="s.port" class="svc">{{ s.type }}:{{ s.port }}　</span>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <div class="card">
        <h3>引擎能力清单（层次 B）</h3>
        <table v-if="engines.length">
          <thead><tr><th>引擎</th><th>版本</th><th>能力</th><th>需授权</th></tr></thead>
          <tbody>
            <tr v-for="s in engines" :key="s.id">
              <td class="mono">{{ s.id }}</td><td class="mono">{{ s.version }}</td>
              <td>{{ s.capabilities?.join("、") }}</td>
              <td>{{ s.requires_auth ? "是" : "否" }}</td>
            </tr>
          </tbody>
        </table>
        <p v-else class="empty">引擎注册表未加载（需重启应用）。</p>
      </div>

      <div class="card">
        <h3>白名单管理（误报抑制，命中自动计数）</h3>
        <table v-if="wlRules.length">
          <thead><tr><th>ID</th><th>类型</th><th>内容</th><th>备注</th><th>命中</th><th></th></tr></thead>
          <tbody>
            <tr v-for="w in wlRules" :key="w.id">
              <td class="mono">{{ w.id }}</td><td>{{ w.rule_type }}</td>
              <td class="mono">{{ w.pattern }}</td><td>{{ w.note }}</td><td>{{ w.hit_count }}</td>
              <td><a class="danger" @click="delRule(w.id)">删除</a></td>
            </tr>
          </tbody>
        </table>
        <p v-else class="empty">暂无白名单规则。</p>
        <div class="grid five">
          <select v-model="wlForm.type"><option value="ip">IP/CIDR</option><option value="port">端口</option><option value="regex">正则</option><option value="url">URL</option></select>
          <input v-model="wlForm.pattern" placeholder="内容 *" />
          <input v-model="wlForm.note" placeholder="备注" />
          <button class="primary" @click="addRule">添加规则</button>
        </div>
      </div>
    </template>

    <p v-if="msg" class="ok">{{ msg }}</p>
    <p v-if="err" class="err">{{ err }}</p>
  </div>
</template>

<style scoped>
.bar { height: 8px; background: #e2e8f0; border-radius: 6px; margin-top: 10px; overflow: hidden; }
.bar-in { height: 100%; background: var(--accent); transition: width .3s; }
.svc { font-size: 12px; color: #7dd3fc; }
</style>
