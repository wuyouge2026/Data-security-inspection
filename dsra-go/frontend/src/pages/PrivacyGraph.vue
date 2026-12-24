<script setup>
// PrivacyGraph.vue —— 权限图谱（WP-第七轮 C-9：who has access to what）：
// 身份-权限-数据对象三层 SVG 关系图 + 过度授权判定（草稿待复核）。
import { ref, watch } from "vue";
import { store, api } from "../api.js";

const grantsText = ref("root, ALL PRIVILEGES, dsra_main\napp_user, SELECT, dsra_main\napp_user, INSERT, dsra_main\n('%'), ALL PRIVILEGES, dsra_main");
const graph = ref(null);
const msg = ref("");
const err = ref("");
const busy = ref(false);

async function build() {
  err.value = msg.value = "";
  if (!store.projectId) { err.value = "请先选择项目"; return; }
  busy.value = true;
  try {
    // 逐行解析三元组：账号, 权限, 数据库[, 生产]
    const grants = grantsText.value.split("\n")
      .map((l) => l.trim()).filter((l) => l && !l.startsWith("#") && !l.startsWith("//"))
      .map((l) => {
        const parts = l.split(",").map((x) => x.trim());
        return {
          account: parts[0] || "", privilege: parts[1] || "",
          database: parts[2] || "", production: (parts[3] || "").includes("生产") || (parts[2] || "").includes("生产"),
          host: "", _raw: l,
        };
      });
    graph.value = await api.buildPrivacyGraph(store.projectId, grants);
    msg.value = `图谱构建完成：节点 ${graph.value.nodes.length} / 边 ${graph.value.edges.length} / 过度授权 ${graph.value.findings.length} 条（草稿待复核）`;
  } catch (e) {
    err.value = e.message;
  } finally {
    busy.value = false;
  }
}

// 三层布局：身份（左列）→ 权限（中列）→ 数据对象（右列）
const KIND_X = { identity: 30, privilege: 300, data: 570 };
const KIND_COLOR = { identity: "#0032B4", privilege: "#D97706", data: "#047857" };
function layout(graphData) {
  const byKind = { identity: [], privilege: [], data: [] };
  graphData.nodes.forEach((n) => (byKind[n.kind] ? byKind[n.kind].push(n) : null));
  Object.values(byKind).forEach((list) =>
    list.forEach((n, i) => { n._x = KIND_X[n.kind] || 30; n._y = 30 + i * 56; }));
  return { byKind };
}
function nodeById(graphData) {
  const m = {};
  graphData.nodes.forEach((n) => (m[n.id] = n));
  return m;
}
function edgePath(e, byId) {
  const s = byId[e.source], t = byId[e.target];
  if (!s || !t) return "";
  return `M ${s._x + 130} ${s._y + 18} C ${s._x + 200} ${s._y + 18}, ${t._x - 40} ${t._y + 18}, ${t._x} ${t._y + 18}`;
}

watch(() => store.projectId, () => { graph.value = null; });
</script>

<template>
  <div>
    <div class="page-head"><h1>权限图谱</h1></div>

    <div class="card">
      <h3>说明（who has access to what）</h3>
      <p class="dim">三层关系图：身份（账号）→ 权限 → 数据对象。过度授权自动判定（草稿待复核）：
        ALL PRIVILEGES / GRANT OPTION / 匿名通配账号 / 生产库非 DBA 写权限。</p>
      <label class="chk">授权清单（每行：账号, 权限, 数据库[, 生产]；# 开头为注释）</label>
      <textarea v-model="grantsText" rows="6" class="mono" style="width:100%"></textarea>
      <div class="row"><button class="primary" :disabled="busy" @click="build">{{ busy ? "构建中…" : "构建图谱" }}</button></div>
      <p v-if="msg" class="ok">{{ msg }}</p>
      <p v-if="err" class="err">{{ err }}</p>
    </div>

    <div class="card" v-if="graph">
      <h3>关系图（{{ graph.stats.identities }} 身份 / {{ graph.stats.privileges }} 权限 / {{ graph.stats.objects }} 数据对象）</h3>
      <svg width="760" :height="Math.max(120, graph.nodes.length * 30 + 40)"
           style="background:#F7F8FA;border:1px solid #E0E0E1;border-radius:8px">
        <path v-for="(e, i) in graph.edges" :key="i" :d="edgePath(e, nodeById(graph))"
              :stroke="e.risky ? '#DC2626' : '#C9CDD1'" stroke-width="1.4" fill="none"/>
        <g v-for="n in graph.nodes" :key="n.id">
          <rect :x="n._x" :y="n._y" width="130" height="36" rx="6"
                :fill="n.kind === 'identity' ? '#EFF3FF' : (n.kind === 'privilege' ? '#FFFBEB' : '#ECFDF5')"
                :stroke="KIND_COLOR[n.kind]" stroke-width="1.2"/>
          <text :x="n._x + 8" :y="n._y + 22" font-size="11" fill="#1D1D1D">{{ n.label.slice(0, 14) }}</text>
        </g>
      </svg>
    </div>

    <div class="card" v-if="graph && graph.findings.length">
      <h3>⚠️ 过度授权判定（{{ graph.findings.length }} 条，草稿待人工复核）</h3>
      <table>
        <thead><tr><th>身份</th><th>对象</th><th>规则</th><th>严重度</th><th>说明</th></tr></thead>
        <tbody>
          <tr v-for="(f, i) in graph.findings" :key="i">
            <td class="mono">{{ f.identity }}</td><td>{{ f.object }}</td>
            <td class="mono">{{ f.rule_id }}</td>
            <td><span class="badge" :class="f.severity === 'critical' ? 'b-fail' : 'b-partial'">{{ f.severity }}</span></td>
            <td class="detail">{{ f.summary }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</template>
