<script setup>
// FlowDiagram.vue —— 数据流图画布（GB/T 45577 7.4；对齐 Python data_flow_editor）。
// SVG 拖拽画布：节点增删/拖拽、连线绘制、布局持久化（data_flow_diagrams 表，项目唯一 UPSERT）。
import { ref, watch, computed } from "vue";
import { store, api } from "../api.js";

const title = ref("数据流图");
const nodes = ref([]); // {id, name, type, description, x, y}
const edges = ref([]); // {source, target, data, description}
const msg = ref("");
const err = ref("");
const loaded = ref(false);

const dragState = ref(null);   // {id, offsetX, offsetY}
const linkFrom = ref(null);    // 连线起点节点 id
const canvasEl = ref(null);

const nodeTypes = ["外部实体", "应用系统", "数据库", "存储", "处理活动", "第三方"];
const typeColors = {
  "外部实体": "#0ea5e9", "应用系统": "#3b82f6", "数据库": "#8b5cf6",
  "存储": "#10b981", "处理活动": "#f59e0b", "第三方": "#ef4444",
};

async function load() {
  err.value = msg.value = "";
  if (!store.projectId) return;
  try {
    const d = await api.getFlowDiagram(store.projectId);
    if (d) {
      title.value = d.title || "数据流图";
      nodes.value = JSON.parse(d.nodes_json || "[]");
      edges.value = JSON.parse(d.edges_json || "[]");
    } else {
      nodes.value = [];
      edges.value = [];
    }
    loaded.value = true;
  } catch (e) {
    err.value = e.message;
  }
}
watch(() => store.projectId, () => { loaded.value = false; load(); }, { immediate: true });

function addNode(type) {
  const n = nodes.value.length + 1;
  nodes.value.push({
    id: "N" + n + "-" + Date.now(),
    name: type + " " + n,
    type,
    description: "",
    x: 40 + (nodes.value.length % 4) * 160,
    y: 40 + Math.floor(nodes.value.length / 4) * 90,
  });
}
function removeNode(node) {
  nodes.value = nodes.value.filter((x) => x.id !== node.id);
  edges.value = edges.value.filter((e) => e.source !== node.id && e.target !== node.id);
  if (linkFrom.value === node.id) linkFrom.value = null;
}
function startLink(node) {
  if (!linkFrom.value) { linkFrom.value = node.id; return; }
  if (linkFrom.value === node.id) { linkFrom.value = null; return; }
  edges.value.push({ source: linkFrom.value, target: node.id, data: "", description: "" });
  linkFrom.value = null;
}
function onNodeMouseDown(node, evt) {
  dragState.value = {
    id: node.id,
    dx: evt.offsetX - node.x,
    dy: evt.offsetY - node.y,
  };
}
function onMouseMove(evt) {
  if (!dragState.value) return;
  const n = nodes.value.find((x) => x.id === dragState.value.id);
  if (!n) return;
  n.x = Math.max(0, evt.offsetX - dragState.value.dx);
  n.y = Math.max(0, evt.offsetY - dragState.value.dy);
}
function onMouseUp() { dragState.value = null; }

async function save() {
  err.value = msg.value = "";
  if (!store.projectId) { err.value = "请先选择评估项目"; return; }
  if (nodes.value.length === 0) { err.value = "至少添加一个节点"; return; }
  try {
    await api.saveFlowDiagram(store.projectId, title.value, nodes.value, edges.value);
    msg.value = `已保存：节点 ${nodes.value.length}，连线 ${edges.value.length}（报告 3.4 节将呈现）`;
  } catch (e) {
    err.value = e.message;
  }
}

const nodeById = computed(() => {
  const m = {};
  for (const n of nodes.value) m[n.id] = n;
  return m;
});
function edgePath(e) {
  const a = nodeById.value[e.source];
  const b = nodeById.value[e.target];
  if (!a || !b) return "";
  return `M ${a.x + 60} ${a.y + 22} L ${b.x + 60} ${b.y + 22}`;
}
</script>

<template>
  <div>
    <div class="page-head"><h1>数据流图</h1></div>
    <div class="card">
      <h3>说明</h3>
      <p>拖拽节点布局、点击「连线」两步建立数据流；保存后布局持久化（项目唯一），
        并在报告生成时于 3.4 节呈现（Word 结构表 + PDF 矢量图）。</p>
    </div>
    <div class="card">
      <h3>画布</h3>
      <div class="toolbar">
        <input v-model="title" placeholder="图标题" class="text" style="width: 220px" />
        <button v-for="t in nodeTypes" :key="t" class="primary" @click="addNode(t)">+ {{ t }}</button>
        <button class="primary" style="background:#059669" @click="save">保存布局</button>
        <span v-if="linkFrom" style="color:#d97706">连线中：点击目标节点完成</span>
      </div>
      <svg
        ref="canvasEl"
        width="760" height="420"
        style="background:#f8fafc;border:1px solid #e2e8f0;border-radius:8px;user-select:none"
        @mousemove="onMouseMove" @mouseup="onMouseUp" @mouseleave="onMouseUp"
      >
        <path v-for="(e, i) in edges" :key="i" :d="edgePath(e)" stroke="#94a3b8" stroke-width="1.6" fill="none" marker-end="url(#arrow)" />
        <defs>
          <marker id="arrow" markerWidth="8" markerHeight="8" refX="7" refY="3" orient="auto">
            <path d="M0,0 L8,3 L0,6 Z" fill="#94a3b8" />
          </marker>
        </defs>
        <g v-for="n in nodes" :key="n.id"
           :transform="`translate(${n.x}, ${n.y})`"
           style="cursor:grab"
           @mousedown="onNodeMouseDown(n, $event)"
           @dblclick="startLink(n)"
        >
          <rect width="120" height="44" rx="6" :fill="typeColors[n.type] || '#64748b'" opacity="0.92" />
          <text x="8" y="18" fill="#fff" font-size="12" font-weight="bold">{{ n.name }}</text>
          <text x="8" y="34" fill="#eef2ff" font-size="10">{{ n.type }}</text>
          <circle cx="128" cy="6" r="7" fill="#dc2626" style="cursor:pointer" @click.stop="removeNode(n)" />
          <text x="128" y="9" fill="#fff" font-size="8" text-anchor="middle" style="cursor:pointer" @click.stop="removeNode(n)">×</text>
        </g>
        <text v-if="nodes.length === 0" x="380" y="210" text-anchor="middle" fill="#94a3b8" font-size="14">
          点击上方按钮添加节点；双击节点开始/完成连线
        </text>
      </svg>
      <div v-if="err" class="err">{{ err }}</div>
      <div v-if="msg" class="ok">{{ msg }}</div>
    </div>
    <div class="card">
      <h3>连线明细（双击节点连线后自动登记）</h3>
      <table v-if="edges.length">
        <thead><tr><th>#</th><th>源节点</th><th>目标节点</th><th>传输数据</th></tr></thead>
        <tbody>
          <tr v-for="(e, i) in edges" :key="i">
            <td>{{ i + 1 }}</td>
            <td>{{ nodeById[e.source]?.name || e.source }}</td>
            <td>{{ nodeById[e.target]?.name || e.target }}</td>
            <td><input v-model="e.data" placeholder="传输数据/说明" class="text" /></td>
          </tr>
        </tbody>
      </table>
      <p v-else style="color:#94a3b8">暂无连线（双击源节点开始连线）。</p>
    </div>
  </div>
</template>

<style scoped>
.toolbar { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-bottom: 10px; }
.toolbar .text { padding: 6px 10px; border: 1px solid #cbd5e1; border-radius: 6px; }
.err { color: #dc2626; margin-top: 8px; }
.ok { color: #059669; margin-top: 8px; }
table { width: 100%; border-collapse: collapse; }
th, td { border: 1px solid #e2e8f0; padding: 6px 8px; text-align: left; font-size: 13px; }
th { background: #F2F4F8; }
</style>
