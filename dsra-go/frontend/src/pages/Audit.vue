<script setup>
import { ref } from "vue";
import { store, api } from "../api.js";

// 审计哈希链全链校验（O15 对齐 Python verify_operation_log_chain）
const chainVerifying = ref(false);
const chainResult = ref(null);
const chainErr = ref("");
async function verifyChain() {
  chainVerifying.value = true;
  chainErr.value = "";
  try {
    chainResult.value = await api.verifyAuditChain();
  } catch (e) {
    chainErr.value = e.message;
  } finally {
    chainVerifying.value = false;
  }
}

const logs = ref([]);
const total = ref(0);
const page = ref(1);
const pageSize = 50;
const keyword = ref("");
const opType = ref("");
const err = ref("");

async function load() {
  err.value = "";
  try {
    const res = await api.auditLogs({
      user_id: 0, op_type: opType.value, keyword: keyword.value,
      page: page.value, page_size: pageSize,
    });
    logs.value = res[0] || res.list || res;
    total.value = typeof res[1] === "number" ? res[1] : res.total || 0;
  } catch (e) {
    err.value = e.message;
  }
}
load();

function prev() { if (page.value > 1) { page.value--; load(); } }
function next() { if (page.value * pageSize < total.value) { page.value++; load(); } }
</script>

<template>
  <div>
    <div class="page-head"><h1>审计日志</h1>
      <button class="primary" style="margin-left:auto" :disabled="chainVerifying" @click="verifyChain">
        {{ chainVerifying ? "校验中…" : "🔐 全链完整性校验" }}
      </button>
      <span v-if="chainResult" class="badge" :class="chainResult.ok ? 'b-pass' : 'b-fail'">
        {{ chainResult.ok ? `哈希链完整（${chainResult.total} 条）` : `链断裂 @ #${chainResult.broken_at}` }}
      </span><span class="dim">共 {{ total }} 条</span></div>

    <div class="card">
      <div class="grid">
        <input v-model="opType" placeholder="操作类型（如 登录/保存/导入）" @keyup.enter="load(); page = 1" />
        <input v-model="keyword" placeholder="内容关键字模糊查询" @keyup.enter="load(); page = 1" />
        <button class="primary" @click="load(); page = 1">查询</button>
      </div>
      <table v-if="logs.length">
        <thead><tr><th>ID</th><th>用户</th><th>类型</th><th>模块</th><th>内容</th><th>结果</th><th>IP</th><th>时间</th></tr></thead>
        <tbody>
          <tr v-for="l in logs" :key="l.id">
            <td class="mono">{{ l.id }}</td><td>{{ l.user_id }}</td>
            <td>{{ l.operation_type }}</td><td>{{ l.operation_module }}</td>
            <td class="detail">{{ l.operation_content }}</td>
            <td><span class="badge" :class="(l.operation_result || '').indexOf('失败') >= 0 ? 'b-fail' : 'b-pass'">{{ l.operation_result || '-' }}</span></td>
            <td class="mono">{{ l.ip_address || "-" }}</td>
            <td class="mono small">{{ (l.created_at || "").replace("T", " ").slice(0, 19) }}</td>
          </tr>
        </tbody>
      </table>
      <p v-else class="empty">无匹配日志。</p>
      <div class="row">
        <button class="ghost" :disabled="page <= 1" @click="prev">上一页</button>
        <span class="dim">第 {{ page }} 页</span>
        <button class="ghost" :disabled="page * pageSize >= total" @click="next">下一页</button>
      </div>
    </div>

    <p v-if="err" class="err">{{ err }}</p>
  </div>
</template>
