<script setup>
import { ref, computed } from "vue";
import { store } from "./api.js";
import Login from "./pages/Login.vue";
import Layout from "./pages/Layout.vue";

const loading = ref(true);
const debugMode = window.location.search.includes("debug=1");
const hasRuntime = computed(() => debugMode || !!(window.go && window.go.main && window.go.main.App));

// 调试模式：无 Wails 时强制进入主布局，用于浏览器中复现渲染错误
// 修复：projects 置空会覆盖 dev_mock 注入的项目列表（空下拉导致部分交互 undefined）
if (debugMode) {
  store.user = { id: 1, username: "debug", role: "admin" };
  if (!store.projects.length) store.projects = [];
}

// 等待 Wails 注入绑定（生产模式下注入在页面加载前完成，稍作兜底等待）
setTimeout(() => (loading.value = false), 80);
</script>

<template>
  <div v-if="loading" class="boot">正在初始化…</div>
  <div v-else-if="!hasRuntime" class="boot warn">
    检测到非 Wails 运行时环境：请通过 DSRA-Go.exe 启动（前端由 WebView2 加载）。
  </div>
  <Login v-else-if="!store.user" />
  <Layout v-else />
</template>

<style scoped>
.boot { display: flex; height: 100vh; align-items: center; justify-content: center; color: #94a3b8; }
.boot.warn { color: #d97706; font-size: 15px; }
</style>
