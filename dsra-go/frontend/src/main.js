import { createApp } from "vue";
import App from "./App.vue";
import "./style.css";
import "./dev_mock.js"; // 生产 exe 内 no-op（Wails 绑定存在时守卫跳过）

const app = createApp(App);

// Vue 组件错误全局捕获（生产模式下 Vue 不触发 window.onerror，必须显式捕获）
app.config.errorHandler = (err, instance, info) => {
  var text = "[VUE-ERR] " + (err && err.message ? err.message : String(err)) + " | " + info;
  document.title = text.slice(0, 120);
  var box = document.getElementById("global-error-overlay");
  if (!box) {
    box = document.createElement("div");
    box.id = "global-error-overlay";
    box.style.cssText = "position:fixed;bottom:12px;left:12px;right:12px;z-index:99999;" +
      "background:#fef2f2;color:#991b1b;border:2px solid #fca5a5;border-radius:8px;" +
      "padding:10px 14px;font:12px/1.6 Consolas,monospace;white-space:pre-wrap;" +
      "max-height:45vh;overflow:auto;cursor:pointer;";
    document.body.appendChild(box);
  }
  box.textContent = (box.textContent ? box.textContent + "\n---\n" : "") + text;
  console.error("[VUE-ERR]", err, info);
};

app.mount("#app");
