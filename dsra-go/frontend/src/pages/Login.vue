<script setup>
import { ref } from "vue";
import { store, api } from "../api.js";

const username = ref("admin");
const password = ref("");
const error = ref("");
const busy = ref(false);

async function doLogin() {
  error.value = "";
  busy.value = true;
  try {
    const res = await api.login(username.value, password.value);
    store.user = res.user;
    // 强制改密引导（审计修复 #4：must_change_password=1 时立即弹改密框）
    if (res.must_change_password || res.user?.must_change_password) {
      store.forceChangePassword = true;
    }
  } catch (e) {
    error.value = e.message || "登录失败";
  } finally {
    busy.value = false;
  }
}
</script>

<template>
  <div class="login-wrap">
    <div class="login-card">
      <h1>单机版数据安全风险评估软件</h1>
      <p class="sub">依据 GB/T 45577-2025 · Go 重写版</p>
      <label>用户名</label>
      <input v-model="username" type="text" autocomplete="username" @keyup.enter="doLogin" />
      <label>密码</label>
      <input v-model="password" type="password" autocomplete="current-password" @keyup.enter="doLogin" />
      <p v-if="error" class="err">{{ error }}</p>
      <button :disabled="busy" @click="doLogin">{{ busy ? "登录中…" : "登 录" }}</button>
      <p class="hint">首次启动自动创建管理员 admin，随机初始口令写入 data/initial_admin_password.txt；首次登录须修改密码。</p>
    </div>
  </div>
</template>

<style scoped>
.login-wrap {
  min-height: 100vh; display: flex; align-items: center; justify-content: center;
  background: linear-gradient(160deg, #EFF3FF 0%, #D9E2F7 55%, #2550DC 130%);
}
.login-card {
  width: 380px; background: #ffffff; border: 1px solid #E0E0E1;
  border-radius: 12px; padding: 32px; display: flex; flex-direction: column;
  box-shadow: 0 4px 16px rgba(29, 29, 29, 0.10);
}
.login-card h1 { font-size: 18px; color: #1D1D1D; margin-bottom: 4px; }
.login-card .sub { color: #4E4E4E; font-size: 12px; margin-bottom: 24px; }
label { color: #4E4E4E; font-size: 12px; margin: 10px 0 4px; }
input {
  background: #ffffff; border: 1px solid #C9CDD1; color: #1D1D1D;
  padding: 10px 12px; border-radius: 6px; font-size: 14px; outline: none;
}
input:focus { border-color: #0032B4; background: #EFF3FF; }
.err { color: #DC2626; font-size: 13px; margin-top: 10px; }
button {
  margin-top: 18px; background: linear-gradient(90deg, #0032B4, #2550DC); color: #ffffff; font-weight: 700;
  border: none; border-radius: 6px; padding: 12px; cursor: pointer; font-size: 15px;
}
button:hover { background: linear-gradient(90deg, #002B9B, #0032B4); }
button:disabled { opacity: 0.6; }
.hint { color: #ADADAD; font-size: 11px; margin-top: 16px; line-height: 1.6; }
</style>
