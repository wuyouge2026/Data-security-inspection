<script setup>
// AiEnhance.vue —— AI 增强模块（4.17.9 用户需求：NLP 与 AI 模型配置聚合）。
// 三个卡片：① NLP 模型状态与连通性测试 ② 模型配置（路径/智能评定开关）
// ③ 能力说明（语义检测 / 风险智能评定的用途、入口与降级口径）。

import { ref, watch } from "vue";
import { store, api } from "../api.js";

const cfg = ref({ nlp_model_dir: "", nlp_smart_enabled: true, llm_api_base: "", llm_model: "", llm_api_key: "", llm_enabled: false, llm_timeout_seconds: 0 });
const modelOptions = ref([]);        // 从端点 /models 拉取的可选模型列表
const modelsLoading = ref(false);
const status = ref({});
const testRes = ref(null);
const llmTestRes = ref(null);
const llmTesting = ref(false);
const testing = ref(false);
const saving = ref(false);
const err = ref("");
const msg = ref("");

async function loadAll() {
  try {
    cfg.value = await api.getAIConfig();
    status.value = await api.nlpStatus();
  } catch (e) {
    err.value = e.message;
  }
}
watch(store, () => { if (store.projectId !== null) loadAll(); }, { immediate: true });

async function save() {
  err.value = msg.value = "";
  saving.value = true;
  try {
    cfg.value = await api.saveAIConfig({
      nlp_model_dir: cfg.value.nlp_model_dir || "",
      nlp_smart_enabled: !!cfg.value.nlp_smart_enabled,
      llm_api_base: cfg.value.llm_api_base || "",
      llm_model: cfg.value.llm_model || "",
      llm_api_key: cfg.value.llm_api_key || "",
      llm_enabled: !!cfg.value.llm_enabled,
      llm_timeout_seconds: Number(cfg.value.llm_timeout_seconds) || 0,
    });
    status.value = await api.nlpStatus();
    msg.value = "AI 模型配置已保存（NLP sidecar 已重置，下次智能评定按新配置加载）";
  } catch (e) {
    err.value = e.message;
  } finally {
    saving.value = false;
  }
}

async function testNLP() {
  err.value = msg.value = testRes.value = null;
  testing.value = true;
  try {
    testRes.value = await api.testNLPConnection();
  } catch (e) {
    testRes.value = { ok: false, error: e.message };
  } finally {
    testing.value = false;
  }
}

async function testLLM() {
  err.value = msg.value = llmTestRes.value = null;
  llmTesting.value = true;
  try {
    // 所见即所测：用当前输入框值（未保存也可测试），空值由后端回填默认
    llmTestRes.value = await api.testLLMConnection({
      llm_api_base: cfg.value.llm_api_base,
      llm_model: cfg.value.llm_model,
      llm_api_key: cfg.value.llm_api_key,
      llm_timeout_seconds: cfg.value.llm_timeout_seconds,
    });
  } catch (e) {
    llmTestRes.value = { ok: false, error: e.message };
  } finally {
    llmTesting.value = false;
  }
}

// 拉取端点可用模型列表（datalist 可选可输）
async function loadModels() {
  err.value = msg.value = "";
  modelsLoading.value = true;
  try {
    modelOptions.value = await api.listLLMModels(cfg.value.llm_api_base, cfg.value.llm_api_key);
    msg.value = `已获取 ${modelOptions.value.length} 个可用模型，点击“模型名称”输入框即可从下拉选择`;
  } catch (e) {
    err.value = e.message;
  } finally {
    modelsLoading.value = false;
  }
}
</script>

<template>
  <div>
    <div class="page-head">
      <h1>AI 增强</h1>
      <span class="dim">NLP / AI 模型配置与状态管理</span>
    </div>

    <div class="card">
      <h3>🧠 NLP 模型状态</h3>
      <table v-if="status.model_dir !== undefined" style="max-width:760px">
        <tbody>
          <tr><td>模型目录</td><td class="mono">{{ status.model_dir || "（未找到）" }}</td></tr>
          <tr><td>模型文件</td><td>{{ status.model_exists ? "✅ 已就位" : "❌ 缺失" }}</td></tr>
          <tr><td>可用状态</td><td>{{ status.enabled ? "✅ 可启用" : "❌ 不可用" }}</td></tr>
          <tr><td>能力说明</td><td class="dim">{{ status.note }}</td></tr>
        </tbody>
      </table>
      <div class="row" style="margin-top:8px">
        <button :disabled="testing" @click="testNLP">{{ testing ? "测试中（首次加载约 20 秒）…" : "🔌 测试 NLP 连接" }}</button>
      </div>
      <p v-if="testRes" :class="testRes.ok ? 'ok' : 'err'">
        {{ testRes.ok ? "✅ 连接成功：" + (testRes.note || "sidecar 就绪") : "❌ 连接失败：" + (testRes.error || "未知错误") }}
        <span v-if="testRes.model_dir" class="dim">（{{ testRes.model_dir }}）</span>
      </p>
    </div>

    <div class="card">
      <h3>⚙️ AI 模型配置</h3>
      <h4>NLP（语义判定，本地运行）</h4>
      <div class="grid" style="max-width:760px">
        <label class="dim" style="align-self:center">NLP 模型目录</label>
        <input v-model="cfg.nlp_model_dir" placeholder="留空 = 自动探测（exe 旁 chinese-roberta-wwm-ext）" />
      </div>
      <div class="row" style="margin-top:6px">
        <label style="display:flex;align-items:center;gap:6px">
          <input type="checkbox" v-model="cfg.nlp_smart_enabled" />
          启用风险智能评定（NLP 语义判定 + 规则词表保守融合）
        </label>
      </div>

      <h4 style="margin-top:14px">🤖 大模型 LLM（生成类，默认本地 Ollama）</h4>
      <div class="grid" style="max-width:760px">
        <label class="dim" style="align-self:center">API 地址</label>
        <input v-model="cfg.llm_api_base" placeholder="留空 = http://localhost:11434/v1（本地 Ollama）" />
        <label class="dim" style="align-self:center">模型名称</label>
        <div style="display:flex;gap:6px">
          <input v-model="cfg.llm_model" list="llm-model-options" placeholder="留空 = qwen2.5:7b；可点右侧按钮获取可选列表" style="flex:1" />
          <button :disabled="modelsLoading" @click="loadModels" title="从 API 地址拉取可用模型列表">{{ modelsLoading ? "获取中…" : "🔄 获取模型列表" }}</button>
        </div>
        <datalist id="llm-model-options">
          <option v-for="m in modelOptions" :key="m" :value="m" />
        </datalist>
        <label class="dim" style="align-self:center">API Key</label>
        <input v-model="cfg.llm_api_key" type="password" placeholder="本地 Ollama 留空；云端模式才需要" />
        <label class="dim" style="align-self:center">对话超时（秒）</label>
        <input v-model.number="cfg.llm_timeout_seconds" type="number" min="15" max="600" placeholder="0 = 默认 90 秒（云端慢模型可调至 300）" />
      </div>
      <div class="row" style="margin-top:6px">
        <label style="display:flex;align-items:center;gap:6px">
          <input type="checkbox" v-model="cfg.llm_enabled" />
          启用 LLM 生成能力（处置建议生成 / 风险描述规范化 / 报告叙述）
        </label>
        <button :disabled="llmTesting" @click="testLLM" style="margin-left:12px">{{ llmTesting ? "测试中…" : "🔌 测试 LLM 连接" }}</button>
      </div>
      <p v-if="llmTestRes" :class="llmTestRes.ok ? 'ok' : 'err'">
        {{ llmTestRes.ok ? "✅ LLM 连接成功：" + (llmTestRes.model || "") + " @ " + (llmTestRes.api_base || "") : "❌ LLM 连接失败：" + (llmTestRes.error || "未知错误") }}
      </p>
      <p class="dim" style="margin:6px 0 0">⚠️ 数据边界：默认本地 Ollama，评估数据不出机；如配置云端 API 地址，评估数据将发送至该服务，请确认保密要求。</p>

      <div class="row" style="margin-top:10px">
        <button class="primary" :disabled="saving" @click="save">{{ saving ? "保存中…" : "💾 保存配置" }}</button>
        <span v-if="msg" class="ok">{{ msg }}</span>
        <span v-if="err" class="err">{{ err }}</span>
      </div>
      <p class="dim" style="margin-top:6px">配置保存后立即重置 NLP/LLM sidecar，下次使用按新配置加载。</p>
    </div>

    <div class="card">
      <h3>📋 AI 能力一览</h3>
      <table style="max-width:900px">
        <thead><tr><th>能力</th><th>说明</th><th>使用入口</th></tr></thead>
        <tbody>
          <tr>
            <td>风险智能评定</td>
            <td>风险分析时逐条判定危害等级与发生可能性（RoBERTa 风险语义锚点 + 规则词表保守融合），解决大类批量评定同值化</td>
            <td>风险识别与分析 → 分析 → ⭐ NLP 智能评定</td>
          </tr>
          <tr>
            <td>敏感数据语义检测</td>
            <td>技术核查规则命中候选的语义置信度二次判定（测试数据降噪）与未知字段语义归类</td>
            <td>技术核查 / 主动核查（层次B）自动参与</td>
          </tr>
        </tbody>
      </table>
      <p class="dim" style="margin-top:6px">降级红线（INV-1/INV-4）：NLP sidecar 启动失败或超时时自动降级为纯规则模式，主流程零影响；智能评定结果均为草稿初值，须评估员复核确认。</p>
    </div>
  </div>
</template>
