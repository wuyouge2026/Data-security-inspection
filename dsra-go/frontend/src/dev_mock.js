// dev_mock.js —— 仅开发模式（?mock=1 或 location.port=5178 且无 Wails 绑定）注入
// mock Wails 绑定，供浏览器实测前端交互（生产 exe 内 window.go 恒存在，此文件为 no-op）。
//
// 覆盖：登录 / 项目列表 / 风险列表（三个维度含"数据安全管理"41 条）/ 分析 / 批量评定。
// 用法：npx vite（dev 5178 端口）→ 浏览器打开 http://localhost:5178/?mock=1

const HAS_WAILS = typeof window !== "undefined" && window.go && window.go.main;
const WANT_MOCK =
  (typeof location !== "undefined" && location.search.includes("mock=1"));

import { store } from "./api.js";

if (!HAS_WAILS && WANT_MOCK) {
  const risks = [];
  const dims = ["数据安全管理", "数据处理活动", "数据安全技术", "个人信息保护"];
  const names = [
    "存在数据安全制度缺失或不完善风险", "存在数据安全制度落实后未能有效监督检查风险",
    "存在数据安全制度未定期审核和更新风险", "存在数据安全管理部门、责任人、职能未明确的风险",
    "存在公司主要领导未参与数据安全决策管理风险", "存在敏感岗位岗位和人员未标理风险",
    "存在数据库管理人员、操作员等关键岗位职责未分离、专人专岗未落实风险",
    "存在特权账户、关键数据处理岗位未设立双人双岗风险", "存在转岗、离职人员账号及权限未及时回收处理风险",
    "存在针对关键岗位人员背景调查、数据安全意识评估、录用签订保密协议未落实风险",
  ];
  let id = 1;
  for (let d = 0; d < 2; d++) {
    for (let i = 0; i < 10; i++) {
      risks.push({ id, project_id: 1, risk_dimension: dims[d], risk_category: "测试类别",
        risk_description: `#${id} ${names[i % names.length]}`, risk_source: "调研访谈发现" });
      id++;
    }
  }
  window.go = { main: { App: {
    Login: async (u, p) => ({ id: 1, username: u || "admin", role: "admin" }),
    ListProjects: async () => [{ id: 1, project_name: "MOCK 项目" }],
    ListRisks: async () => risks,
    ListRiskAnalysis: async () => risks.slice(0, 40).map((r, i) => ({ id: i + 1, risk_id: r.id, hazard_level: 3, likelihood: (i % 3) + 1, risk_score: 9, risk_level: ["low", "medium", "high"][i % 3] })),
    BatchAnalyzeRisks: async () => ({ updated: 40, skipped: 0 }),
    AnalyzeRisk: async (rid, h, l) => ({ risk_id: rid, score: h * l, level: h * l >= 15 ? "high" : h * l >= 8 ? "medium" : "low", standard_level: "高", hazard_name: "高", likelihood_name: "中" }),
    AnalyzeRisksBatch: async (ids, h, l) => ids.map(rid => ({ risk_id: rid, score: h * l, level: "medium", standard_level: "中", hazard_name: "高", likelihood_name: "中" })),
    GetAIConfig: async () => ({ nlp_model_dir: "", nlp_smart_enabled: true, llm_api_base: "", llm_model: "", llm_api_key: "", llm_enabled: true, llm_timeout_seconds: 90 }),
    SaveAIConfig: async (cfg) => ({ ...cfg, updated_at: "mock" }),
    TestNLPConnection: async () => ({ ok: true, note: "mock sidecar 就绪", model_dir: "mock/chinese-roberta-wwm-ext" }),
    NLPStatus: async () => ({ model_dir: "mock/chinese-roberta-wwm-ext", model_exists: true, enabled: true, note: "mock 语义检测" }),
    ListClassificationTemplates: async () => [{ id: "gbt43697_general", name: "GB/T 43697-2023 数据分类分级通用规则", data_levels: ["核心数据","重要数据","一般数据"], match_rules: [{},{},{},{},{},{},{},{},{},{},{},{}] }],
    ListClassificationDrafts: async () => [{ id: 1, data_name: "客户信息表", data_category: "个人信息", data_level: "重要数据", status: "pending_review", recommend_reason: "样本命中 SENS-IDCARD", recommend_confidence: "high" }],
    ConfirmClassification: async () => true,
    SaveClassificationDraftRec: async (pid, tpl, name) => ({ id: 99, level: "重要数据", reason: "mock 语义匹配", confidence: "medium", item_code: "3-2-1-001" }),
    ClassificationConsistencyCheck: async () => [],
    TestLLMConnection: async (cfg) => ({ ok: true, note: "mock LLM 就绪", api_base: (cfg && cfg.llm_api_base) || "http://localhost:11434/v1", model: (cfg && cfg.llm_model) || "qwen2.5:7b", reply: "OK" }),
    GetReportPreview: async () => ({ editor_notes: {} }),
    SaveReportEdit: async (pid, chapter, content) => true,
    ListLLMModels: async () => ["qwen2.5:7b", "qwen2.5:14b", "deepseek-r1:7b", "llama3.1:8b"],
    GenerateDisposalSuggestion: async (rid) => ({ risk_id: rid, suggestion: "1. 建立双人双岗机制\n2. 特权账户定期审计\n3. 操作全程留痕", method: "llm", risk_source_id: "RS-001", reason: "mock 生成" }),
    RewriteRiskDescriptions: async (ids) => ids.map(rid => ({ risk_id: rid, original: "原始描述", rewritten: "由于数据安全管理制度未建立，内部人员可能违规处理数据，导致数据泄露与合规风险。", method: "llm" })),
    ApplyRiskRewrite: async (rid, text) => true,
    GenerateRiskNarrative: async () => ({ kind: "risk_narrative", method: "llm", stats: "mock 统计", text: "mock 叙述文本", reason: "mock 生成" }),
    GenerateFindingsSummary: async () => ({ kind: "findings_summary", method: "llm", stats: "mock 发现统计", text: "mock 综述文本", reason: "mock 生成" }),
    AnalyzeRisksSmart: async (ids) => ids.map(rid => ({ risk_id: rid, score: 6, level: "medium", standard_level: "中", hazard_name: "较高", likelihood_name: "中", hazard: 3, likelihood: 2, method: "rules", reason: "mock 规则判定", matched_sources: ["RS-001", "RS-014"] })),
  } } };
  // 预置登录态与项目选择（debug=1 免登录直接进主布局）
  if (typeof location !== "undefined" && location.search.includes("debug=1")) {
    store.user = { id: 1, username: "mock-admin", role: "admin", role_name: "管理员", isAdmin: true };
    store.projects = [{ id: 1, project_name: "MOCK 项目" }];
    store.projectId = 1;
  }
  console.log("[dev-mock] Wails 绑定已 mock：risks =", risks.length);
}
