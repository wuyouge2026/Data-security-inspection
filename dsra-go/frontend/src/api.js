// Wails 绑定封装：统一错误提示与调用面（window.go.main.App.*）
// 注意：Go 端绑定不接收 userID（由 Go 端 session 管理），前端不传 uid。
const A = () => window.go.main.App;

const call = (fn) => fn().catch((e) => {
  const msg = typeof e === "string" ? e : e.message || JSON.stringify(e);
  throw new Error(msg);
});

export const api = {
  version: () => call(() => A().Version()),
  dbStatus: () => call(() => A().DatabaseStatus()),
  openFileDialog: () => call(() => A().OpenFileDialog()),
  saveFileDialog: (name) => call(() => A().SaveFileDialog(name || "export.dat")),

  // 认证
  login: (username, password, ip) => call(() => A().Login(username, password, ip || "127.0.0.1")),
  logout: (ip) => call(() => A().Logout(ip || "127.0.0.1")),
  changePassword: (oldPwd, newPwd, ip) => call(() => A().ChangePassword(oldPwd, newPwd, ip || "127.0.0.1")),

  // 项目
  createProject: (name, org) => call(() => A().CreateProject(name, org, "127.0.0.1")),
  listProjects: () => call(() => A().ListProjects()),
  getProject: (id) => call(() => A().GetProject(id)),
  deleteProject: (id) => call(() => A().DeleteProject(id, "127.0.0.1")),
  addMember: (m) => call(() => A().AddTeamMember(m, "127.0.0.1")),
  listMembers: (pid) => call(() => A().ListTeamMembers(pid)),
  removeMember: (pid, mid) => call(() => A().RemoveTeamMember(pid, mid, "127.0.0.1")),

  // 调研访谈
  listItems: (category) => call(() => A().ListInterviewItems(category || "")),
  getResults: (pid) => call(() => A().GetInterviewResults(pid)),
  saveResults: (pid, results) => call(() => A().SaveInterviewResults(pid, JSON.stringify(results), "127.0.0.1")),
  addEvidence: (pid, rid, path) => call(() => A().AddEvidence(pid, rid, path, "127.0.0.1")),
  listEvidence: (rid) => call(() => A().ListEvidence(rid)),

  // 风险
  identifyRisk: (risk) => call(() => A().IdentifyRisk(risk, "127.0.0.1")),
  listRisks: (pid, dim) => call(() => A().ListRisks(pid, dim || "")),
  analyzeRisk: (rid, hazard, likelihood) => call(() => A().AnalyzeRisk(rid, hazard, likelihood, "127.0.0.1")),
  analyzeRiskBatch: (ids, hazard, likelihood) => call(() => A().AnalyzeRisksBatch(ids, hazard, likelihood, "127.0.0.1")),
  analyzeRiskSmart: (ids) => call(() => A().AnalyzeRisksSmart(ids, "127.0.0.1")),
  generateDisposalSuggestion: (rid) => call(() => A().GenerateDisposalSuggestion(rid, "127.0.0.1")),
  rewriteRiskDescriptions: (ids) => call(() => A().RewriteRiskDescriptions(ids, "127.0.0.1")),
  applyRiskRewrite: (rid, text) => call(() => A().ApplyRiskRewrite(rid, text, "127.0.0.1")),
  getAIConfig: () => call(() => A().GetAIConfig()),
  saveAIConfig: (cfg) => call(() => A().SaveAIConfig(cfg, "127.0.0.1")),
  testNLPConnection: () => call(() => A().TestNLPConnection()),
  listManualRuleSets: () => call(() => A().ListManualRuleSets()),
  generateManualChecklist: (pid, fileName) => call(() => A().GenerateManualChecklist(pid, fileName, "127.0.0.1")),
  getManualChecklist: (resultID) => call(() => A().GetManualChecklist(resultID)),
  saveManualChecklist: (resultID, itemsJSON) => call(() => A().SaveManualChecklist(resultID, itemsJSON, "127.0.0.1")),
  nlpStatus: () => call(() => A().NLPStatus()),
  testLLMConnection: (cfg) => call(() => A().TestLLMConnection(cfg.llm_api_base || "", cfg.llm_model || "", cfg.llm_api_key || "", Number(cfg.llm_timeout_seconds) || 0)),
  listLLMModels: (apiBase, apiKey) => call(() => A().ListLLMModels(apiBase || "", apiKey || "")),
  generateRiskNarrative: (pid) => call(() => A().GenerateRiskNarrative(pid, "127.0.0.1")),
  generateFindingsSummary: (pid) => call(() => A().GenerateFindingsSummary(pid, "127.0.0.1")),
  batchAnalyzeRisks: (pid) => call(() => A().BatchAnalyzeRisks(pid, "127.0.0.1")),
  listAnalysis: (pid) => call(() => A().ListRiskAnalysis(pid)),
  saveDisposal: (d) => call(() => A().SaveDisposal(d, "127.0.0.1")),
  getDisposal: (rid) => call(() => A().GetDisposal(rid)),

  // 技术核查
  runTechCheck: (pid, path) => call(() => A().RunTechCheck(pid, path, "127.0.0.1")),
  listTechChecks: (pid) => call(() => A().ListTechChecks(pid)),
  reviewTechCheck: (id, status) => call(() => A().ReviewTechCheck(id, status, "127.0.0.1")),

  // 报告
  generateDocx: (pid, outDir) => call(() => A().GenerateReportDocx(pid, outDir, "127.0.0.1")),
  generatePDF: (pid, outDir) => call(() => A().GenerateReportPDF(pid, outDir, "127.0.0.1")),
  generateExcel: (pid, outDir) => call(() => A().GenerateReportExcel(pid, outDir, "127.0.0.1")),
  listReportHistory: (pid) => call(() => A().ListReportHistory(pid)),

  // 审计
  auditLogs: (q) => call(() => A().ListAuditLogs(q)),

  // 系统管理（P5）
  backupDatabase: (path) => call(() => A().BackupDatabase(path, "127.0.0.1")),
  validateRestoreFile: (path) => call(() => A().ValidateRestoreFile(path)),
  restoreDatabase: (path) => call(() => A().RestoreDatabase(path, "127.0.0.1")),
  exportAuditCSV: (q, path) => call(() => A().ExportAuditCSV(q, path, "127.0.0.1")),
  getThresholds: () => call(() => A().GetThresholds()),
  setThresholds: (high, medium) => call(() => A().SetThresholds(high, medium, "127.0.0.1")),
  getRetentionDays: () => call(() => A().GetLogRetentionDays()),
  setRetentionDays: (days) => call(() => A().SetLogRetentionDays(days, "127.0.0.1")),
  cleanupOrphans: (days) => call(() => A().CleanupOrphanEvidence(days, "127.0.0.1")),

  // 证据导入（F1）
  importEvidence: (pid, path) => call(() => A().ImportEvidence(pid, path, "127.0.0.1")),
  listEvidenceImports: (pid) => call(() => A().ListEvidenceImports(pid)),
  listEvidenceFindings: (pid, importId, status) => call(() => A().ListEvidenceFindings(pid, importId || 0, status || "")),
  reviewEvidenceFinding: (fid, status) => call(() => A().ReviewEvidenceFinding(fid, status, "127.0.0.1")),
  importEvidenceAssets: (importId) => call(() => A().ImportEvidenceAssets(importId, "127.0.0.1")),

  // 层次 B 主动核查（F2）
  startLayerBScan: (pid, targets, scope, ports, probeLevel) =>
    call(() => A().StartLayerBScan(pid, targets, scope, ports || [], "127.0.0.1", probeLevel || "")),
  cancelLayerBScan: (taskID) => call(() => A().CancelLayerBScan(taskID)),
  listWhitelist: (pid) => call(() => A().ListWhitelistRules(pid)),
  addWhitelist: (type, pattern, note) =>
    call(() => A().AddWhitelistRule(type, pattern, note, "127.0.0.1")),
  deleteWhitelist: (id, pid) => call(() => A().DeleteWhitelistRule(id, pid, "127.0.0.1")),
  listEngineSpecs: (layer) => call(() => A().ListEngineSpecs(layer || "")),

  // 报告生成（P4）
  generateDocx: (pid, outDir) => call(() => A().GenerateReportDocx(pid, outDir, "127.0.0.1")),
  generatePDF: (pid, outDir) => call(() => A().GenerateReportPDF(pid, outDir, "127.0.0.1")),
  generateExcel: (pid, outDir) => call(() => A().GenerateReportExcel(pid, outDir, "127.0.0.1")),
  listReportHistory: (pid) => call(() => A().ListReportHistory(pid)),
  saveFileDialog: (name) => call(() => A().SaveFileDialog(name)),
  openFile: (path) => call(() => A().OpenFile(path)),
  openFolder: (path) => call(() => A().OpenFolder(path)),

  // F3：NVD / Web 探测 / 组件 / 规则包
  importNVD: (path) => call(() => A().ImportNVDFile(path, "127.0.0.1")),
  queryNVD: (product, version) => call(() => A().QueryNVD(product, version)),
  nvdCount: () => call(() => A().NVDCount()),
  runWebVulnScan: (pid, url, scope) => call(() => A().RunWebVulnScan(pid, url, scope, "127.0.0.1")),
  listComponents: () => call(() => A().ListComponents()),
  verifyRulesPack: () => call(() => A().VerifyRulesPack()),

  // 深度工具链（engines/depth 四件套）
  listDepthEngines: () => call(() => A().ListDepthEngines()),
  runDepthEngine: (pid, engineID, filePath) =>
    call(() => A().RunDepthEngine(pid, engineID, filePath, "127.0.0.1")),

  // 取证包 / 交付包 / 规则包
  exportEvidencePackage: (pid, sources, outPath, password) =>
    call(() => A().ExportEvidencePackage(pid, sources, outPath, password, null)),
  verifyEvidencePackage: (path, password) => call(() => A().VerifyEvidencePackage(path, password)),
  exportDeliveryBundle: (pid, sources, outDir, password) =>
    call(() => A().ExportDeliveryBundle(pid, sources, outDir, password, "127.0.0.1")),
  rulePackGenerateKeypair: (priv, pub, bits) => call(() => A().RulePackGenerateKeypair(priv, pub, bits || 2048)),
  rulePackBuild: (name, version, files, outZip, priv, pub, includePublic) =>
    call(() => A().RulePackBuild(name, version, files, outZip, priv, pub, !!includePublic)),
  rulePackVerify: (zipPath, keyPath, rulesDir) => call(() => A().RulePackVerify(zipPath, keyPath || "", rulesDir || "")),
  rulePackInstall: (zipPath, rulesDir, keyPath) => call(() => A().RulePackInstall(zipPath, rulesDir || "", keyPath || "")),
  rulePackRollback: (rulesDir) => call(() => A().RulePackRollback(rulesDir || "")),
  rulePackStatus: (rulesDir) => call(() => A().RulePackStatus(rulesDir || "")),

  // NVD 扩展（KEV/CNVD）
  importKEV: (path) => call(() => A().ImportKEVFile(path, "127.0.0.1")),
  importCNVD: (path) => call(() => A().ImportCNVDFile(path, "127.0.0.1")),
  listNVDEntries: (keyword, limit) => call(() => A().ListNVDEntries(keyword || "", limit || 100)),

  // 矩阵 / 基线对比
  exportCommMatrix: (pid, outPath) => call(() => A().ExportCommMatrix(pid, outPath, "127.0.0.1")),
  exportSnapshotDiff: (pid, importA, importB, outPath) =>
    call(() => A().ExportSnapshotDiff(pid, importA, importB, outPath, "127.0.0.1")),

  // 报告预览/编辑 + 数据流图
  getReportPreview: (pid) => call(() => A().GetReportPreview(pid)),
  saveReportEdit: (pid, chapter, content) => call(() => A().SaveReportEdit(pid, chapter, content, "127.0.0.1")),
  getFlowDiagram: (pid) => call(() => A().GetFlowDiagram(pid)),
  saveFlowDiagram: (pid, title, nodes, edges) =>
    call(() => A().SaveFlowDiagram(pid, title, JSON.stringify(nodes), JSON.stringify(edges), "127.0.0.1")),

  // 仪表盘统计
  dashboardStats: () => call(() => A().GetDashboardStats()),

  // 访谈生成风险 / 审计哈希链校验
  generateRisksFromInterview: (pid) => call(() => A().GenerateRisksFromInterview(pid, "127.0.0.1")),
  generateRisksFromAllSources: (pid) => call(() => A().GenerateRisksFromAllSources(pid, "127.0.0.1")),
  verifyAuditChain: () => call(() => A().VerifyAuditChain()),

  // 基础信息（评估主体 16 字段）/ 调研问卷 / 数据资产台账 / 底稿导出
  updateProjectBasicInfo: (p) => call(() => A().UpdateProjectBasicInfo(p, "127.0.0.1")),
  getSurveyData: (pid) => call(() => A().GetSurveyData(pid)),
  saveSurveyRecord: (pid, kind, record) => call(() => A().SaveSurveyRecord(pid, kind, record, "127.0.0.1")),
  deleteSurveyRecord: (pid, kind, id) => call(() => A().DeleteSurveyRecord(pid, kind, id, "127.0.0.1")),
  listAssetRows: (pid, kind) => call(() => A().ListAssetRows(pid, kind)),
  saveAssetRow: (pid, kind, row) => call(() => A().SaveAssetRow(pid, kind, row, "127.0.0.1")),
  deleteAssetRow: (pid, kind, id) => call(() => A().DeleteAssetRow(pid, kind, id, "127.0.0.1")),
  exportAssetCSV: (pid, outPath) => call(() => A().ExportAssetCSV(pid, outPath, "127.0.0.1")),
  exportInterviewWorksheet: (pid, outPath) => call(() => A().ExportInterviewWorksheet(pid, outPath, "127.0.0.1")),
  exportAllInterviewWorksheet: (pid, outPath) => call(() => A().ExportAllInterviewWorksheet(pid, outPath, "127.0.0.1")),
  importInterviewWorksheet: (pid, filePath) => call(() => A().ImportInterviewWorksheet(pid, filePath, "127.0.0.1")),
  exportEnterpriseOutline: (pid, outPath) => call(() => A().ExportEnterpriseOutline(pid, outPath, "127.0.0.1")),
  exportSystemChecklist: (pid, outPath) => call(() => A().ExportSystemChecklist(pid, outPath, "127.0.0.1")),
  exportEnterpriseOutlineXlsx: (pid, outPath) => call(() => A().ExportEnterpriseOutlineXlsx(pid, outPath, "127.0.0.1")),
  exportSystemChecklistXlsx: (pid, outPath) => call(() => A().ExportSystemChecklistXlsx(pid, outPath, "127.0.0.1")),

  // GeoIP 导入 / 策略模板 / 批量编排
  importGeoipCSV: (blocks, regions, outPath) => call(() => A().ImportGeoipCSV(blocks, regions || "", outPath, "127.0.0.1")),
  getToolPolicy: () => call(() => A().GetToolPolicy()),
  saveToolPolicy: (cap, excludes) => call(() => A().SaveToolPolicy(cap, excludes || [], "127.0.0.1")),
  runBatchTasks: (pid, taskPath) => call(() => A().RunBatchTasks(pid, taskPath, "127.0.0.1")),

  // 差距闭环方案（WP2~WP10）
  listClassificationTemplates: () => call(() => A().ListClassificationTemplates()),
  recommendClassification: (tpl, field, hits) => call(() => A().RecommendClassification(tpl, field, hits || {})),
  saveClassificationDraft: (pid, tpl, name, category, hits) =>
    call(() => A().SaveClassificationDraft(pid, tpl, name, category, hits || {}, "127.0.0.1")),
  confirmClassification: (pid, id) => call(() => A().ConfirmClassification(pid, id, "127.0.0.1")),
  classificationConsistencyCheck: (pid) => call(() => A().ClassificationConsistencyCheck(pid)),
  listClassificationDrafts: (pid) => call(() => A().ListClassificationDrafts(pid)),
  deleteClassificationDraft: (pid, id) => call(() => A().DeleteClassificationDraft(pid, id, "127.0.0.1")),
  saveClassificationDraftRec: (pid, templateID, dataName, dataCategory) => call(() => A().SaveClassificationDraftRec(pid, templateID || "", dataName || "", dataCategory || "", "127.0.0.1")),
  listBannerFingerprints: () => call(() => A().ListBannerFingerprints()),
  nvdToDrafts: (pid) => call(() => A().NVDToDrafts(pid, "127.0.0.1")),
  generateAssessmentPlan: (pid, outPath) => call(() => A().GenerateAssessmentPlan(pid, outPath, "127.0.0.1")),
  suggestRiskSources: (assetType, activity, keywords) =>
    call(() => A().SuggestRiskSources(assetType || "", activity || "", keywords || [])),
  generateRiskFromSource: (pid, sourceID) => call(() => A().GenerateRiskFromSource(pid, sourceID, "127.0.0.1")),
  loadQuestionBank: (pid) => call(() => A().LoadQuestionBank(pid)),
  importQuestionBank: (path) => call(() => A().ImportQuestionBank(path, "127.0.0.1")),
  listDueReassessmentPlans: (today) => call(() => A().ListDueReassessmentPlans(today || "")),
  createReassessmentPlan: (pid, date, note) => call(() => A().CreateReassessmentPlan(pid, date, note, "127.0.0.1")),
  recomputeRisks: (pid) => call(() => A().RecomputeRisks(pid, "127.0.0.1")),
  archiveEvidence: (pid, sources, outPath, password) =>
    call(() => A().ArchiveEvidence(pid, sources, outPath, password, "127.0.0.1")),
  listReportTypes: () => call(() => A().ListReportTypes()),
  generateTypedReport: (pid, typ, outPath) => call(() => A().GenerateTypedReport(pid, typ, outPath, "127.0.0.1")),
  aiSuggestFieldLabels: (fields, hits) => call(() => A().SuggestFieldLabels(fields, hits || {})),
  aiConsistencyReport: (interviews, findings) => call(() => A().AIConsistencyReport(interviews || [], findings || [])),
  aiSuggestDisposal: (desc) => call(() => A().AISuggestDisposal(desc)),
  aiSummarizeReport: (texts, topN) => call(() => A().AISummarizeReport(texts || [], topN || 5)),
  rulePackCLI: () => call(() => A().Version()), // CLI 由命令行调用（见使用说明）

  // 第七轮：调度器 / 数据源枚举 / 资产评分 / 合规映射
  createScheduledJob: (pid, name, kind, target, intervalHrs, scope) =>
    call(() => A().CreateScheduledJob(pid, name, kind, target, intervalHrs || 168, scope || "", "127.0.0.1")),
  listScheduledJobs: (pid) => call(() => A().ListScheduledJobs(pid)),
  runDueScheduledJobs: () => call(() => A().RunDueScheduledJobs("127.0.0.1")),
  setScheduledJobEnabled: (id, enabled) => call(() => A().SetScheduledJobEnabled(id, enabled, "127.0.0.1")),
  deleteScheduledJob: (id) => call(() => A().DeleteScheduledJob(id, "127.0.0.1")),
  enumerateDataSource: (pid, req) => call(() => A().EnumerateDataSource(pid, req, "127.0.0.1")),
  getAssetRiskScores: (pid) => call(() => A().GetAssetRiskScores(pid, "127.0.0.1")),
  listComplianceStandards: () => call(() => A().ListComplianceStandards()),
  getComplianceReport: (pid) => call(() => A().GetComplianceReport(pid, "127.0.0.1")),
  mapItemCompliance: (itemCode) => call(() => A().MapItemCompliance(itemCode)),
  exportSurveyTemplate: (pid, kind, outPath) => call(() => A().ExportSurveyTemplate(pid, kind, outPath, "127.0.0.1")),
  exportSurveyData: (pid, kind, outPath) => call(() => A().ExportSurveyData(pid, kind, outPath, "127.0.0.1")),
  importSurveyCSV: (pid, kind, filePath) => call(() => A().ImportSurveyCSV(pid, kind, filePath, "127.0.0.1")),
  exportAssetTemplate: (pid, kind, outPath) => call(() => A().ExportAssetTemplate(pid, kind, outPath, "127.0.0.1")),
  exportAssetKindData: (pid, kind, outPath) => call(() => A().ExportAssetKindData(pid, kind, outPath, "127.0.0.1")),
  importAssetCSV: (pid, kind, filePath) => call(() => A().ImportAssetCSV(pid, kind, filePath, "127.0.0.1")),
  buildPrivacyGraph: (pid, grants) => call(() => A().BuildPrivacyGraph(pid, grants || [], "127.0.0.1")),
  getTrend: (pid, months) => call(() => A().GetTrend(pid, months || 12, "127.0.0.1")),
  nlpStatus: () => call(() => A().NLPStatus()),

  // NVD 在线同步 / 实时抓包
  syncNVDOnline: (products) => call(() => A().SyncNVDOnline(products, "127.0.0.1")),
  checkCaptureTool: () => call(() => A().CheckCaptureTool()),
  captureLive: (pid, iface, seconds, outPath, scope, analyze) =>
    call(() => A().CaptureLive(pid, iface, seconds, outPath, scope, "127.0.0.1", !!analyze)),
};

// 全局会话状态（简单响应式单例）
import { reactive } from "vue";

export const store = reactive({
  user: null,
  projectId: null,
  projects: [],
  page: "dashboard",
  riskTab: "identify",
  initialized: false,
  forceChangePassword: false, // 登录后强制改密引导（must_change_password=1）
});

export const HAZARD_NAMES = { 1: "低", 2: "中", 3: "较高", 4: "高", 5: "很高" };
export const LIKELIHOOD_NAMES = { 1: "低", 2: "中", 3: "高" };
export const RESULT_OPTIONS = ["符合", "部分符合", "不符合", "不适用"];
export const DIMENSIONS = ["数据安全管理", "数据处理活动", "数据安全技术", "个人信息保护"];
