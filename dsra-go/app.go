// app.go —— 前端绑定面（开发方案 2.2：最小接口面）。
//
// 会话管理：Login 后 App.currentUser 保存当前用户，所有绑定方法
// 从 a.currentUserID() 获取操作者（**不从前端传 userID**——Wails v2
// 生产模式 int64 参数绑定静默失败，且客户端传凭据属安全反模式）。
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"dsra-go/core"
	"dsra-go/aiassist"
	"dsra-go/crypto"
	"dsra-go/engines"
	"dsra-go/engines/layera"
	"dsra-go/engines/llm"
	"dsra-go/engines/privacygraph"
	"dsra-go/engines/compliance"
	"dsra-go/engines/risksource"
	"dsra-go/engines/layerb"
	"dsra-go/execution"
	"dsra-go/models"
	"dsra-go/repositories"
	"dsra-go/reportgen"
	"dsra-go/services"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

// svcMustChangeErr 透出服务层强制改密错误（避免 app 层直接依赖 services 私有语义重复）。
func svcMustChangeErr() error { return services.ErrMustChangePassword }



type App struct {
	ctx        context.Context
	svc        *services.Services
	// AUD-P1-11：svc/orch 在数据库恢复时被关闭并整体替换，读写需经 svcMu；
	// restoring 为真期间拒绝所有业务绑定调用。
	svcMu      sync.RWMutex
	restoring  atomic.Bool
	orch       *execution.Orchestrator
	engines    *engines.Registry
	rulesDirFn func() string
	sessionMu  sync.Mutex // 保护 currentUser（修复 P3：Wails 并发调用下数据竞争）
	currentUser *models.User
}

// services 读取服务指针（并发安全快照；AUD-P1-11）。
func (a *App) services() *services.Services {
	a.svcMu.RLock()
	defer a.svcMu.RUnlock()
	return a.svc
}

func (a *App) SetServices(s *services.Services) { a.svc = s }
func (a *App) Version() string                  { return Version }

// currentUserID 获取当前操作者 ID（Login 后有效；未登录返回 0）。
func (a *App) currentUserID() int64 {
	a.sessionMu.Lock()
	defer a.sessionMu.Unlock()
	if a.currentUser != nil {
		return a.currentUser.ID
	}
	return 0
}

// requireReady 服务初始化门禁（无登录要求）：仅用于登录/改密/对话框等
// 登录前必须可用的最低门槛绑定。
func (a *App) requireReady() error {
	a.svcMu.RLock()
	svc := a.svc
	a.svcMu.RUnlock()
	if svc == nil {
		return fmt.Errorf("服务未初始化")
	}
	if a.restoring.Load() {
		return fmt.Errorf("数据库恢复中，请稍后再试")
	}
	return nil
}

// sessionUser 会话快照读取（AUD-P1-10：所有 currentUser 读点统一走 sessionMu，
// 消除与 Login/Logout 加锁写的并发竞争）。
func (a *App) sessionUser() *models.User {
	a.sessionMu.Lock()
	defer a.sessionMu.Unlock()
	return a.currentUser
}

// requireLogin 服务就绪 + 已登录门禁（修复 P1：未登录/任意 JS 可执行业务操作）。
func (a *App) requireLogin() error {
	if err := a.requireReady(); err != nil {
		return err
	}
	if a.sessionUser() == nil {
		return fmt.Errorf("未登录")
	}
	return nil
}

// requireSvc 服务就绪 + 已登录（只读查询类基线；含登录但不拦强制改密态——
// 改密页需要读取自身信息）。
func (a *App) requireSvc() error {
	if err := a.requireLogin(); err != nil {
		return err
	}
	return nil
}

// requireAdmin 管理区绑定方法角色门禁（审计修复 #5：前端 adminOnly 隐藏菜单
// 不构成访问控制，后端须显式校验）。
func (a *App) requireAdmin() error {
	if err := a.requireSvc(); err != nil {
		return err
	}
	u := a.sessionUser()
	if u == nil {
		return fmt.Errorf("未登录")
	}
	// AUD-P2-13：强制改密口径与 requireOperational 对齐（管理员待改密态同样
	// 不得执行管理操作），消除角色门禁绕过业务封锁的缝隙。
	if u.MustChangePassword {
		return svcMustChangeErr()
	}
	if u.Role != "admin" {
		return fmt.Errorf("权限不足：该操作仅管理员可用")
	}
	return nil
}

// requireOperational 业务操作门禁：强制改密账户（must_change_password=1）
// 不得执行评估业务操作（审计修复 #4 落地）。
func (a *App) requireOperational() error {
	if err := a.requireSvc(); err != nil {
		return err
	}
	u := a.sessionUser()
	if u == nil {
		return fmt.Errorf("未登录")
	}
	if u.MustChangePassword {
		return svcMustChangeErr()
	}
	return nil
}

func (a *App) DatabaseStatus() string {
	// AUD-P3：用户数属配置面信息，与其他绑定统一登录基线。
	if err := a.requireSvc(); err != nil {
		return err.Error()
	}
	var users, items int
	_ = a.services().DB.QueryRow("SELECT COUNT(*) FROM users").Scan(&users)
	_ = a.services().DB.QueryRow("SELECT COUNT(*) FROM interview_items").Scan(&items)
	return fmt.Sprintf("数据库 OK（WAL/单写者）：用户 %d，评估项 %d", users, items)
}

func (a *App) SetLayerBEmitter(fn func(event string, payload any)) {
	if a.svc != nil {
		a.services().LayerB.SetEmitter(fn)
	}
}

func (a *App) ListEngineSpecs(layer string) []engines.EngineSpec {
	if a.engines == nil {
		return nil
	}
	return a.engines.List(layer)
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	if err := os.MkdirAll("data", 0o755); err != nil {
		fmt.Fprintln(os.Stderr, "创建数据目录失败:", err)
		return
	}
	dbPath := filepath.Join("data", "dsra-go.db")
	db, err := core.MustOpen(dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "数据库打开失败:", err)
		return
	}
	a.svc = services.New(db)
	if err := a.initServices(); err != nil {
		fmt.Fprintln(os.Stderr, "初始化失败:", err)
	}
}

// initServices 组装服务依赖（startup 与数据库恢复后重挂载共用）。
// 调用方须已设置 a.svc = services.New(db)。Bootstrap 失败不阻断装配
// （对齐 startup 原语义：错误返回给调用方处置）。
// 修复 P2：恢复成功后原先未重挂 orchestrator/emitter/engines，
	// 层次B扫描无法提交任务、前端收不到事件。
func (a *App) initServices() error {
	a.rulesDirFn = func() string {
		if v := os.Getenv("DSRA_RULES_DIR"); v != "" {
			return v
		}
		return "rules"
	}
	bootErr := a.services().Bootstrap("data")
	a.orch = execution.NewOrchestrator(2)
	a.services().LayerB.SetOrchestrator(a.orch)
	a.services().LayerB.SetRulesDirFn(a.rulesDirFn)
	a.services().LayerB.SetDBPath(filepath.Join("data", "dsra-go.db"))
	a.services().EvidenceImports.SetDBPath(filepath.Join("data", "dsra-go.db"))
	a.services().System.SetDBPath(filepath.Join("data", "dsra-go.db"))
	a.SetLayerBEmitter(func(event string, payload any) {
		runtime.EventsEmit(a.ctx, event, payload)
	})
	a.engines = engines.NewRegistry()
	_ = a.engines.Register(&layera.TechCheckFileEngine{RulesDir: a.rulesDirFn()})
	_ = a.engines.Register(&layera.SensitiveSampleEngine{RulesDir: a.rulesDirFn()})
	_ = a.engines.Register(&layera.CertInspectEngine{})
	_ = a.engines.Register(&layerb.DiscoveryEngine{})
	return bootErr
}

// ---------------------------------------------------------------------------
// 取证包（F：链式哈希 + AES .evi，对齐 Python evidence_package）
// ---------------------------------------------------------------------------

// ExportEvidencePackage 生成加密取证包（口令非空；meta 为项目/授权元信息）。
func (a *App) ExportEvidencePackage(projectID int64, sources []crypto.EVISource,
	outPath, password string, meta map[string]any) (string, error) {
	if err := a.requireOperational(); err != nil {
		return "", err
	}
	// AUD-P2-06：外发产物口令是唯一防线（EVI1 为 PBKDF2 口令派生，可离线爆破），
	// 服务端强制复杂度，杜绝 "1" 类弱口令直接打包。
	if err := services.ValidatePasswordComplexity(password); err != nil {
		return "", fmt.Errorf("取证包口令强度不足（交付物将承受离线爆破）：%w", err)
	}
	abs, err := crypto.BuildEVI(sources, outPath, password, meta)
	if err != nil {
		return "", err
	}
	a.services().Audits.Log(a.currentUserID(), "取证包导出", "证据材料",
		fmt.Sprintf("项目 %d 生成取证包 %s（%d 文件，AES-256-CBC + 链式哈希）",
			projectID, filepath.Base(abs), len(sources)), "成功", "")
	return abs, nil
}

// VerifyEvidencePackage 校验取证包（口令解密 + 逐文件哈希 + 链式哈希 + root_hash）。
func (a *App) VerifyEvidencePackage(path, password string) (crypto.EVIVerifyResult, error) {
	if err := a.requireSvc(); err != nil {
		return crypto.EVIVerifyResult{}, err
	}
	return crypto.VerifyEVI(path, password), nil
}

// ---------------------------------------------------------------------------
// 规则包全生命周期（E：sign/verify/install/rollback/keygen，对齐 Python rule_package）
// ---------------------------------------------------------------------------

// RulePackGenerateKeypair 生成 RSA 签名密钥对（PKCS#1 PEM）。
func (a *App) RulePackGenerateKeypair(privPath, pubPath string, bits int) (map[string]string, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	kp, err := crypto.GenerateRuleKeypair(privPath, pubPath, bits)
	if err != nil {
		return nil, err
	}
	a.services().Audits.Log(a.currentUserID(), "规则包密钥", "规则包",
		fmt.Sprintf("生成签名密钥对（RSA-%d）：%s", bits, pubPath), "成功", "")
	return kp, nil
}

// RulePackBuild 签名打包 rules 文件。
func (a *App) RulePackBuild(name, version string, files []string, outZip,
	privPath, pubPath string, includePublic bool) (string, error) {
	if err := a.requireAdmin(); err != nil {
		return "", err
	}
	abs, err := crypto.BuildRulePackage(name, version, files, outZip, privPath, pubPath, includePublic, "")
	if err != nil {
		return "", err
	}
	a.services().Audits.Log(a.currentUserID(), "规则包打包", "规则包",
		fmt.Sprintf("签名打包 %s（%d 文件）", filepath.Base(abs), len(files)), "成功", "")
	return abs, nil
}

// RulePackVerify 验签 + 逐文件哈希校验（keyPath 为空时用 包内公钥/信任锚）。
func (a *App) RulePackVerify(zipPath, keyPath, rulesDir string) (crypto.RuleVerifyResult, error) {
	if err := a.requireSvc(); err != nil {
		return crypto.RuleVerifyResult{}, err
	}
	if rulesDir == "" {
		rulesDir = a.rulesDirFn()
	}
	return crypto.VerifyRulePackage(zipPath, keyPath, filepath.Join(rulesDir, crypto.RuleTrustAnchor)), nil
}

// RulePackInstall 验签安装到 rules 目录（备份被覆盖文件）。
func (a *App) RulePackInstall(zipPath, rulesDir, keyPath string) (map[string]any, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	if rulesDir == "" {
		rulesDir = a.rulesDirFn()
	}
	report, err := crypto.InstallRulePackage(zipPath, rulesDir, keyPath)
	if err != nil {
		return nil, err
	}
	a.services().Audits.Log(a.currentUserID(), "规则包安装", "规则包",
		fmt.Sprintf("安装 %s（版本 %v，备份 %v）",
			report["name"], report["version"], report["backup_dir"]), "成功", "")
	return report, nil
}

// RulePackRollback 回滚到安装前状态。
func (a *App) RulePackRollback(rulesDir string) (map[string]any, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	if rulesDir == "" {
		rulesDir = a.rulesDirFn()
	}
	report, err := crypto.RollbackRulePackage(rulesDir)
	if err != nil {
		return nil, err
	}
	a.services().Audits.Log(a.currentUserID(), "规则包回滚", "规则包",
		fmt.Sprintf("恢复 %v / 删除 %v", report["restored"], report["removed"]), "成功", "")
	return report, nil
}

// RulePackStatus 规则包安装状态。
func (a *App) RulePackStatus(rulesDir string) (map[string]any, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	if rulesDir == "" {
		rulesDir = a.rulesDirFn()
	}
	return crypto.RulePackageStatus(rulesDir), nil
}

// ---------------------------------------------------------------------------
// 交付包（N4：manifest SHA-256 + 可口令 bundle.zip，对齐 Python tool_orchestrator）
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// GeoIP 导入 / 策略模板 / 批量编排 / NVD 在线同步 / 实时抓包
// ---------------------------------------------------------------------------

// ImportGeoipCSV 导入 GeoIP 区域表（模式 a：三列 CSV；模式 b：GeoLite2 blocks+locations）。
func (a *App) ImportGeoipCSV(blocksPath, regionsPath, outPath, ip string) (int, error) {
	if err := a.requireAdmin(); err != nil {
		return 0, err
	}
	return a.services().Geoip.ImportCSV(a.currentUserID(), blocksPath, regionsPath, outPath, ip)
}

// GetToolPolicy 读取深度核查策略模板。
func (a *App) GetToolPolicy() map[string]any {
	if err := a.requireSvc(); err != nil {
		return nil
	}
	policy := a.services().Policy.Get()
	return map[string]any{
		"probe_level_cap": policy.ProbeLevelCap,
		"threat_rule_excludes": policy.ThreatRuleExcludes,
	}
}

// SaveToolPolicy 保存策略模板（写审计）。
func (a *App) SaveToolPolicy(probeLevelCap string, threatRuleExcludes []string, ip string) error {
	if err := a.requireAdmin(); err != nil {
		return err
	}
	return a.services().Policy.Save(a.currentUserID(), services.ToolPolicy{
		ProbeLevelCap: probeLevelCap, ThreatRuleExcludes: threatRuleExcludes,
	}, ip)
}

// RunBatchTasks 执行批量任务单（tool_task JSON；授权门禁 + 并发 + 证据草批）。
func (a *App) RunBatchTasks(projectID int64, taskPath, ip string) (*services.BatchReport, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	return a.services().Batch.RunTaskFile(a.currentUserID(), projectID, taskPath, ip)
}

// SyncNVDOnline 在线同步 NVD（按组件 CPE 定向；需网络，限速 6.5s/请求）。
func (a *App) SyncNVDOnline(products []services.NVDSyncProduct, ip string) (*services.NVDSyncReport, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	return a.services().NVD.SyncOnline(a.currentUserID(), products, ip)
}

// CheckCaptureTool 探测实时抓包工具（tcpdump/dumpcap/tshark）。
func (a *App) CheckCaptureTool() services.CaptureToolInfo {
	if a.services() == nil {
		return services.CaptureToolInfo{}
	}
	return a.services().Capture.CheckTool()
}

// CaptureLive 实时抓包（委托外部工具；产物 pcap 可衔接离线解析；须授权凭证）。
func (a *App) CaptureLive(projectID int64, iface string, seconds int, outPath, scopeRef, ip string, analyze bool) (map[string]any, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	return a.services().Capture.CaptureLive(a.currentUserID(), projectID, iface, seconds, outPath, scopeRef, ip, analyze)
}

// ---------------------------------------------------------------------------
// 基础信息 / 调研问卷 / 数据资产台账（1:1 对齐 Python basic_info_widget / interview_widget）
// ---------------------------------------------------------------------------

// UpdateProjectBasicInfo 更新评估主体信息（16 字段全量，对齐 basic_info_widget 表单）。
func (a *App) UpdateProjectBasicInfo(p *models.Project, ip string) error {
	if err := a.requireOperational(); err != nil {
		return err
	}
	if p.ID == 0 || strings.TrimSpace(p.Name) == "" || strings.TrimSpace(p.Organization) == "" {
		return fmt.Errorf("项目 ID/名称/单位名称为必填项")
	}
	if err := a.services().Projects.UpdateBasicInfo(a.currentUserID(), p, ip); err != nil {
		return err
	}
	return nil
}

// GetSurveyData 调研问卷聚合读取（业务系统/分类分级/处理活动/措施/事件 五类）。
func (a *App) GetSurveyData(projectID int64) (map[string]any, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	// 项目存在性校验 + 聚合读取
	if _, err := a.services().Projects.Get(projectID); err != nil {
		return nil, fmt.Errorf("项目不存在: %w", err)
	}
	return a.services().Surveys.GetAll(projectID)
}

// SaveSurveyRecord 保存调研问卷记录（kind: business_system|data_classification|data_activity|security_measure|security_incident）。
func (a *App) SaveSurveyRecord(projectID int64, kind string, record map[string]any, ip string) (int64, error) {
	if err := a.requireOperational(); err != nil {
		return 0, err
	}
	id, err := a.services().Surveys.SaveRecord(a.currentUserID(), projectID, kind, record, ip)
	return id, err
}

// DeleteSurveyRecord 删除调研问卷记录。
func (a *App) DeleteSurveyRecord(projectID int64, kind string, id int64, ip string) error {
	if err := a.requireOperational(); err != nil {
		return err
	}
	return a.services().Surveys.DeleteRecord(a.currentUserID(), projectID, kind, id, ip)
}

// ListAssetRows 数据资产台账读取（kind: structured/unstructured/business_mapping/assignment/processing_scene/flow/security_measures）。
func (a *App) ListAssetRows(projectID int64, kind string) ([]map[string]any, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Assets.ListRows(projectID, kind)
}

// SaveAssetRow 保存数据资产台账行。
func (a *App) SaveAssetRow(projectID int64, kind string, row map[string]any, ip string) (int64, error) {
	if err := a.requireOperational(); err != nil {
		return 0, err
	}
	return a.services().Assets.SaveRow(a.currentUserID(), projectID, kind, row, ip)
}

// DeleteAssetRow 删除数据资产台账行。
func (a *App) DeleteAssetRow(projectID int64, kind string, id int64, ip string) error {
	if err := a.requireOperational(); err != nil {
		return err
	}
	return a.services().Assets.DeleteRow(a.currentUserID(), projectID, kind, id, ip)
}

// ExportAssetCSV 导出数据资产台账 CSV（7 段，Excel 可直接打开）。
func (a *App) ExportAssetCSV(projectID int64, outPath, ip string) (int, error) {
	if err := a.requireOperational(); err != nil {
		return 0, err
	}
	return a.services().Assets.ExportCSV(a.currentUserID(), projectID, outPath, ip)
}

// ExportAllInterviewWorksheet 全量判定填写表导出（四大项统一导出填写，用户需求项）。
func (a *App) ExportAllInterviewWorksheet(projectID int64, outPath, ip string) (int, error) {
	if err := a.requireSvc(); err != nil {
		return 0, err
	}
	return a.services().Interviews.ExportAllWorksheet(a.currentUserID(), projectID, outPath, ip)
}

// ListManualRuleSets 可用于现场核查的规则集列表。
func (a *App) ListManualRuleSets() ([]services.ManualRuleSetMeta, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().TechChecks.ListManualRuleSets()
}

// GenerateManualChecklist 由规则集生成现场核查清单（客户现场逐项核对，无需交原始文件）。
func (a *App) GenerateManualChecklist(projectID int64, fileName, ip string) (map[string]any, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	return a.services().TechChecks.GenerateManualChecklist(a.currentUserID(), projectID, fileName, ip)
}

// GetManualChecklist 读取现场核查清单（findings 透传）。
func (a *App) GetManualChecklist(resultID int64) (map[string]any, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().TechChecks.GetManualChecklist(resultID)
}

// SaveManualChecklist 保存现场核查填写结果（verdict 回写 findings）。
func (a *App) SaveManualChecklist(resultID int64, itemsJSON, ip string) (map[string]any, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	return a.services().TechChecks.SaveManualChecklist(a.currentUserID(), resultID, itemsJSON, ip)
}

// ExportEnterpriseOutlineXlsx 企业层面访谈提纲（xlsx + 判定下拉 + 判定默认空白，用户需求项）。
func (a *App) ExportEnterpriseOutlineXlsx(projectID int64, outPath, ip string) (int, error) {
	if err := a.requireSvc(); err != nil {
		return 0, err
	}
	return a.services().Interviews.ExportEnterpriseOutlineXlsx(a.currentUserID(), projectID, outPath, ip)
}

// ExportSystemChecklistXlsx 系统层面核查清单（xlsx + 判定下拉 + 判定默认空白，用户需求项）。
func (a *App) ExportSystemChecklistXlsx(projectID int64, outPath, ip string) (int, error) {
	if err := a.requireSvc(); err != nil {
		return 0, err
	}
	return a.services().Interviews.ExportSystemChecklistXlsx(a.currentUserID(), projectID, outPath, ip)
}

// ExportEnterpriseOutline 企业层面访谈提纲（用户需求项②）。
func (a *App) ExportEnterpriseOutline(projectID int64, outPath, ip string) (int, error) {
	if err := a.requireSvc(); err != nil {
		return 0, err
	}
	return a.services().Interviews.ExportEnterpriseOutline(a.currentUserID(), projectID, outPath, ip)
}

// ExportSystemChecklist 系统层面核查清单（用户需求项②）。
func (a *App) ExportSystemChecklist(projectID int64, outPath, ip string) (int, error) {
	if err := a.requireSvc(); err != nil {
		return 0, err
	}
	return a.services().Interviews.ExportSystemChecklist(a.currentUserID(), projectID, outPath, ip)
}

// ImportInterviewWorksheet 全量判定填写表导入（判定结果随导入生效，用户需求项）。
func (a *App) ImportInterviewWorksheet(projectID int64, filePath, ip string) (map[string]any, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	imported, skipped, warnings, err := a.services().Interviews.ImportWorksheet(a.currentUserID(), projectID, filePath, ip)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"imported": imported, "skipped": skipped, "warnings": warnings,
	}, nil
}

// ExportInterviewWorksheet 导出评估底稿（访谈结果 CSV，对齐 Python 导出评估底稿）。
func (a *App) ExportInterviewWorksheet(projectID int64, outPath, ip string) (int, error) {
	if err := a.requireSvc(); err != nil {
		return 0, err
	}
	return a.services().Interviews.ExportWorksheet(a.currentUserID(), projectID, outPath, ip)
}

// GenerateRisksFromInterview 从调研访谈结果批量生成风险（不符合/部分符合，去重入库）。
func (a *App) GenerateRisksFromInterview(projectID int64, ip string) (map[string]any, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	inserted, skipped, err := a.services().Risks.GenerateFromInterview(a.currentUserID(), projectID, ip)
	if err != nil {
		return nil, err
	}
	return map[string]any{"inserted": inserted, "skipped": skipped}, nil
}

// GenerateRisksFromAllSources 三源统一风险生成（管理访谈/文档查验/安全核查）。
func (a *App) GenerateRisksFromAllSources(projectID int64, ip string) (map[string]any, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	return a.services().Risks.GenerateFromAllSources(a.currentUserID(), projectID, ip)
}

// VerifyAuditChain 操作日志哈希链全链校验（O15）。
func (a *App) VerifyAuditChain() (*repositories.AuditChainVerifyResult, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Audits.VerifyChain()
}

// GenerateReportExcel 导出 Excel 报告（多工作表数据底稿）。
func (a *App) GenerateReportExcel(projectID int64, outDir, ip string) (string, error) {
	if err := a.requireOperational(); err != nil {
		return "", err
	}
	return a.services().Reports.GenerateExcel(a.currentUserID(), projectID, outDir, ip)
}

// BatchAnalyzeRisks 批量分析：对项目已有分析记录按现值重算（钳制语义与逐条一致）。
func (a *App) BatchAnalyzeRisks(projectID int64, ip string) (map[string]any, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	return a.services().Risks.BatchAnalyze(a.currentUserID(), projectID, ip)
}

// ---------------------------------------------------------------------------
// 差距闭环方案 WP2~WP10 绑定面
// ---------------------------------------------------------------------------

// ListClassificationTemplates 分类分级模板库（WP2 AC-005）。
func (a *App) ListClassificationTemplates() ([]*layera.ClassTemplate, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Classify.ListTemplates()
}

// ListClassificationDrafts 分类分级台账列表（评估主流程第 2 步页面）。
func (a *App) ListClassificationDrafts(projectID int64) ([]map[string]any, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Classify.ListClassificationDrafts(projectID)
}

// DeleteClassificationDraft 删除未确认草稿。
func (a *App) DeleteClassificationDraft(projectID, id int64, ip string) error {
	if err := a.requireOperational(); err != nil {
		return err
	}
	return a.services().Classify.DeleteClassificationDraft(a.currentUserID(), projectID, id, ip)
}

// SaveClassificationDraftRec 智能推荐定级并落草稿（返回推荐明细）。
func (a *App) SaveClassificationDraftRec(projectID int64, templateID, dataName, dataCategory string, ip string) (*services.ClassifyDraftResult, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	return a.services().Classify.SaveClassificationDraftWithRec(a.currentUserID(), projectID, templateID, dataName, dataCategory, map[string]int{}, ip)
}

// RecommendClassification 单字段推荐（WP2 AC-006）。
func (a *App) RecommendClassification(templateID, fieldName string, sampleHits map[string]int) (*layera.ClassRecommend, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Classify.RecommendForField(templateID, fieldName, sampleHits)
}

// SaveClassificationDraft 分类分级草稿落库（WP2 AC-007）。
func (a *App) SaveClassificationDraft(projectID int64, templateID, dataName, dataCategory string, sampleHits map[string]int, ip string) (int64, error) {
	if err := a.requireOperational(); err != nil {
		return 0, err
	}
	return a.services().Classify.SaveClassificationDraft(a.currentUserID(), projectID, templateID, dataName, dataCategory, sampleHits, ip)
}

// ConfirmClassification 分类草稿确认（WP2 AC-007）。
func (a *App) ConfirmClassification(projectID, id int64, ip string) error {
	if err := a.requireOperational(); err != nil {
		return err
	}
	return a.services().Classify.ConfirmClassification(a.currentUserID(), projectID, id, ip)
}

// ClassificationConsistencyCheck 访谈/台账一致性校验（WP2 AC-008）。
func (a *App) ClassificationConsistencyCheck(projectID int64) ([]layera.ConsistencyFinding, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Classify.ConsistencyCheck(projectID)
}

// ListBannerFingerprints HTTP 横幅指纹清单（WP3 AC-009）。
func (a *App) ListBannerFingerprints() ([]layerb.BannerFingerprint, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return layerb.ListBannerFingerprints(a.rulesDirFn())
}

// NVDToDrafts NVD/KEV → 风险草稿（WP3 AC-010）。
func (a *App) NVDToDrafts(projectID int64, ip string) (int, error) {
	if err := a.requireAdmin(); err != nil {
		return 0, err
	}
	return a.services().NVD.NVDToDrafts(a.currentUserID(), projectID, ip)
}

// GenerateAssessmentPlan 生成评估方案 Word（WP4 AC-012/013）。
func (a *App) GenerateAssessmentPlan(projectID int64, outPath, ip string) (string, error) {
	if err := a.requireOperational(); err != nil {
		return "", err
	}
	return a.services().Plan.GeneratePlan(a.currentUserID(), projectID, outPath, ip)
}

// SuggestRiskSources 风险源推荐（WP5 AC-015）。
func (a *App) SuggestRiskSources(assetType, activity string, keywords []string) ([]risksource.ScoredEntry, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().RiskSource.Suggest(assetType, activity, keywords)
}

// GenerateRiskFromSource 风险源条目 → 风险草稿（WP5，risk_source 引用知识库 id）。
func (a *App) GenerateRiskFromSource(projectID int64, sourceID, ip string) (int64, error) {
	if err := a.requireSvc(); err != nil {
		return 0, err
	}
	return a.services().RiskSource.GenerateFromSuggestion(a.currentUserID(), projectID, sourceID, ip)
}

// LoadQuestionBank 项目题库加载（WP6 AC-016）。
func (a *App) LoadQuestionBank(projectID int64) (map[string]any, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	stdID, items, err := a.services().Interviews.LoadQuestionBank(projectID)
	if err != nil {
		return nil, err
	}
	return map[string]any{"std_id": stdID, "items": items}, nil
}

// ImportQuestionBank 题库包导入（WP6 AC-017，校验失败不落库）。
func (a *App) ImportQuestionBank(path, ip string) (map[string]any, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	meta, errs, err := a.services().Interviews.ImportQuestionBank(a.currentUserID(), path, ip)
	if err != nil {
		return nil, err
	}
	return map[string]any{"meta": meta, "errors": errs}, nil
}

// ListDueReassessmentPlans 到期复评计划（WP7 AC-018 惰性计算）。
func (a *App) ListDueReassessmentPlans(today string) ([]repositories.ReassessmentPlan, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Reassess.DuePlans(today)
}

// CreateReassessmentPlan 创建复评计划（WP7）。
func (a *App) CreateReassessmentPlan(projectID int64, plannedDate, scopeNote, ip string) (int64, error) {
	if err := a.requireOperational(); err != nil {
		return 0, err
	}
	return a.services().Reassess.CreateReassessmentPlan(a.currentUserID(), projectID, plannedDate, scopeNote, ip)
}

// RecomputeRisks 整改完成自动复算（WP7 AC-019）。
func (a *App) RecomputeRisks(projectID int64, ip string) (map[string]any, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	return a.services().Reassess.RecomputeAndSnapshot(a.currentUserID(), projectID, ip)
}

// ArchiveEvidence 整改证据归档 DSRA-EVI1（WP7 AC-020）。
func (a *App) ArchiveEvidence(projectID int64, sources []crypto.EVISource, outPath, password, ip string) (string, error) {
	if err := a.requireOperational(); err != nil {
		return "", err
	}
	return a.services().Reassess.ArchiveEvidence(a.currentUserID(), projectID, sources, outPath, password, ip)
}

// ListReportTypes 四类型报告注册（WP8 AC-021）。
func (a *App) ListReportTypes() []reportgen.ReportTypeMeta {
	return reportgen.ReportTypes
}

// GenerateTypedReport 专项报告生成（WP8 AC-021）。
func (a *App) GenerateTypedReport(projectID int64, typ, outPath, ip string) (string, error) {
	if err := a.requireOperational(); err != nil {
		return "", err
	}
	return a.services().ReportTypeSvc.GenerateTypedReport(a.currentUserID(), projectID, typ, outPath, ip)
}

// SuggestFieldLabels AI 字段打标（WP10 AC-025/027）。
func (a *App) SuggestFieldLabels(fieldNames []string, sampleHits map[string]int) aiassist.AIResult {
	if err := a.requireOperational(); err != nil {
		return aiassist.AIResult{}
	}
	return a.services().AI.SuggestFieldLabels(fieldNames, sampleHits)
}

// AIConsistencyReport AI 一致性矛盾检测（WP10 AC-025/027）。
func (a *App) AIConsistencyReport(interviews []aiassist.InterviewRowForAI, findings []aiassist.TechFindingForAI) aiassist.AIResult {
	if err := a.requireOperational(); err != nil {
		return aiassist.AIResult{}
	}
	return a.services().AI.ConsistencyReport(interviews, findings)
}

// AISuggestDisposal AI 处置建议（WP10）。
func (a *App) AISuggestDisposal(riskDescription string) aiassist.AIResult {
	if err := a.requireOperational(); err != nil {
		return aiassist.AIResult{}
	}
	return a.services().AI.SuggestDisposal(riskDescription)
}

// AISummarizeReport AI 报告摘要（WP10）。
func (a *App) AISummarizeReport(sectionTexts []string, topN int) aiassist.AIResult {
	if err := a.requireOperational(); err != nil {
		return aiassist.AIResult{}
	}
	return a.services().AI.SummarizeReport(sectionTexts, topN)
}

// ---------------------------------------------------------------------------
// 第七轮差距修复绑定面：调度器 / 枚举 / 资产评分 / 合规映射
// ---------------------------------------------------------------------------

// CreateScheduledJob 新建发现任务调度（主动类须 scope_ref）。
func (a *App) CreateScheduledJob(projectID int64, name, kind, target string, intervalHrs int, scopeRef, ip string) (int64, error) {
	if err := a.requireAdmin(); err != nil {
		return 0, err
	}
	return a.services().Sched.Create(a.currentUserID(), projectID, name, kind, target, intervalHrs, scopeRef, ip)
}

// ListScheduledJobs 调度任务清单。
func (a *App) ListScheduledJobs(projectID int64) ([]repositories.ScheduledJob, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	return a.services().Sched.List(projectID)
}

// RunDueScheduledJobs 到期任务串行执行（惰性：仪表盘/启动时调用）。
func (a *App) RunDueScheduledJobs(ip string) ([]map[string]any, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	return a.services().Sched.RunDueJobs(a.currentUserID(), ip)
}

// SetScheduledJobEnabled 调度任务启停。
func (a *App) SetScheduledJobEnabled(id int64, enabled bool, ip string) error {
	if err := a.requireAdmin(); err != nil {
		return err
	}
	return a.services().Sched.SetEnabled(a.currentUserID(), id, enabled, ip)
}

// DeleteScheduledJob 删除调度任务。
func (a *App) DeleteScheduledJob(id int64, ip string) error {
	if err := a.requireAdmin(); err != nil {
		return err
	}
	return a.services().Sched.Delete(a.currentUserID(), id, ip)
}

// EnumerateDataSource 数据源自动枚举并转资产台账草稿（WP-第七轮 D-2）。
func (a *App) EnumerateDataSource(projectID int64, req services.EnumerationRequest, ip string) (map[string]any, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Enum.EnumerateAndDraft(a.currentUserID(), projectID, req, ip)
}

// GetAssetRiskScores 资产级风险聚合评分（WP-第七轮 C-6）。
func (a *App) GetAssetRiskScores(projectID int64, ip string) ([]services.AssetRiskScore, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().AssetScore.GetAssetRiskScores(a.currentUserID(), projectID, ip)
}

// ListComplianceStandards 合规标准清单（WP-第七轮 C-7）。
func (a *App) ListComplianceStandards() ([]compliance.Standard, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	m, err := a.services().Compliance.Load()
	if err != nil {
		return nil, err
	}
	return m.Standards, nil
}

// GetComplianceReport 合规映射视图（等保 2.0/DSMM/密码应用/数安法/个保法）。
func (a *App) GetComplianceReport(projectID int64, ip string) ([]compliance.ComplianceReportRow, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Compliance.Report(a.currentUserID(), projectID, ip)
}

// MapItemCompliance 单评估项合规映射。
func (a *App) MapItemCompliance(itemCode string) (*compliance.ComplianceHit, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	hit, _, err := a.services().Compliance.MapForItem(itemCode)
	return hit, err
}

// BuildPrivacyGraph 权限图谱构建（WP-第七轮 C-9：who has access to what）。
func (a *App) BuildPrivacyGraph(projectID int64, grants []privacygraph.GrantEntry, ip string) (*privacygraph.PrivilegeGraph, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().PrivGraph.Build(a.currentUserID(), projectID, grants, ip)
}

// GetTrend 跨评估趋势曲线（WP-第七轮 C-8；months 窗口 1-24）。
func (a *App) GetTrend(projectID int64, months int, ip string) (map[string]any, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	rep, err := a.services().Trend.GetTrendViaRepo(projectID, months)
	if err != nil {
		return nil, err
	}
	return map[string]any{"window_months": rep.WindowMonths, "points": rep.Points}, nil
}

// NLPStatus ML/NER sidecar 状态（INV-1 降级口径透明化）。
func (a *App) NLPStatus() map[string]any {
	dir := layera.NLPDefaultModelDir()
	return map[string]any{
		"model_dir": dir, "model_exists": dir != "",
		"enabled": dir != "",
		"note": "RoBERTa-wwm-ext 语义检测；sidecar 不可用时自动降级为纯规则（INV-1）",
	}
}

// ExportSurveyTemplate 导出台账空白填写模板（survey 五类 / asset 七类）。
func (a *App) ExportSurveyTemplate(projectID int64, kind, outPath, ip string) (int, error) {
	if err := a.requireSvc(); err != nil {
		return 0, err
	}
	return a.services().Surveys.ExportSurveyTemplate(a.currentUserID(), projectID, kind, outPath, ip)
}

// ExportSurveyData 导出台账数据 CSV（survey 五类）。
func (a *App) ExportSurveyData(projectID int64, kind, outPath, ip string) (int, error) {
	if err := a.requireSvc(); err != nil {
		return 0, err
	}
	return a.services().Surveys.ExportSurveyData(a.currentUserID(), projectID, kind, outPath, ip)
}

// ImportSurveyCSV 导入台账 CSV（survey 五类；逐行校验，失败行明细返回）。
func (a *App) ImportSurveyCSV(projectID int64, kind, filePath, ip string) (map[string]any, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	okCount, failLines, err := a.services().Surveys.ImportCSV(a.currentUserID(), projectID, kind, filePath, ip)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": okCount, "fail_lines": failLines}, nil
}

// ExportAssetTemplate 导出资产台账空白模板（asset 七类）。
func (a *App) ExportAssetTemplate(projectID int64, kind, outPath, ip string) (int, error) {
	if err := a.requireSvc(); err != nil {
		return 0, err
	}
	return a.services().Assets.ExportAssetTemplate(a.currentUserID(), projectID, kind, outPath, ip)
}

// ExportAssetKindData 导出单类资产台账数据 CSV。
func (a *App) ExportAssetKindData(projectID int64, kind, outPath, ip string) (int, error) {
	if err := a.requireSvc(); err != nil {
		return 0, err
	}
	return a.services().Assets.ExportKindData(a.currentUserID(), projectID, kind, outPath, ip)
}

// ImportAssetCSV 导入资产台账 CSV（asset 七类）。
func (a *App) ImportAssetCSV(projectID int64, kind, filePath, ip string) (map[string]any, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	okCount, failLines, err := a.services().Assets.ImportAssetCSV(a.currentUserID(), projectID, kind, filePath, ip)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ok": okCount, "fail_lines": failLines}, nil
}

// GetDashboardStats 仪表盘统计（风险分布/访谈进度/待复核数）。
func (a *App) GetDashboardStats() (*repositories.DashboardStats, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Stats.Dashboard()
}

// GetReportPreview 报告预览（装配数据 + 章节编辑 + 数据流图）。
func (a *App) GetReportPreview(projectID int64) (*services.ReportData, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Reports.Preview(projectID)
}

// SaveReportEdit 保存报告章节补充说明（渲染并入第 9 章）。
func (a *App) SaveReportEdit(projectID int64, chapter, content, ip string) error {
	if err := a.requireOperational(); err != nil {
		return err
	}
	return a.services().Reports.SaveEdit(a.currentUserID(), projectID, chapter, content, ip)
}

// GetFlowDiagram 读取数据流图（无图返回 nil）。
func (a *App) GetFlowDiagram(projectID int64) (*repositories.FlowDiagram, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Reports.GetFlowDiagram(projectID)
}

// SaveFlowDiagram 保存数据流图画布（报告 3.4 节呈现）。
func (a *App) SaveFlowDiagram(projectID int64, title, nodesJSON, edgesJSON, ip string) error {
	if err := a.requireOperational(); err != nil {
		return err
	}
	return a.services().Reports.SaveFlowDiagram(a.currentUserID(), projectID, title, nodesJSON, edgesJSON, ip)
}

// ExportCommMatrix 导出通信矩阵 CSV（网络服务段 + 数据资产段）。
func (a *App) ExportCommMatrix(projectID int64, outPath, ip string) (int, error) {
	if err := a.requireSvc(); err != nil {
		return 0, err
	}
	return a.services().Matrix.ExportCommMatrix(a.currentUserID(), projectID, outPath, ip)
}

// ExportSnapshotDiff 两次证据导入的基线对比 CSV。
func (a *App) ExportSnapshotDiff(projectID, importA, importB int64, outPath, ip string) (string, error) {
	if err := a.requireSvc(); err != nil {
		return "", err
	}
	return a.services().Matrix.ExportSnapshotDiff(a.currentUserID(), projectID, importA, importB, outPath, ip)
}

// ListDepthEngines 深度工具链引擎能力清单。
func (a *App) ListDepthEngines() []services.DepthEngineSpec {
	return a.services().Depth.ListEngines()
}

// RunDepthEngine 执行深度工具链引擎（结果入证据草批，须人工复核）。
func (a *App) RunDepthEngine(projectID int64, engineID, filePath, ip string) (map[string]any, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	importID, count, err := a.services().Depth.Run(a.currentUserID(), projectID, engineID, filePath, ip)
	if err != nil {
		return nil, err
	}
	return map[string]any{"evidence_import_id": importID, "findings": count}, nil
}

// ImportKEVFile 导入 CISA KEV 离线 JSON（在野利用标注）。
func (a *App) ImportKEVFile(path, ip string) (int, error) {
	// AUD-P2-13：与 ImportNVDFile/ImportCNVDFile 口径一致（管理员）。
	if err := a.requireAdmin(); err != nil {
		return 0, err
	}
	return a.services().NVD.ImportKEVFile(a.currentUserID(), path, ip)
}

// ImportCNVDFile 导入 CNVD/CNNVD 兼容文件（JSON/CSV）。
func (a *App) ImportCNVDFile(path, ip string) (int, error) {
	if err := a.requireAdmin(); err != nil {
		return 0, err
	}
	return a.services().NVD.ImportCNVDFile(a.currentUserID(), path, ip)
}

// ListNVDEntries 关键字检索漏洞库（编号/描述词）。
func (a *App) ListNVDEntries(keyword string, limit int) ([]repositories.NVDKeywordHit, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().NVD.ListByKeyword(keyword, limit)
}

// ExportDeliveryBundle 生成交付包：results/ + manifest.json + bundle.zip（口令可空）。
func (a *App) ExportDeliveryBundle(projectID int64, sources []services.BundleSource,
	outDir, password, ip string) (*services.BundleReport, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	// AUD-P2-06：选择了加密（口令非空）时服务端强制复杂度——ZipCrypto 为弱算法，
	// 弱口令等同无保护；空口令为明文模式（Encrypted=false 显式告知）不受此限。
	if password != "" {
		if err := services.ValidatePasswordComplexity(password); err != nil {
			return nil, fmt.Errorf("交付包口令强度不足：%w", err)
		}
	}
	return a.services().Bundle.ExportBundle(a.currentUserID(), projectID, sources, outDir, password, ip)
}

func (a *App) destroy() {
	if a.svc != nil {
		// 修复 P2：退出前回收 NLP/LLM sidecar 子进程（含已加载模型），
		// 防止孤儿进程驻留累积。
		a.services().Risks.ResetAI()
		// AUD-P1-12：分类分级 sidecar 同步回收。
		a.services().Classify.ResetNLP()
		_ = a.services().DB.Close()
	}
}

// ---------------------------------------------------------------------------
// 认证
// ---------------------------------------------------------------------------

type LoginResult struct {
	User *models.User `json:"user"`
	// MustChangePassword 冗余透出（前端登录后立即引导强制改密弹窗）。
	MustChangePassword bool `json:"must_change_password"`
}

func (a *App) Login(username, password, ip string) (*LoginResult, error) {
	if err := a.requireReady(); err != nil {
		return nil, err
	}
	u, err := a.services().Auth.Login(username, password, ip)
	if err != nil {
		return nil, err
	}
	a.sessionMu.Lock()
	a.currentUser = u
	a.sessionMu.Unlock()
	return &LoginResult{User: u, MustChangePassword: u.MustChangePassword}, nil
}

// Logout 登出（修复 P2：此前登出/闲置超时仅清前端状态，后端会话永不失效）。
func (a *App) Logout(ip string) error {
	a.sessionMu.Lock()
	u := a.currentUser
	a.currentUser = nil
	a.sessionMu.Unlock()
	if u != nil {
		if a.svc != nil {
			a.services().Audits.Log(u.ID, "登出", "认证", "用户登出系统", "成功", ip)
		}
	}
	return nil
}

func (a *App) ChangePassword(oldPassword, newPassword, ip string) error {
	if err := a.requireSvc(); err != nil {
		return err
	}
	if err := a.services().Auth.ChangePassword(a.currentUserID(), oldPassword, newPassword, ip); err != nil {
		return err
	}
	// 改密成功：刷新会话内用户状态（解除业务功能拦截）——持锁读旧指针，
	// 释放锁后拉取，再持锁校验指针未变才写回（AUD-P1-10）。
	a.sessionMu.Lock()
	old := a.currentUser
	a.sessionMu.Unlock()
	if old != nil {
		if u, gerr := a.services().Auth.GetUserByID(old.ID); gerr == nil {
			a.sessionMu.Lock()
			if a.currentUser == old {
				a.currentUser = u
			}
			a.sessionMu.Unlock()
		}
	}
	return nil
}

// ---------------------------------------------------------------------------
// 项目
// ---------------------------------------------------------------------------

// CreateProject 创建评估项目。
func (a *App) CreateProject(name, organization, ip string) (int64, error) {
	if err := a.requireOperational(); err != nil {
		return 0, err
	}
	if name == "" || organization == "" {
		return 0, fmt.Errorf("项目名称与单位名称为必填项")
	}
	return a.services().Projects.Create(a.currentUserID(), name, organization, ip)
}

func (a *App) ListProjects() ([]*models.Project, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Projects.List()
}

func (a *App) GetProject(id int64) (*models.Project, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Projects.Get(id)
}

func (a *App) DeleteProject(id int64, ip string) error {
	if err := a.requireOperational(); err != nil {
		return err
	}
	return a.services().Projects.SoftDelete(a.currentUserID(), id, ip)
}

func (a *App) AddTeamMember(m models.AssessmentTeamMember, ip string) (int64, error) {
	if err := a.requireOperational(); err != nil {
		return 0, err
	}
	return a.services().Projects.AddTeamMember(a.currentUserID(), &m, ip)
}

func (a *App) ListTeamMembers(projectID int64) ([]*models.AssessmentTeamMember, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Projects.ListTeamMembers(projectID)
}

func (a *App) RemoveTeamMember(projectID, memberID int64, ip string) error {
	if err := a.requireOperational(); err != nil {
		return err
	}
	return a.services().Projects.RemoveTeamMember(a.currentUserID(), projectID, memberID, ip)
}

// ---------------------------------------------------------------------------
// 调研访谈
// ---------------------------------------------------------------------------

func (a *App) ListInterviewItems(majorCategory string) ([]*models.InterviewItem, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Interviews.LoadItems(majorCategory)
}

func (a *App) GetInterviewResults(projectID int64) ([]*models.InterviewResult, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Interviews.GetResults(projectID)
}

func (a *App) SaveInterviewResults(projectID int64, resultsJSON, ip string) error {
	if err := a.requireOperational(); err != nil {
		return err
	}
	var results []models.InterviewResult
	if err := json.Unmarshal([]byte(resultsJSON), &results); err != nil {
		return fmt.Errorf("结果数据格式错误: %w", err)
	}
	return a.services().Interviews.SaveResults(a.currentUserID(), projectID, results, ip)
}

func (a *App) AddEvidence(projectID, resultID int64, srcPath, ip string) (*models.EvidenceMaterial, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	return a.services().Evidence.AddEvidence(a.currentUserID(), projectID, resultID, srcPath, ip)
}

func (a *App) ListEvidence(resultID int64) ([]*models.EvidenceMaterial, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Evidence.ListByResult(resultID)
}

// ---------------------------------------------------------------------------
// 风险
// ---------------------------------------------------------------------------

func (a *App) IdentifyRisk(risk models.Risk, ip string) (int64, error) {
	if err := a.requireOperational(); err != nil {
		return 0, err
	}
	risk.CreatedBy = a.currentUserID()
	return a.services().Risks.Identify(a.currentUserID(), &risk, ip)
}

func (a *App) ListRisks(projectID int64, dimension string) ([]*models.Risk, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Risks.List(projectID, dimension)
}

type AnalyzeOutcome = services.AnalysisOutcome

func (a *App) AnalyzeRisk(riskID int64, hazard, likelihood int, ip string) (*AnalyzeOutcome, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	return a.services().Risks.Analyze(a.currentUserID(), riskID, hazard, likelihood, ip)
}

// AnalyzeRisksBatch 批量评定（用户需求项：选大类 → 该大类每条风险同时评定）。
func (a *App) AnalyzeRisksBatch(riskIDs []int64, hazard, likelihood int, ip string) ([]*AnalyzeOutcome, error) {
	// AUD-P2-13：批量评定为写入型操作，与 AnalyzeRisk/AnalyzeRisksSmart 门禁对齐。
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	return a.services().Risks.AnalyzeBatch(a.currentUserID(), riskIDs, hazard, likelihood, ip)
}

// AnalyzeRisksSmart 智能评定（逐条 NLP/规则判定危害与可能性，草稿待复核）。
func (a *App) AnalyzeRisksSmart(riskIDs []int64, ip string) ([]*services.SmartOutcome, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	return a.services().Risks.AnalyzeBatchSmart(a.currentUserID(), riskIDs, ip)
}

// GenerateDisposalSuggestion AI 处置建议生成（LLM/风险源模板，返回文本待确认）。
func (a *App) GenerateDisposalSuggestion(riskID int64, ip string) (*services.DisposalAdvice, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Risks.GenerateDisposalSuggestion(a.currentUserID(), riskID, ip)
}

// RewriteRiskDescriptions AI 风险描述规范化对照（不改库）。
func (a *App) RewriteRiskDescriptions(riskIDs []int64, ip string) ([]*services.RewriteItem, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	return a.services().Risks.RewriteRiskDescriptions(a.currentUserID(), riskIDs, ip)
}

// ApplyRiskRewrite 应用单条改写（评估员勾选确认）。
func (a *App) ApplyRiskRewrite(riskID int64, newText, ip string) error {
	if err := a.requireOperational(); err != nil {
		return err
	}
	return a.services().Risks.ApplyRiskRewrite(a.currentUserID(), riskID, newText, ip)
}

// GenerateRiskNarrative L3：风险分析章叙述生成（返回文本待评估员确认写入章节）。
func (a *App) GenerateRiskNarrative(projectID int64, ip string) (*services.ReportAIText, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Risks.GenerateRiskNarrative(a.currentUserID(), projectID, ip)
}

// GenerateFindingsSummary L6：核查发现综述生成（返回文本待评估员确认写入章节）。
func (a *App) GenerateFindingsSummary(projectID int64, ip string) (*services.ReportAIText, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Risks.GenerateFindingsSummary(a.currentUserID(), projectID, ip)
}

// GetAIConfig AI 增强页配置读取（登录门禁 + API key 脱敏：
// 修复 P2——此前未登录可读明文 llm_api_key；返回掩码 "***"，保存时服务层
// 识别掩码保留原值，前端所见即所存不泄露）。
func (a *App) GetAIConfig() (services.AIConfig, error) {
	if err := a.requireSvc(); err != nil {
		return services.AIConfig{}, err
	}
	cfg := services.LoadAIConfig()
	if cfg.LLMAPIKey != "" {
		cfg.LLMAPIKey = "***"
	}
	return cfg, nil
}

// SaveAIConfig AI 模型配置保存（含模型目录校验/写审计/NLP 客户端重置）。
func (a *App) SaveAIConfig(cfg services.AIConfig, ip string) (services.AIConfig, error) {
	if err := a.requireAdmin(); err != nil {
		return cfg, err
	}
	out, err := a.services().Risks.SaveAIConfig(a.currentUserID(), cfg, ip)
	if err == nil {
		// AUD-P1-12：配置变更同步重置分类分级 sidecar（下次按新配置懒加载）。
		a.services().Classify.ResetNLP()
	}
	return out, err
}

// ListLLMModels 拉取 LLM 端点可用模型列表（GET /models，供 AI 增强页可选下拉）。
// 修复 P2：管理员门禁（未登录可驱动应用向任意 URL 发起请求，SSRF 跳板）。
func (a *App) ListLLMModels(apiBase, apiKey string) ([]string, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(apiBase) == "" {
		apiBase = services.LoadAIConfig().LLMEffectiveAPIBase()
	}
	return llm.ListModels(apiBase, apiKey, 15)
}

// TestLLMConnection LLM sidecar 连通性测试（真实启动 + 一次小生成）。
// 参数取前端当前输入值（所见即所测；空值回填默认）——修复：原先读已保存配置，
// 用户填新地址未保存时测试仍连旧地址（报 WinError 10061 默认 Ollama）。
func (a *App) TestLLMConnection(apiBase, model, apiKey string, timeoutSec int) map[string]any {
	if err := a.requireAdmin(); err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	var cfg services.AIConfig
	if strings.TrimSpace(apiBase) != "" || strings.TrimSpace(model) != "" || strings.TrimSpace(apiKey) != "" || timeoutSec > 0 {
		cfg = services.AIConfig{LLMAPIBase: apiBase, LLMModel: model, LLMAPIKey: apiKey, LLMTimeoutSec: timeoutSec}
	} else {
		cfg = services.LoadAIConfig() // 全空 → 用已保存配置（兼容程序化调用）
	}
	apiBase, model, apiKey, timeoutSec = cfg.LLMEffectiveFull()
	result := map[string]any{"api_base": apiBase, "model": model, "timeout_seconds": timeoutSec}
	c, err := llm.NewLLMClient(apiBase, model, apiKey, timeoutSec)
	if err != nil {
		result["ok"] = false
		result["error"] = err.Error()
		return result
	}
	defer c.Close()
	ok, reply, perr := c.Ping()
	result["ok"] = ok
	if perr != nil {
		result["error"] = perr.Error()
	} else {
		result["note"] = "sidecar + LLM 服务就绪，测试回复：" + reply
	}
	return result
}

// TestNLPConnection NLP sidecar 连通性测试（真实启动 + ping；首次加载约 20s）。
func (a *App) TestNLPConnection() map[string]any {
	if err := a.requireAdmin(); err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	dir := services.NLPModelDirFor(services.LoadAIConfig())
	result := map[string]any{"model_dir": dir}
	if dir == "" {
		result["ok"] = false
		result["error"] = "模型目录未找到（请在下方配置或放置 chinese-roberta-wwm-ext）"
		return result
	}
	c, err := layera.NewNLPClient(dir)
	if err != nil {
		result["ok"] = false
		result["error"] = err.Error()
		return result
	}
	defer c.Close()
	result["ok"] = !c.Disabled.Load()
	if c.Disabled.Load() {
		result["error"] = "sidecar 启动后不可用"
	} else {
		result["note"] = "sidecar 已成功启动并就绪（测试进程已释放）"
	}
	return result
}

func (a *App) ListRiskAnalysis(projectID int64) ([]*models.RiskAnalysis, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Risks.ListAnalysis(projectID)
}

func (a *App) SaveDisposal(d models.RiskDisposal, ip string) error {
	if err := a.requireOperational(); err != nil {
		return err
	}
	return a.services().Risks.SaveDisposal(a.currentUserID(), &d, ip)
}

func (a *App) GetDisposal(riskID int64) (*models.RiskDisposal, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Risks.GetDisposal(riskID)
}

// ---------------------------------------------------------------------------
// 技术核查
// ---------------------------------------------------------------------------

// RunTechCheck 技术核查（导入取证文件，adminOnly 页面）。
func (a *App) RunTechCheck(projectID int64, filePath, ip string) (*models.TechCheckResult, error) {
	// AUD-P2-13：技术核查与复核结论决定评估结论，收紧为管理员（前端 adminOnly 的后端落点）。
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	return a.services().TechChecks.RunFile(a.currentUserID(), projectID, filePath, ip)
}

func (a *App) ListTechChecks(projectID int64) ([]models.TechCheckResult, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().TechChecks.List(projectID)
}

func (a *App) ReviewTechCheck(id int64, status, ip string) error {
	// AUD-P2-13：同 RunTechCheck——复核确认收紧为管理员。
	if err := a.requireAdmin(); err != nil {
		return err
	}
	return a.services().TechChecks.Review(a.currentUserID(), id, status, ip)
}

// ---------------------------------------------------------------------------
// 对话框
// ---------------------------------------------------------------------------

func (a *App) OpenFileDialog() string {
	if a.ctx == nil {
		return ""
	}
	path, err := runtime.OpenFileDialog(a.ctx, runtime.OpenDialogOptions{Title: "选择文件"})
	if err != nil {
		return ""
	}
	return path
}

func (a *App) SaveFileDialog(defaultName string) string {
	if a.ctx == nil {
		return ""
	}
	path, err := runtime.SaveFileDialog(a.ctx, runtime.SaveDialogOptions{DefaultFilename: defaultName})
	if err != nil {
		return ""
	}
	return path
}

// ---------------------------------------------------------------------------
// 报告
// ---------------------------------------------------------------------------

// GenerateReportDocx 生成 Word 报告。
func (a *App) GenerateReportDocx(projectID int64, outDir, ip string) (string, error) {
	if err := a.requireOperational(); err != nil {
		return "", err
	}
	return a.services().Reports.GenerateDocx(a.currentUserID(), projectID, outDir, ip)
}

func (a *App) GenerateReportPDF(projectID int64, outDir, ip string) (string, error) {
	if err := a.requireOperational(); err != nil {
		return "", err
	}
	return a.services().Reports.GeneratePDF(a.currentUserID(), projectID, outDir, ip)
}

func (a *App) ListReportHistory(projectID int64) ([]repositories.ReportHistoryRecord, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().Reports.ListHistory(projectID)
}

// ---------------------------------------------------------------------------
// 系统管理
// ---------------------------------------------------------------------------

func (a *App) appDBPath() string { return filepath.Join("data", "dsra-go.db") }

// openableExt 可用系统默认程序打开的扩展名白名单（AUD-P3：OpenFile 是执行原语，
// .exe 等默认动作即执行；限定报告/证据类文档）。
var openableExt = map[string]bool{
	".docx": true, ".doc": true, ".pdf": true, ".xlsx": true, ".xls": true,
	".csv": true, ".txt": true, ".json": true, ".md": true, ".html": true, ".htm": true,
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true,
}

// OpenFile 用系统默认程序打开文件（报告/证据等）。
func (a *App) OpenFile(path string) error {
	// AUD-P3：登录基线 + 扩展名白名单（未登录 JS 可调用的执行原语）。
	if err := a.requireSvc(); err != nil {
		return err
	}
	if !openableExt[strings.ToLower(filepath.Ext(path))] {
		return fmt.Errorf("不支持打开该类型文件（%s）：仅限报告/证据类文档", filepath.Ext(path))
	}
	if _, err := os.Stat(path); err != nil {
		return fmt.Errorf("文件不存在: %s", path)
	}
	abs, _ := filepath.Abs(path)
	// 修复 P3：改用 rundll32 FileProtocolHandler——cmd /c start 的参数经 shell
	// 二次解析，路径含 & 等元字符时可被拆分注入；FileProtocolHandler 直传无解析。
	return exec.Command("rundll32", "url.dll,FileProtocolHandler", abs).Start()
}

// OpenFolder 在文件管理器中打开目录。
func (a *App) OpenFolder(dirPath string) error {
	// AUD-P3：登录基线（MkdirAll 副作用 + explorer 调用）。
	if err := a.requireSvc(); err != nil {
		return err
	}
	if err := os.MkdirAll(dirPath, 0o755); err != nil {
		return err
	}
	abs, _ := filepath.Abs(dirPath)
	return exec.Command("explorer", abs).Start()
}

func (a *App) BackupDatabase(backupPath, ip string) error {
	if err := a.requireAdmin(); err != nil {
		return err
	}
	return a.services().System.BackupDatabase(a.currentUserID(), backupPath, ip)
}

func (a *App) ValidateRestoreFile(path string) (*repositories.SQLiteValidationResult, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().System.ValidateBackup(path)
}

func (a *App) RestoreDatabase(backupPath, ip string) (*services.LegacyImportSummary, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	// AUD-P1-11：恢复全程互斥并拒绝其他业务调用；先停旧编排器，避免在途任务
	// 持有被关闭的旧连接。
	a.svcMu.Lock()
	defer a.svcMu.Unlock()
	a.restoring.Store(true)
	defer a.restoring.Store(false)
	if a.orch != nil {
		a.orch.Close()
	}
	res, err := a.services().System.ValidateBackup(backupPath)
	if err != nil {
		a.services().Audits.Log(a.currentUserID(), "恢复", "系统管理",
			fmt.Sprintf("数据库恢复校验失败（%s）：%v", backupPath, err), "失败", ip)
		return nil, err
	}
	cur, err := a.services().System.AutoBackupCurrent()
	if err != nil {
		return nil, fmt.Errorf("恢复前自动备份失败: %w", err)
	}
	if err := a.services().DB.Close(); err != nil {
		return nil, err
	}
	if err := a.services().System.ReplaceCurrentDB(backupPath); err != nil {
		// 修复 P2 状态机：回滚原库并完整重挂服务；不再吞错。
		rbErr := a.services().System.ReplaceCurrentDB(cur)
		svcOK := false
		if db2, e2 := core.MustOpen(a.appDBPath()); e2 == nil {
			a.svc = services.New(db2)
			svcOK = a.initServices() == nil
		} else {
			a.svc = nil // 诚实置空：后续绑定报“服务未初始化”，避免使用已关闭连接
		}
		if rbErr != nil {
			return nil, fmt.Errorf("替换数据库文件失败: %w；且回滚原库也失败（%v），请手动恢复备份 %s 后重启应用", err, rbErr, cur)
		}
		if !svcOK {
			return nil, fmt.Errorf("替换数据库文件失败: %w；已回滚原库但服务重建失败，请重启应用", err)
		}
		return nil, fmt.Errorf("替换数据库文件失败: %w；已回滚至恢复前状态", err)
	}
	db2, err := core.MustOpen(a.appDBPath())
	if err != nil {
		// 主库已被替换但打开失败：诚实置空（原实现留下已关闭连接的旧 svc，全部绑定报 database is closed 且无法自愈）
		a.svc = nil
		return nil, fmt.Errorf("恢复后数据库打开失败（可从恢复前备份 %s 手动恢复）: %w", cur, err)
	}
	a.svc = services.New(db2)
	if err := a.initServices(); err != nil {
		return nil, fmt.Errorf("恢复后服务初始化失败: %w", err)
	}
	out := &services.LegacyImportSummary{
		CurrentBackup: cur, Projects: res.Projects, Users: res.Users,
		InterviewItems: res.InterviewItems, HasLegacySchema: res.HasLegacySchema,
	}
	a.services().Audits.Log(a.currentUserID(), "恢复", "系统管理",
		fmt.Sprintf("数据库自 %s 恢复成功（项目 %d、用户 %d；恢复前备份：%s）",
			backupPath, out.Projects, out.Users, cur), "成功", ip)
	return out, nil
}

func (a *App) ExportAuditCSV(q AuditQuery, csvPath, ip string) error {
	if err := a.requireAdmin(); err != nil {
		return err
	}
	return a.services().System.ExportAuditCSV(a.currentUserID(), repositories.QueryLogQuery{
		UserID: q.UserID, OpType: q.OpType, Keyword: q.Keyword,
		Page: q.Page, PageSize: q.PageSize,
	}, csvPath, ip)
}

func (a *App) GetThresholds() services.Thresholds {
	// AUD-P3：登录基线统一。
	if err := a.requireSvc(); err != nil {
		return services.Thresholds{High: 15, Medium: 6}
	}
	if a.services() == nil {
		return services.Thresholds{High: 15, Medium: 6}
	}
	return a.services().System.GetThresholds()
}

func (a *App) SetThresholds(high, medium int, ip string) error {
	if err := a.requireAdmin(); err != nil {
		return err
	}
	return a.services().System.SetThresholds(a.currentUserID(), high, medium, ip)
}

func (a *App) GetLogRetentionDays() int {
	// AUD-P3：登录基线统一。
	if err := a.requireSvc(); err != nil {
		return 365
	}
	if a.services() == nil {
		return 365
	}
	return a.services().System.GetLogRetentionDays()
}

func (a *App) SetLogRetentionDays(days int, ip string) error {
	if err := a.requireAdmin(); err != nil {
		return err
	}
	return a.services().System.SetLogRetentionDays(a.currentUserID(), days, ip)
}

func (a *App) CleanupOrphanEvidence(daysOld int, ip string) (*services.CleanupResult, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	return a.services().System.CleanupOrphanEvidence(a.currentUserID(), daysOld, ip)
}

// ---------------------------------------------------------------------------
// 证据导入（F1）
// ---------------------------------------------------------------------------

// ImportEvidence 证据交换 JSON 导入（F1）。
func (a *App) ImportEvidence(projectID int64, jsonPath, ip string) (*services.ImportResult, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	return a.services().EvidenceImports.ImportFile(a.currentUserID(), projectID, jsonPath, ip)
}

func (a *App) ListEvidenceImports(projectID int64) ([]repositories.ImportRow, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().EvidenceImports.ListImports(projectID)
}

func (a *App) ListEvidenceFindings(projectID, importID int64, status string) ([]repositories.FindingRow, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().EvidenceImports.ListFindings(projectID, importID, status)
}

func (a *App) ReviewEvidenceFinding(findingID int64, status, ip string) (*models.Risk, error) {
	if err := a.requireOperational(); err != nil {
		return nil, err
	}
	return a.services().EvidenceImports.ReviewFinding(a.currentUserID(), findingID, status, ip)
}

func (a *App) ImportEvidenceAssets(importID int64, ip string) (int, error) {
	if err := a.requireOperational(); err != nil {
		return 0, err
	}
	return a.services().EvidenceImports.ImportAssets(a.currentUserID(), importID, ip)
}

// ---------------------------------------------------------------------------
// 层次 B 主动核查（F2）
// ---------------------------------------------------------------------------

// StartLayerBScan 发起层次 B 深度扫描（probeLevel: passive/standard/deep，空 = standard）。
func (a *App) StartLayerBScan(projectID int64, targets, scopeRef string, ports []int, ip, probeLevel string) (string, error) {
	if err := a.requireAdmin(); err != nil {
		return "", err
	}
	return a.services().LayerB.StartScan(a.currentUserID(), projectID, targets, scopeRef, ports, ip, probeLevel)
}

func (a *App) CancelLayerBScan(taskID string) bool {
	if a.services() == nil || a.orch == nil {
		return false
	}
	return a.services().LayerB.CancelScan(taskID)
}

func (a *App) ListWhitelistRules(projectID int64) ([]repositories.WhitelistRule, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	return a.services().LayerB.ListRules(projectID)
}

func (a *App) AddWhitelistRule(ruleType, pattern, note, ip string) (int64, error) {
	if err := a.requireAdmin(); err != nil {
		return 0, err
	}
	return a.services().LayerB.AddRule(a.currentUserID(), ruleType, pattern, note, ip)
}

func (a *App) DeleteWhitelistRule(id, projectID int64, ip string) error {
	if err := a.requireAdmin(); err != nil {
		return err
	}
	return a.services().LayerB.DeleteRule(a.currentUserID(), id, projectID, ip)
}

// ---------------------------------------------------------------------------
// F3：NVD / Web 探测 / 组件 / 规则包
// ---------------------------------------------------------------------------

func (a *App) ImportNVDFile(path, ip string) (int, error) {
	if err := a.requireAdmin(); err != nil {
		return 0, err
	}
	return a.services().NVD.ImportFile(a.currentUserID(), path, ip)
}

func (a *App) QueryNVD(product, version string) ([]repositories.CVEHit, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	return a.services().NVD.QueryCPE(product, version, 50)
}

func (a *App) NVDCount() (int, error) {
	if err := a.requireSvc(); err != nil {
		return 0, err
	}
	return a.services().NVD.Count()
}

func (a *App) RunWebVulnScan(projectID int64, baseURL, scopeRef, ip string) ([]engines.Finding, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(scopeRef) == "" {
		a.services().Audits.Log(a.currentUserID(), "授权确认", "Web漏洞探测",
			fmt.Sprintf("项目 %d 发起 Web 探测被拒绝：授权凭证缺失", projectID), "失败：未授权", ip)
		return nil, fmt.Errorf("未提供授权范围凭证：主动探测必须在书面授权范围内执行")
	}
	eng := &layerb.WebVulnEngine{}
	res, err := eng.Run(engines.RunContext{Target: baseURL})
	if err != nil {
		return nil, err
	}
	var rows []repositories.FindingRow
	for _, f := range res.Findings {
		rows = append(rows, repositories.FindingRow{
			RuleID: f.RuleID, Category: "vulnerability", ItemCode: f.ItemCode,
			Verdict: f.Verdict, SummaryText: f.Summary, DetailText: f.Detail,
		})
	}
	_, err = a.services().EvidenceImports.ImportInternal(a.currentUserID(), projectID,
		"Web漏洞探测 "+baseURL, rows, "[]", ip)
	if err != nil {
		return nil, err
	}
	return res.Findings, nil
}

func (a *App) ListComponents() ([]services.ComponentStatus, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	return a.services().Components.ListComponents()
}

func (a *App) VerifyRulesPack() ([]string, error) {
	if err := a.requireSvc(); err != nil {
		return nil, err
	}
	rulesDir := "rules"
	if a.rulesDirFn != nil {
		rulesDir = a.rulesDirFn()
	}
	return a.services().Components.VerifyRulesPack(rulesDir)
}

// ---------------------------------------------------------------------------
// 审计
// ---------------------------------------------------------------------------

type AuditQuery struct {
	UserID   int64  `json:"user_id"`
	OpType   string `json:"op_type"`
	Keyword  string `json:"keyword"`
	Page     int    `json:"page"`
	PageSize int    `json:"page_size"`
}

// AuditLogPage 审计日志分页结果（AUD-P1-05：Wails 绑定输出必须 ≤2，
// 三返回值会被 BoundMethod.Call 丢弃为 null）。
type AuditLogPage struct {
	Logs  []*models.OperationLog `json:"logs"`
	Total int                    `json:"total"`
}

func (a *App) ListAuditLogs(q AuditQuery) (*AuditLogPage, error) {
	if err := a.requireAdmin(); err != nil {
		return nil, err
	}
	logs, total, err := a.services().Audits.Query(repositories.QueryLogQuery{
		UserID: q.UserID, OpType: q.OpType, Keyword: q.Keyword,
		Page: q.Page, PageSize: q.PageSize,
	})
	if err != nil {
		return nil, err
	}
	return &AuditLogPage{Logs: logs, Total: total}, nil
}
