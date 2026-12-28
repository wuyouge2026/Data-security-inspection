// seedloan —— 小贷业务系统数据安全风险评估全流程演示数据生成器。
// 面向真实运行实例（cwd=发布目录，data/ 为业务库）：登录 → 项目/团队/基础信息
// → 业务系统/分类分级/处理活动/防护措施/安全事件 → 169 项访谈判定 + 佐证
// → 技术核查 → 风险识别（访谈+三源+手工）→ 风险分析 → 处置 → 复评计划 → 报告。
// 用法：cwd 切到发布目录后执行；口令经 SEED_ADMIN_PASSWORD 注入；
// SEED_PID>0 时为续跑模式（复用既有项目，仅补技术核查/报告/审计）。
package main

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	"os"
	"path/filepath"
	"strings"

	"dsra-go/core"
	"dsra-go/models"
	"dsra-go/repositories"
	"dsra-go/services"
)

const ip = "127.0.0.1"

var projectName = "信贷业务系统数据安全风险评估（2026年度）"

func main() {
	pw := os.Getenv("SEED_ADMIN_PASSWORD")
	if pw == "" {
		fatal("SEED_ADMIN_PASSWORD 未设置")
	}
	resumePID := int64(0)
	if os.Getenv("SEED_PID") != "" {
		fmt.Sscanf(os.Getenv("SEED_PID"), "%d", &resumePID)
	}
	techOnly := os.Getenv("SEED_MODE") == "tech"
	refineMode := os.Getenv("SEED_MODE") == "refine"
	assetsMode := os.Getenv("SEED_MODE") == "assets"
	extrasMode := os.Getenv("SEED_MODE") == "extras"

	db, err := core.MustOpen(filepath.Join("data", "dsra-go.db"))
	if err != nil {
		fatal("打开数据库: %v", err)
	}
	defer db.Close()
	svc := services.New(db)
	if err := svc.Bootstrap("data"); err != nil {
		fatal("bootstrap: %v", err)
	}

	user, err := svc.Auth.Login("admin", pw, ip)
	if err != nil {
		fatal("登录失败: %v", err)
	}
	fmt.Println("[1] 登录 OK  user =", user.Username)

	// ② 项目 + 基础信息（resume 模式复用既有项目，只补报告/审计）
	pid := resumePID
	if pid <= 0 {
		pid = fillAssessment(svc, user)
	} else if techOnly {
		runTechChecks(svc, user, pid)
		foldTechRisks(svc, user, pid)
	} else if refineMode {
		refineAll(svc, user, pid)
	} else if assetsMode {
		fillAssetLedger(svc, user, pid)
	} else if extrasMode {
		fillExtras(svc, user, pid)
	}

	// ⑬ 报告生成（xlsx 总表 + 主报告 docx/pdf + 技术核查/处置专项）
	outDir := filepath.Join("reports", "渝州小贷_信贷业务系统评估_20261217")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		fatal("报告目录: %v", err)
	}
	xlsx, err := svc.Reports.GenerateExcel(user.ID, pid, outDir, ip)
	if err != nil {
		fatal("Excel 报告: %v", err)
	}
	docx, err := svc.Reports.GenerateDocx(user.ID, pid, outDir, ip)
	if err != nil {
		fatal("主报告 docx: %v", err)
	}
	pdf, err := svc.Reports.GeneratePDF(user.ID, pid, outDir, ip)
	if err != nil {
		fatal("主报告 pdf: %v", err)
	}
	mk := func(typ string) string {
		p, err := svc.ReportTypeSvc.GenerateTypedReport(user.ID, pid, typ, outDir, ip)
		if err != nil {
			return "<生成失败: " + err.Error() + ">"
		}
		return p
	}
	tcRep := mk("tech_check")
	dpRep := mk("disposal")
	fmt.Println("[13] 报告生成 OK")
	fmt.Println("    xlsx:", xlsx)
	fmt.Println("    主报告 docx:", docx)
	fmt.Println("    主报告 pdf:", pdf)
	fmt.Println("    技术核查专项:", tcRep)
	fmt.Println("    处置专项:", dpRep)

	// ⑭ 审计链校验
	chain, err := svc.Audits.VerifyChain()
	if err != nil {
		fatal("审计校验: %v", err)
	}
	fmt.Printf("[14] 审计链校验  ok=%v total=%d broken_at=%d errors=%v\n",
		chain.OK, chain.Total, chain.BrokenAt, chain.Errors)

	fmt.Println("=== 项目ID:", pid, "===")
}

// fillAssessment 步骤②-⑫：项目建档 + 全量评估数据灌装。
func fillAssessment(svc *services.Services, user *models.User) int64 {
	// ② 项目 + 基础信息
	pid, err := svc.Projects.Create(user.ID, projectName, "重庆渝州数智小额贷款有限公司", ip)
	if err != nil {
		fatal("创建项目: %v", err)
	}
	err = svc.Projects.UpdateBasicInfo(user.ID, &models.Project{
		ID: pid, Name: projectName,
		Organization:     "重庆渝州数智小额贷款有限公司",
		OrganizationCode: "91500103MA5U00000X",
		Address:          "重庆市渝中区民生路 318 号渝商大厦 22 层",
		ContactPerson:    "周敏", ContactPhone: "023-6380****",
		DataSecurityOfficer: "周敏（合规部总经理）",
		PersonalInfoOfficer: "陈志强（科技部负责人）",
		OrganizationType:    "地方金融组织（小额贷款公司）",
		Industry:            "金融业—小额贷款服务",
		OperatingRegion:     "重庆市",
		ForeignCapital:      false,
		AssessmentStartDate: "2026-12-01",
		AssessmentEndDate:   "2026-12-17",
		AssessmentScope: "个人贷款业务核心系统、移动端贷款APP（Android/iOS）、催收外呼管理系统" +
			"及其支撑的数据处理活动（收集、存储、使用、加工、传输、提供、公开、删除），" +
			"覆盖约120万注册客户个人金融信息全生命周期处理。",
		AssessmentType:       "自评估",
		InvolvesImportantData: false,
		InvolvesCoreData:     false,
		InvolvesPersonalInfo: true,
		DataExit:             false,
	}, ip)
	if err != nil {
		fatal("基础信息: %v", err)
	}
	fmt.Println("[2] 项目 + 基础信息 OK  pid =", pid)

	// ③ 评估团队
	team := []models.AssessmentTeamMember{
		{ProjectID: pid, Name: "周敏", Department: "合规部", Position: "合规部总经理", Role: "组长"},
		{ProjectID: pid, Name: "陈志强", Department: "科技部", Position: "科技部负责人", Role: "评估师"},
		{ProjectID: pid, Name: "林芳", Department: "科技部", Position: "安全工程师", Role: "技术核查"},
		{ProjectID: pid, Name: "王浩", Department: "合规部", Position: "数据合规专员", Role: "报告编制"},
	}
	for i := range team {
		if _, err := svc.Projects.AddTeamMember(user.ID, &team[i], ip); err != nil {
			fatal("团队成员: %v", err)
		}
	}
	fmt.Println("[3] 团队 4 人 OK")

	// ④ 调研问卷五类记录
	save := func(kind string, rec map[string]any) {
		if _, err := svc.Surveys.SaveRecord(user.ID, pid, kind, rec, ip); err != nil {
			fatal("调研记录 %s: %v", kind, err)
		}
	}
	// 业务系统 ×3
	save("business_system", map[string]any{
		"name": "个人贷款业务核心系统", "description": "覆盖注册、授信、支用、贷后、还款全流程的信贷核心，Oracle 主备双机，应用集群 8 节点。",
		"data_types": "客户身份信息、银行卡信息、个人征信数据、借款申请与授信记录、放还款流水",
		"user_scale": "注册用户约120万，日活跃借款用户约4.5万，日均放款约3000笔"})
	save("business_system", map[string]any{
		"name": "移动端贷款APP（Android/iOS）", "description": "客户自助借款申请、签约、还款入口，集成人脸识别核身、运营商三要素、第三方支付 SDK 共 11 个。",
		"data_types": "手机号、身份证号、银行卡号、人脸照片、设备指纹、通讯录授权", "user_scale": "月活约38万"})
	save("business_system", map[string]any{
		"name": "催收外呼管理系统", "description": "逾期客户分案、外呼记录、催收工单管理，与 2 家催收外包机构数据接口对接。",
		"data_types": "逾期客户名单、欠款金额、联系电话、通话记录、承诺还款时间",
		"user_scale": "催收坐席 60 人，外包机构 2 家"})
	// 分类分级 ×10（JR/T 0197 金融分级 C1-C4）
	for _, c := range [][]string{
		{"客户身份信息（姓名/身份证号/人脸照片）", "客户信息", "C4", "约120万人，含人脸照片 210 万张", "核心库 loan_db.cust_info（主备+异地备份）"},
		{"客户银行卡号与绑定信息", "客户信息", "C3", "约95万张绑定卡", "核心库 loan_db.bank_card"},
		{"个人征信查询授权与征信报告", "客户信息", "C3", "存量征信报告约 68 万份", "征信同步服务（7 天滚动）+ 核心库归档"},
		{"借款申请与授信审批记录", "业务数据", "C3", "累计申请约 210 万笔", "核心库 loan_db.apply / approve"},
		{"电子借款合同", "业务数据", "C2", "存量合同约 135 万份", "合同服务 PDF 对象存储（MinIO）"},
		{"放款/还款交易流水", "业务数据", "C3", "累计流水约 180 万笔，日增约 3500 笔", "核心库 loan_db.txn（按月分区）"},
		{"逾期与催收记录", "业务数据", "C2", "存量催收工单约 12 万单", "催收系统 collect_db + 外包机构每日接口下发"},
		{"风控规则与反欺诈策略", "运营数据", "C3", "规则 480 条、模型 6 套", "风控平台 risk_engine 内网独立部署"},
		{"运营统计与监管报表", "运营数据", "C1", "日报/月报/监管报送报表", "报表平台（脱敏后）"},
		{"系统日志与安全审计记录", "运营数据", "C2", "日增约 8GB，留存 6 个月", "日志平台 ELK（集中）+ 数据库审计"},
	} {
		save("data_classification", map[string]any{
			"data_name": c[0], "data_category": c[1], "data_level": c[2],
			"data_volume": c[3], "storage_location": c[4]})
	}
	// 数据处理活动 ×8
	for _, a := range [][]string{
		{"收集", "客户注册与借款申请信息收集（APP 端表单+ OCR 识别身份证/银行卡）", "借款申请人",
			"姓名、身份证号、手机号、银行卡号、人脸照片", "贷款申请与实名核验", "隐私政策告知同意、借款合同授权条款"},
		{"收集", "人行征信查询（借款人签署征信授权书后经征信专线查询）", "借款申请人/存量客户",
			"征信报告（贷款审批、贷后管理用途）", "授信审批与贷后风险监测", "征信授权书、《征信业管理条例》许可"},
		{"存储", "核心数据库结构化存储（主备双机+异地灾备，RPO≤15min）", "全部客户",
			"C2-C4 级全部业务数据", "业务连续性与合规留存", "主备同步、每日全备+binlog、备份加密"},
		{"使用", "授信风控决策（申请评分/反欺诈规则/人工复核）与贷后监控", "借款申请人/存量客户",
			"申请数据、征信变量、行为数据", "授信定价与贷后风险预警", "风控平台内网隔离、决策留痕"},
		{"加工", "客户标签画像与分群（还款意愿、复贷概率等 26 个标签）", "存量客户",
			"还款行为、登录行为、催收反馈", "精细化运营与差异化催收", "标签平台仅内部使用、按角色鉴权"},
		{"传输", "第三方渠道对接：支付通道、短信通道、大数据风控服务商 API", "借款申请人",
			"银行卡号、手机号、身份要素、设备指纹", "支付打款、验证码下发、联合风控", "专线/API 网关、部分接口 TLS 加密"},
		{"提供", "逾期客户名单向催收外包机构下发及征信数据向人行上报", "逾期客户",
			"欠款金额、联系电话、还款承诺", "逾期催收、征信报送义务", "接口白名单、每日名单加密下发（部分明文）"},
		{"删除", "到期数据归档与销毁（留存期满后匿名化/物理销毁）", "全部客户",
			"超期业务数据", "履行最小留存义务", "制度有规定，清理执行记录不全"},
	} {
		save("data_activity", map[string]any{
			"activity_type": a[0], "activity_description": a[1], "data_subject": a[2],
			"data_content": a[3], "processing_purpose": a[4], "legal_basis": a[5],
			"security_measures": "见防护措施台账；缺口项在风险清单中列示"})
	}
	// 防护措施 ×10
	for _, m := range [][]string{
		{"网络安全", "边界防火墙+Web应用防火墙（WAF）", "已实施", "互联网出口双机，拦截 SQL 注入/CC 攻击，规则月度更新", "2026-11-20"},
		{"访问控制", "运维堡垒机+双因素认证", "已实施", "数据库/主机运维统一经堡垒机，短信 OTP 双因素，全程录屏审计", "2026-11-20"},
		{"传输加密", "全站 TLS1.2+ 与专线加密", "部分实施", "APP/网页 HTTPS 全覆盖；外包催收名单接口仍存在明文 HTTP 回调", "2026-12-05"},
		{"存储加密", "应用层敏感字段加密（身份证号/手机号 SM4）", "部分实施", "身份证号全量加密；征信报告、银行卡号部分历史表未加密", "2026-12-05"},
		{"脱敏", "展示层动态脱敏", "已实施", "客服/催收坐席手机号中间四位脱敏展示", "2026-11-20"},
		{"审计日志", "数据库审计+日志集中留存 6 个月", "已实施", "核心库全量 SQL 审计，ELK 集中检索，留存 180 天", "2026-11-20"},
		{"终端安全", "办公终端 DLP 与外发管控", "部分实施", "DLP 策略覆盖合规/科技部，业务部门尚未纳管", "2026-12-02"},
		{"权限管理", "细粒度权限与季度权限评审", "部分实施", "RBAC 已建；离职账号回收平均滞后 3-9 天", "2026-12-02"},
		{"备份恢复", "每日全备+异地备份（加密）", "已实施", "备份加密传输至同城灾备机房，恢复演练半年一次", "2026-10-15"},
		{"应急管理", "应急预案与年度演练", "部分实施", "有综合预案；数据泄露专项预案缺失，未开展专项演练", "2026-12-02"},
	} {
		save("security_measure", map[string]any{
			"measure_type": m[0], "measure_name": m[1], "implementation_status": m[2],
			"description": m[3], "evaluation_date": m[4]})
	}
	// 安全事件 ×2
	save("security_incident", map[string]any{
		"incident_name": "催收外包机构员工违规导出逾期客户名单", "incident_date": "2026-08-12",
		"incident_content": "外包催收员利用下发名单接口越权导出 2.3 万条逾期客户信息（姓名/欠款/电话）存放个人电脑，被 DLP 离线告警发现。",
		"incident_result":  "涉事员工已被外包机构辞退；公司终止该机构合作并重新招标；按监管要求向地方金融管理局报备；涉及客户逐一致函告知。",
		"handling_measures": "接口改为加密名单+按单取数；建立外包机构季度审计；全部外包账号口令轮换。"})
	save("security_incident", map[string]any{
		"incident_name": "第三方短信通道手机号明文传输引发诈骗短信投诉", "incident_date": "2025-11-03",
		"incident_content": "短信服务商回调接口使用明文 HTTP，手机号与验证码在传输链路被嗅探，3 名客户反映收到冒充放款通知的诈骗短信。",
		"incident_result":  "已完成服务商标识排查与 2 家通道切换，投诉客户补偿话费；同类接口排查 17 个，5 个待整改。",
		"handling_measures": "短信通道 HTTPS 化+号码脱敏 token 方案立项（进行中）。"})
	fmt.Println("[4] 调研记录 23 条 OK（业务系统3/分类分级10/活动8/措施10/事件2）")

	// ⑤ 智能分类分级：金融模板 + 样本推荐 → 草稿 → 确认
	templates, err := svc.Classify.ListTemplates()
	if err != nil || len(templates) == 0 {
		fatal("分类模板加载失败: %v（n=%d）", err, len(templates))
	}
	finTplID := templates[0].ID
	for _, t := range templates {
		if strings.Contains(t.ID, "finance") || strings.Contains(t.Name, "金融") {
			finTplID = t.ID
		}
	}
	drafts := []struct {
		name, cat string
		hits      map[string]int
	}{
		{"身份证号", "客户信息", map[string]int{"身份证号": 12000, "手机号": 12000}},
		{"银行卡号", "客户信息", map[string]int{"银行卡号": 95000}},
		{"客户手机号", "客户信息", map[string]int{"手机号": 12000}},
	}
	draftIDs := make([]int64, 0, len(drafts))
	for _, d := range drafts {
		id, err := svc.Classify.SaveClassificationDraft(user.ID, pid, finTplID, d.name, d.cat, d.hits, ip)
		if err != nil {
			fatal("分类草稿: %v", err)
		}
		draftIDs = append(draftIDs, id)
	}
	for _, id := range draftIDs {
		if err := svc.Classify.ConfirmClassification(user.ID, pid, id, ip); err != nil {
			fatal("分类确认: %v", err)
		}
	}
	fmt.Printf("[5] 智能分类分级 OK（金融模板 %s，草稿 %d 条并确认）\n", finTplID, len(draftIDs))

	// ⑥ 169 项访谈判定（确定性伪随机 + 业务画像规则）
	items, err := svc.Interviews.LoadItems("")
	if err != nil {
		fatal("访谈条目: %v", err)
	}
	results := make([]models.InterviewResult, 0, len(items))
	stat := map[string]int{}
	for _, it := range items {
		res, note := verdictFor(it)
		stat[res]++
		tt := "企业"
		if strings.Contains(it.Level, "系统") {
			tt = "业务系统"
		}
		results = append(results, models.InterviewResult{
			ItemID: it.ID, TargetType: tt, Result: res, Notes: note,
			CreatedBy: user.ID, UpdatedBy: user.ID})
	}
	if err := svc.Interviews.SaveResults(user.ID, pid, results, ip); err != nil {
		fatal("保存访谈判定: %v", err)
	}
	fmt.Printf("[6] 访谈判定 %d 项 OK  分布=%v\n", len(results), statStr(stat))

	// ⑦ 佐证材料 ×3（选取未达标项）
	saved, _ := svc.Interviews.GetResults(pid)
	evDir, err := os.MkdirTemp("", "dsra-evidence-*")
	if err != nil {
		fatal("临时目录: %v", err)
	}
	itemByID := map[int64]*models.InterviewItem{}
	for _, it := range items {
		itemByID[it.ID] = it
	}
	evFiles := []struct {
		name, content, match string
	}{
		{"数据分类分级管理办法V2.1_节选.md",
			"# 数据分类分级管理办法 V2.1（节选）\n\n第四条 公司数据按 JR/T 0197-2020 分为 C1-C4 四级……\n第七条 C3 级及以上数据存储应采取加密或等效控制措施……\n（注：2026年3月发布，营销标签数据尚未纳入分级范围）\n", "分级"},
		{"个人信息处理授权书模板_v3.md",
			"# 个人信息处理授权书（模板 v3）\n\n本人同意贵司为本人贷款申请及贷后管理之目的处理本人个人信息……\n委托第三方（催收机构）处理时无需另行授权（注：与 2026 版《个保法》指引要求逐项授权存在差距）\n", "授权"},
		{"催收外包数据安全协议_补充条款.txt",
			"催收外包数据安全补充协议（签署版要点）\n\n1. 乙方仅可处理甲方下发的当期催收名单，禁止留存、复制、二次加工；\n2. 甲方有权对乙方开展季度数据安全检查与飞行审计；\n3. 泄露事件 2 小时内报告甲方。（注：该条款为 2026-08 事件后新增，历史协议无安全条款）\n", "外包"},
	}
	nEv := 0
	for _, f := range evFiles {
		p := filepath.Join(evDir, f.name)
		if err := os.WriteFile(p, []byte(f.content), 0o600); err != nil {
			fatal("佐证文件: %v", err)
		}
		itemID := findItem(saved, itemByID, f.match)
		if itemID == 0 {
			continue
		}
		if _, err := svc.Evidence.AddEvidence(user.ID, pid, itemID, p, ip); err != nil {
			fatal("佐证上传: %v", err)
		}
		nEv++
	}
	fmt.Printf("[7] 佐证材料 %d 份 OK（加密存储+回读校验随上传完成）\n", nEv)

	runTechChecks(svc, user, pid)

	// ⑨ 风险识别：访谈自动 + 三源统一 + 手工 8 条
	ins1, skip1, err := svc.Risks.GenerateFromInterview(user.ID, pid, ip)
	if err != nil {
		fatal("访谈生成风险: %v", err)
	}
	allRes, err := svc.Risks.GenerateFromAllSources(user.ID, pid, ip)
	if err != nil {
		fatal("三源生成风险: %v", err)
	}
	manual := []*models.Risk{
		{RiskDimension: "数据安全技术", RiskCategory: "存储安全", RiskSource: "人工识别",
			AffectedAssets: "核心库 loan_db.cust_credit（征信报告归档表）、bank_card 表",
			CurrentMeasures: "身份证号应用层 SM4 加密；其余字段明文",
			RiskDescription: "C3 级个人征信报告与银行卡号在核心数据库部分历史表未加密存储，拖库或备份介质丢失可直接批量读取"},
		{RiskDimension: "数据处理活动", RiskCategory: "对外提供", RiskSource: "人工识别",
			AffectedAssets: "催收外呼管理系统、2 家催收外包机构",
			CurrentMeasures: "每日名单接口下发；2026-08 事件后补充安全协议",
			RiskDescription: "催收外包机构数据安全管控不足：历史协议无安全条款与审计权，名单接口曾发生越权导出事件"},
		{RiskDimension: "数据安全技术", RiskCategory: "传输安全", RiskSource: "人工识别",
			AffectedAssets: "短信通道对接服务、17 个第三方回调接口",
			CurrentMeasures: "部分接口 HTTPS；5 个明文接口待整改",
			RiskDescription: "手机号经第三方短信通道明文传输（HTTP 回调），2025-11 曾引发诈骗短信投诉"},
		{RiskDimension: "个人信息保护", RiskCategory: "告知同意", RiskSource: "人工识别",
			AffectedAssets: "移动端贷款 APP（11 个第三方 SDK）",
			CurrentMeasures: "隐私政策整体告知；SDK 清单未逐项披露",
			RiskDescription: "APP 隐私政策未逐项列明第三方 SDK 收集范围，部分 SDK 静默收集设备信息与剪贴板"},
		{RiskDimension: "数据处理活动", RiskCategory: "加工使用", RiskSource: "人工识别",
			AffectedAssets: "客户标签画像平台（26 个标签）",
			CurrentMeasures: "仅内部使用、角色鉴权",
			RiskDescription: "客户标签画像用于营销触达未提供便捷的退出渠道，超出借贷服务必要范围"},
		{RiskDimension: "数据安全管理", RiskCategory: "制度建设", RiskSource: "人工识别",
			AffectedAssets: "数据分类分级管理办法 V2.1、营销标签数据集",
			CurrentMeasures: "办法覆盖信贷主数据",
			RiskDescription: "数据分类分级制度未覆盖新增营销标签数据集，存在未定级数据处理活动"},
		{RiskDimension: "数据安全管理", RiskCategory: "账号管理", RiskSource: "技术核查",
			AffectedAssets: "核心系统 8 节点应用集群、运维堡垒机",
			CurrentMeasures: "RBAC + 季度评审",
			RiskDescription: "离职人员账号回收不及时（近半年 3 例超 7 天），存在离职后仍可访问客户数据窗口期"},
		{RiskDimension: "数据安全技术", RiskCategory: "测试环境", RiskSource: "人工识别",
			AffectedAssets: "测试环境 loan_test 库",
			CurrentMeasures: "人工申请+部分脱敏脚本",
			RiskDescription: "测试环境使用生产数据脱敏不彻底，客户姓名与手机号在测试库可明文查询"},
	}
	nManual := 0
	for _, r := range manual {
		r.ProjectID = pid
		if _, err := svc.Risks.Identify(user.ID, r, ip); err != nil {
			fatal("手工风险: %v", err)
		}
		nManual++
	}
	fmt.Printf("[9] 风险识别 OK  访谈生成 %d（跳过 %d）+ 三源 %v + 手工 %d\n",
		ins1, skip1, allRes, nManual)

	// ⑩ 风险分析：批量默认 + 逐条精调
	risks, err := svc.Risks.List(pid, "")
	if err != nil {
		fatal("风险列表: %v", err)
	}
	ids := make([]int64, 0, len(risks))
	for _, r := range risks {
		ids = append(ids, r.ID)
	}
	if _, err := svc.Risks.AnalyzeBatch(user.ID, ids, 3, 2, ip); err != nil {
		fatal("批量分析: %v", err)
	}
	lv := map[string][2]int{ // 关键词 →（危害 1-5，可能性 1-3；乘积≥15 为高）
		"未加密存储": {5, 3}, "征信报告与银行卡号": {5, 3},
		"催收外包机构数据安全管控不足": {5, 3},
		"手机号经第三方短信通道明文传输": {5, 3},
		"APP 隐私政策未逐项列明":   {3, 3},
		"测试环境使用生产数据脱敏不彻底": {4, 2},
		"营销触达未提供便捷的退出渠道":  {3, 2},
		"分类分级制度未覆盖":       {2, 2},
		"离职人员账号回收不及时":     {3, 2},
	}
	nHigh := 0
	for _, r := range risks {
		pair, ok := matchPair(r.RiskDescription, lv)
		if !ok {
			pair = [2]int{3, 2}
		}
		if out, err := svc.Risks.Analyze(user.ID, r.ID, pair[0], pair[1], ip); err != nil {
			fatal("精调分析: %v", err)
		} else if out.Level == "high" {
			nHigh++
		}
	}
	fmt.Printf("[10] 风险分析 OK  共 %d 条，高危 %d 条\n", len(risks), nHigh)

	// ⑪ 风险处置（按得分取前 4）
	als, _ := svc.Risks.ListAnalysis(pid)
	descOf := map[int64]string{}
	for _, r := range risks {
		descOf[r.ID] = r.RiskDescription
	}
	ranked := make([]rankedRisk, 0, len(als))
	for _, a := range als {
		ranked = append(ranked, rankedRisk{a.RiskID, descOf[a.RiskID], a.RiskScore})
	}
	sortScore(ranked)
	disp := []struct {
		key      string
		measure  string
		person   string
		deadline string
		pri      string
		resid    string
		recheck  string
	}{
		{"征信报告", "对核心库征信归档表与银行卡字段启用列级加密（SM4），密钥独立 KMS 管控，历史数据分批洗数", "陈志强", "2027-01-31", "高", "加密落地后剩余风险低", "中"},
		{"催收外包机构", "外包协议补充数据安全条款+季度审计权；名单接口改加密按单取数；建立外包准入与退出评估机制", "周敏", "2027-01-15", "高", "剩余风险低", "低"},
		{"手机号经第三方短信通道", "短信通道全面 HTTPS 化并上线号码脱敏 token；剩余 5 个明文接口限期整改", "陈志强", "2027-02-28", "高", "token 化完成前剩余风险中", "中"},
		{"脱敏不彻底", "测试环境统一接入静态脱敏平台，禁用生产直拷；建立测试数据申请与审计流程", "林芳", "2027-01-31", "中", "剩余风险低", "低"},
	}
	nDisp := 0
	for _, d := range disp {
		rid := matchRisk(ranked, d.key)
		if rid == 0 {
			continue
		}
		if err := svc.Risks.SaveDisposal(user.ID, &models.RiskDisposal{
			RiskID: rid, DisposalMeasures: d.measure, Priority: d.pri,
			ResponsiblePerson: d.person, Deadline: d.deadline,
			CompletionStatus: "in_progress", ResidualRisk: d.resid, RecheckLevel: d.recheck,
		}, ip); err != nil {
			fatal("处置保存: %v", err)
		}
		nDisp++
	}
	fmt.Printf("[11] 风险处置 %d 条 OK\n", nDisp)

	// ⑫ 复评计划 + 重算快照
	if _, err := svc.Reassess.CreateReassessmentPlan(user.ID, pid, "2027-04-30",
		"高风险项整改完成后开展专项复评（重点：存储加密/外包管控/传输加密）", ip); err != nil {
		fatal("复评计划: %v", err)
	}
	snap, err := svc.Reassess.RecomputeAndSnapshot(user.ID, pid, ip)
	if err != nil {
		fatal("重算快照: %v", err)
	}
	fmt.Println("[12] 复评计划 + 快照 OK ", snap)
	return pid
}

// runTechChecks 技术核查 ×3（真实取证文件：发布目录 → 仓库 testdata/golden）。
func runTechChecks(svc *services.Services, user *models.User, pid int64) {
	goldenDir := filepath.Join("..", "..", "testdata", "golden")
	nTc := 0
	for _, f := range []string{"tc_win_accounts.csv", "tc_mysql_accounts.csv", "tc_secedit.inf"} {
		p := filepath.Join(goldenDir, f)
		if _, err := os.Stat(p); err != nil {
			fmt.Println("  跳过技术核查文件", f, err)
			continue
		}
		res, err := svc.TechChecks.RunFile(user.ID, pid, p, ip)
		if err != nil {
			fatal("技术核查 %s: %v", f, err)
		}
		// 复核确认（INV-2：confirmed 后方可作为评估依据进入风险识别）
		if err := svc.TechChecks.Review(user.ID, res.ID, "confirmed", ip); err != nil {
			fatal("技术核查复核 %s: %v", f, err)
		}
		nTc++
	}
	fmt.Printf("[8] 技术核查 %d 项 OK（账户/数据库口令/安全策略基线）\n", nTc)
}

// foldTechRisks 技术核查发现并入风险库并补分析+快照（resume/tech 模式）。
func foldTechRisks(svc *services.Services, user *models.User, pid int64) {
	allRes, err := svc.Risks.GenerateFromAllSources(user.ID, pid, ip)
	if err != nil {
		fatal("三源生成风险: %v", err)
	}
	risks, err := svc.Risks.List(pid, "")
	if err != nil {
		fatal("风险列表: %v", err)
	}
	analyzed := map[int64]bool{}
	if als, err := svc.Risks.ListAnalysis(pid); err == nil {
		for _, a := range als {
			analyzed[a.RiskID] = true
		}
	}
	nNew := 0
	for _, r := range risks {
		if analyzed[r.ID] {
			continue
		}
		pair, ok := matchPair(r.RiskDescription, map[string][2]int{
			"口令": {3, 3}, "密码": {3, 3}, "账户": {3, 2}, "账号": {3, 2},
			"权限": {3, 2}, "锁定": {3, 2}, "审计": {2, 2},
		})
		if !ok {
			pair = [2]int{3, 2}
		}
		if _, err := svc.Risks.Analyze(user.ID, r.ID, pair[0], pair[1], ip); err != nil {
			fatal("技术风险分析: %v", err)
		}
		nNew++
	}
	if _, err := svc.Reassess.RecomputeAndSnapshot(user.ID, pid, ip); err != nil {
		fatal("重算快照: %v", err)
	}
	fmt.Printf("[9b] 三源并入 %v，新增技术风险 %d 条已分析+快照\n", allRes, nNew)
}

// fillAssetLedger 数据资产调研七类台账灌装（结构化/非结构化/业务映射/赋值/场景/流向/措施）。
func fillAssetLedger(svc *services.Services, user *models.User, pid int64) {
	saveRow := func(kind string, row map[string]any) {
		if _, err := svc.Assets.SaveRow(user.ID, pid, kind, row, ip); err != nil {
			fatal("资产台账 %s: %v", kind, err)
		}
	}
	// ① 结构化数据资产 ×10（field_description 含核心/重要标记 → DSPM 资产评分敏感度口径）
	for _, s := range [][]string{
		{"贷款核心系统", "loan_db", "cust_info", "customer_name", "客户姓名（核心数据）", "120万行", "陈志强"},
		{"贷款核心系统", "loan_db", "cust_info", "id_card_no", "身份证号·核心数据（应用层SM4加密）", "120万行", "陈志强"},
		{"贷款核心系统", "loan_db", "bank_card", "card_no", "绑定银行卡号·核心数据", "95万行", "陈志强"},
		{"贷款核心系统", "loan_db", "apply", "loan_amount", "借款申请金额（重要数据）", "210万行", "林芳"},
		{"贷款核心系统", "loan_db", "approve", "credit_score", "授信评分与审批结论·核心数据", "135万行", "林芳"},
		{"贷款核心系统", "loan_db", "txn", "txn_amount", "放款/还款流水金额·核心数据", "180万行", "赵鹏"},
		{"催收外呼管理系统", "collect_db", "case_pool", "contact_phone", "逾期客户联系电话·重要数据（坐席脱敏展示）", "12万行", "周敏"},
		{"风控平台", "risk_engine", "rule_config", "rule_expression", "反欺诈规则表达式·核心数据", "480行", "林芳"},
		{"征信同步服务", "rsync_db", "credit_report", "report_raw", "人行征信报告原文·核心数据（7天滚动）", "68万份", "周敏"},
		{"APP后端服务", "app_api", "device_fp", "fingerprint_hash", "设备指纹哈希（重要数据）", "210万行", "林芳"},
	} {
		saveRow("structured", map[string]any{"app_system": s[0], "database_name": s[1],
			"table_name": s[2], "field_name": s[3], "field_description": s[4],
			"data_volume": s[5], "data_owner": s[6]})
	}
	// ② 非结构化数据资产 ×6
	for _, u := range [][]string{
		{"电子借款合同", "MinIO对象存储/contract/", "PDF", "135万份/2.1TB", "王浩"},
		{"人脸核身照片", "MinIO对象存储/face/", "JPG", "210万张/860GB", "陈志强"},
		{"征信授权书影像", "MinIO对象存储/auth/", "PDF", "68万份/560GB", "周敏"},
		{"催收通话录音", "催收系统/recordings/", "WAV", "45万条/3.4TB", "周敏"},
		{"数据安全制度文件", "办公OA/制度库/", "DOCX", "86份/1.2GB", "周敏"},
		{"监管报送报表", "报表平台/export/", "XLSX", "月报36期/900MB", "王浩"},
	} {
		saveRow("unstructured", map[string]any{"file_name": u[0], "file_path": u[1],
			"file_format": u[2], "file_volume": u[3], "file_owner": u[4]})
	}
	// ③ 业务映射 ×8
	for _, b := range [][]string{
		{"贷款业务", "个人信贷", "贷款申请", "客户身份信息", "loan_db.cust_info"},
		{"贷款业务", "个人信贷", "实名核验", "人脸生物特征", "MinIO对象存储/face/"},
		{"贷款业务", "个人信贷", "征信查询", "征信报告", "rsync_db.credit_report"},
		{"贷款业务", "个人信贷", "放款还款", "银行卡信息", "loan_db.bank_card"},
		{"贷款业务", "个人信贷", "贷后催收", "逾期客户名单", "collect_db.case_pool"},
		{"贷款业务", "个人信贷", "反欺诈风控", "设备指纹/行为数据", "risk_engine.rule_config"},
		{"经营管理", "运营支持", "营销触达", "客户标签画像", "tag_platform.profile"},
		{"经营管理", "合规报送", "监管报送", "监管统计报表", "报表平台/export/"},
	} {
		saveRow("business_mapping", map[string]any{"business_category": b[0], "business_line": b[1],
			"business_activity": b[2], "business_info_name": b[3], "structured_mapping": b[4]})
	}
	// ④ 数据资产赋值 ×8
	for _, a := range [][]string{
		{"客户身份信息库", "DA-001", "陈志强", "生产数据中心A", "C4", "核心"},
		{"征信报告库", "DA-002", "周敏", "生产数据中心A", "C3", "核心"},
		{"交易流水库", "DA-003", "赵鹏", "生产数据中心A", "C3", "核心"},
		{"催收工单库", "DA-004", "周敏", "生产数据中心B", "C2", "重要"},
		{"合同影像库", "DA-005", "王浩", "生产数据中心B", "C2", "重要"},
		{"风控规则库", "DA-006", "林芳", "生产数据中心A", "C3", "核心"},
		{"标签画像库", "DA-007", "赵鹏", "分析环境", "C2", "重要"},
		{"日志审计库", "DA-008", "林芳", "日志平台", "C2", "一般"},
	} {
		saveRow("assignment", map[string]any{"data_name": a[0], "data_code": a[1],
			"data_owner": a[2], "location": a[3], "security_level": a[4], "importance_level": a[5]})
	}
	// ⑤ 数据处理场景 ×8
	for _, c := range [][]string{
		{"CJ-001", "贷款申请", "借款申请人", "生产环境（APP）", "收集+传输身份要素"},
		{"CJ-002", "实名核身", "借款申请人", "生产环境（APP+人脸SDK）", "收集人脸照片"},
		{"CJ-003", "授信审批", "风控经理", "生产环境（核心系统）", "使用征信数据决策"},
		{"CJ-004", "放款支付", "支付运营", "生产环境（支付通道）", "传输银行卡信息"},
		{"CJ-005", "贷后催收", "催收坐席/外包机构", "生产环境（催收系统）", "提供逾期名单"},
		{"CJ-006", "营销触达", "运营人员", "分析环境（标签平台）", "加工画像标签"},
		{"CJ-007", "监管报送", "合规专员", "办公环境（报送系统）", "提供监管数据"},
		{"CJ-008", "到期销毁", "运维人员", "生产+灾备环境", "删除超期数据"},
	} {
		saveRow("processing_scene", map[string]any{"scene_code": c[0], "business_activity": c[1],
			"subject": c[2], "environment": c[3], "data_processing_activity": c[4]})
	}
	// ⑥ 数据流向 ×8
	for _, f := range [][]string{
		{"移动端APP", "APP后端网关", "结构化（JSON）", "HTTPS/TLS1.3", "实时API"},
		{"APP后端", "贷款核心库", "结构化", "内网专线/加密中间件", "实时API"},
		{"贷款核心", "人行征信系统", "结构化（报文）", "征信专线前置机", "定时批量"},
		{"贷款核心", "第三方支付通道", "结构化（报文）", "HTTPS/签名加密", "实时API"},
		{"贷款核心", "短信通道服务商", "结构化（手机号）", "HTTP（待整改）", "实时API"},
		{"催收系统", "催收外包机构", "结构化（名单文件）", "SFTP加密", "每日批量"},
		{"贷款核心", "标签画像平台", "结构化（脱敏字段）", "内网API", "T+1同步"},
		{"核心库", "同城灾备机房", "结构化（备份集）", "加密专线", "每日备份"},
	} {
		saveRow("flow", map[string]any{"data_source": f[0], "data_destination": f[1],
			"data_structure": f[2], "exchange_protocol": f[3], "exchange_type": f[4]})
	}
	// ⑦ 资产安全措施 ×8
	for _, m := range [][]string{
		{"核心库敏感字段SM4加密", "ZC-001", "技术", "有效", "已落实"},
		{"征信归档表列级加密", "ZC-002", "技术", "无效", "未落实（整改项）"},
		{"外包名单SFTP加密下发", "ZC-003", "技术", "部分有效", "整改中"},
		{"坐席手机号动态脱敏", "ZC-004", "技术", "有效", "已落实"},
		{"备份加密与异地存储", "ZC-005", "技术", "有效", "已落实"},
		{"数据库SQL审计", "ZC-006", "技术", "有效", "已落实"},
		{"外包机构季度安全审计", "ZC-007", "管理", "部分有效", "整改中"},
		{"短信通道HTTPS改造", "ZC-008", "技术", "无效", "整改中"},
	} {
		saveRow("security_measures", map[string]any{"measure_name": m[0], "measure_code": m[1],
			"measure_type": m[2], "measure_effectiveness": m[3], "rectification_status": m[4]})
	}
	// 资产级风险聚合评分（DSPM 口径，写审计）
	scores, err := svc.AssetScore.GetAssetRiskScores(user.ID, pid, ip)
	if err != nil {
		fatal("资产评分: %v", err)
	}
	fmt.Printf("[4b] 数据资产台账 56 行 OK（结构化10/非结构化6/映射8/赋值8/场景8/流向8/措施8）\n")
	for _, s := range scores {
		fmt.Printf("     资产评分 %-16s score=%d level=%s\n", s.AppSystem, s.Score, s.Level)
	}
}

// fillExtras 补齐尚无数据的功能模块：证据导入/复核→风险、层次B 内部批次、
// 现场核查清单、调度任务、评估方案、通信矩阵、KEV 漏洞库（可选）。
func fillExtras(svc *services.Services, user *models.User, pid int64) {
	outDir := filepath.Join("reports", "渝州小贷_信贷业务系统评估_20261217")
	_ = os.MkdirAll(outDir, 0o755)

	// ① 证据导入三批次（敏感数据扫描/TLS 传输/安全基线）
	assetsA := []models.EvidenceAsset{
		{IP: "10.16.1.11", Services: []models.EvidenceAssetService{
			{Port: 3306, Type: "mysql"}, {Port: 8443, Type: "https"}, {Port: 22, Type: "ssh"}}},
		{IP: "10.16.1.12", Services: []models.EvidenceAssetService{
			{Port: 9000, Type: "minio"}, {Port: 22, Type: "ssh"}}},
		{IP: "10.16.2.21", Services: []models.EvidenceAssetService{
			{Port: 8080, Type: "http"}, {Port: 3307, Type: "mysql"}}},
	}
	type bdef struct {
		name   string
		bundle *models.EvidenceBundle
	}
	bundles := []bdef{
		{"证据批次A_敏感数据扫描_20261210.json", bundle("1.0", "DSRA-LayerA 敏感数据扫描", "2.0",
			"2026-12-10T09:30:00+08:00", "LOAN-2026-ASSESS-授权编号A-2026-11-28", "周敏",
			assetsA, []models.EvidenceFinding{
				finding("F-A-001", "sensitive_storage", "SENS-IDCARD", "3-2-1-001",
					target("10.16.1.11", 3306, "loan_db", "cust_credit"), "fail", "high",
					"征信报告归档表发现身份证号明文存储 6.8 万条，未加密字段 id_card_no", 68210,
					[]string{"样本1: 5101**********001X（已截脱）", "样本2: 5102**********002W（已截脱）"},
					"scan_20261210/loan_db.cust_credit.csv"),
				finding("F-A-002", "sensitive_storage", "SENS-BANKCARD", "3-5-1-002",
					target("10.16.1.11", 3306, "loan_db", "bank_card"), "fail", "high",
					"绑定卡表发现银行卡号明文 12.3 万条（2024 年前存量）", 123456,
					[]string{"样本: 6222**********1234（已截脱）"}, "scan_20261210/loan_db.bank_card.csv"),
				finding("F-A-003", "sensitive_storage", "SENS-MOBILE", "3-2-1-001",
					target("10.16.2.21", 3307, "loan_test", "copy_users"), "fail", "high",
					"测试库发现客户手机号明文 3.2 万条（生产直拷未脱敏）", 32450,
					[]string{"样本: 138****5678（已截脱）"}, "scan_20261210/loan_test.copy_users.csv"),
				finding("F-A-004", "sensitive_storage", "SENS-MOBILE", "3-2-1-001",
					target("10.16.1.11", 3306, "loan_db", "cust_info"), "partial", "medium",
					"客户表手机号 2026 年起 SM4 加密，2023-2025 存量 41 万条未洗数", 410220,
					nil, "scan_20261210/loan_db.cust_info.csv"),
				finding("F-A-005", "sensitive_storage", "SENS-EMAIL", "3-2-1-001",
					target("10.16.1.11", 3306, "loan_db", "cust_info"), "pass", "",
					"客户邮箱字段展示层脱敏与存储掩码均符合要求", 0, nil, ""),
				finding("F-A-006", "weak_password", "PWD-DB-STRONG", "3-1-2-003",
					target("10.16.1.11", 3306, "loan_db", ""), "pass", "",
					"核心库账号口令复杂度与定期轮换策略符合基线", 0, nil, ""),
			})},
		{"证据批次B_传输TLS核查_20261212.json", bundle("1.0", "DSRA-TLSProbe 传输核查", "1.5",
			"2026-12-12T14:00:00+08:00", "LOAN-2026-ASSESS-授权编号A-2026-11-28", "周敏",
			nil, []models.EvidenceFinding{
				finding("F-B-001", "tls", "TLS-HTTP-CALLBACK", "3-4-2-001",
					target("sms-gateway.thirdpay.cn", 80, "", ""), "fail", "high",
					"短信通道回调接口使用明文 HTTP 传输手机号与验证码", 0,
					[]string{"GET /callback?mobile=138****5678&code=**** HTTP/1.1"}, "pcap_20261212/sms_http.pcapng"),
				finding("F-B-002", "tls", "TLS-WEAK-CIPHER", "3-4-2-002",
					target("collect-outsource-a.cn", 22, "", ""), "fail", "medium",
					"催收外包名单 SFTP 启用 Arcfour 弱加密算法", 0, nil, "ssh_audit_20261212/outsource_a.txt"),
				finding("F-B-003", "tls", "TLS-OLD-VERSION", "3-4-2-003",
					target("pay-gateway.thirdpay.cn", 443, "", ""), "partial", "medium",
					"支付通道为兼容老终端开启 TLS1.0，存在降级风险", 0, nil, "ssl_scan_20261212/pay.txt"),
				finding("F-B-004", "tls", "TLS-MODERN", "3-4-2-003",
					target("app.yuzhoudai.com", 443, "", ""), "pass", "",
					"APP 网关启用 TLS1.3 与 HSTS，配置符合要求", 0, nil, ""),
			})},
		{"证据批次C_安全基线核查_20261213.json", bundle("1.0", "DSRA-Baseline 基线核查", "2.1",
			"2026-12-13T16:20:00+08:00", "LOAN-2026-ASSESS-授权编号A-2026-11-28", "周敏",
			nil, []models.EvidenceFinding{
				finding("F-C-001", "config_baseline", "ACCT-SHARED-LOGIN", "3-1-1-002",
					target("10.16.1.11", 22, "", ""), "fail", "high",
					"堡垒机发现共享账号 fj-collect01 由 3 名外包催收员共用，违反一人一号", 3,
					nil, "bastion_20261213/shared_accounts.csv"),
				finding("F-C-002", "config_baseline", "ACCT-LEAVE-REVOKE", "3-1-1-003",
					target("10.16.1.11", 22, "", ""), "fail", "high",
					"3 个离职员工账号超过 7 天未回收，仍可登录核心系统", 3,
					[]string{"lizhang01（离职 12 天）", "chenjj02（离职 9 天）", "wangl03（离职 8 天）"},
					"bastion_20261213/leave_accounts.csv"),
				finding("F-C-003", "config_baseline", "LOG-RETENTION-180D", "3-6-1-001",
					target("10.16.1.12", 5606, "", ""), "partial", "low",
					"日志留存 180 天达标，但灾备库日志未纳入集中审计", 0, nil, "log_audit_20261213/dr.txt"),
				finding("F-C-004", "config_baseline", "PWD-POLICY-90D", "3-1-2-001",
					target("10.16.1.11", 22, "", ""), "pass", "", "口令 90 天强制轮换策略已启用", 0, nil, ""),
				finding("F-C-005", "config_baseline", "LOGIN-LOCKOUT-5", "3-1-2-002",
					target("10.16.1.11", 22, "", ""), "pass", "", "连续失败 5 次锁定 30 分钟策略已启用", 0, nil, ""),
			})},
	}
	nFindings, nSkipped := 0, 0
	for _, b := range bundles {
		p := filepath.Join(os.TempDir(), b.name)
		writeJSON(p, b.bundle)
		res, err := svc.EvidenceImports.ImportFile(user.ID, pid, p, ip)
		if err != nil {
			fatal("证据导入 %s: %v", b.name, err)
		}
		nFindings += res.Findings
		nSkipped += res.Skipped
	}
	fmt.Printf("[E1] 证据导入 3 批次 OK  findings=%d skipped=%d（原始件加密留存）\n", nFindings, nSkipped)

	// ② 全量复核确认（fail/partial 自动生成风险，pass 记录已核对无风险）
	confirmAllPending(svc, user, pid)

	// ③ 层次B Web 探测内部批次
	webFindings := []repositories.FindingRow{
		{RuleID: "WEBVULN-INFO-LEAK", Category: "vulnerability", ItemCode: "3-4-1-001",
			Verdict: "fail", SeverityHint: "medium",
			SummaryText: "APP 网关 /actuator/env 接口未鉴权可访问，泄露数据库连接配置",
			DetailText: "layerb_web_20261214.txt#L42", TargetJSON: `{"host":"app.yuzhoudai.com","port":443}`},
		{RuleID: "WEBVULN-OPEN-API", Category: "vulnerability", ItemCode: "3-4-1-002",
			Verdict: "partial", SeverityHint: "medium",
			SummaryText: "短信回调接口缺少签名校验，可被伪造回调刷量",
			DetailText: "layerb_web_20261214.txt#L88", TargetJSON: `{"host":"sms-gateway.thirdpay.cn","port":80}`},
		{RuleID: "WEBVULN-HDR-SEC", Category: "config_baseline", ItemCode: "3-4-1-003",
			Verdict: "pass", SeverityHint: "",
			SummaryText: "APP 网关安全响应头（CSP/XFO/HSTS）配置完整", TargetJSON: `{"host":"app.yuzhoudai.com","port":443}`},
	}
	if _, err := svc.EvidenceImports.ImportInternal(user.ID, pid,
		"层次B主动核查-Web探测_20261214", webFindings, "", ip); err != nil {
		fatal("层次B内部批次: %v", err)
	}
	confirmAllPending(svc, user, pid)
	fmt.Println("[E3] 层次B Web 探测批次 3 条 OK（已复核）")

	// ④ 现场核查清单 ×2（生成 + 逐项判定）
	for _, rs := range []struct {
		file    string
		verdict func(i int) (string, string)
	}{
		{"account_windows.json", func(i int) (string, string) {
			switch h := hashMod(int64(i), 10); {
			case h < 2:
				return "不符合", "现场核对发现该账号口令永不过期/长期未使用未禁用"
			case h < 3:
				return "部分符合", "策略已配置但存在例外账号，未纳入例外审批"
			default:
				return "符合", ""
			}
		}},
		{"baseline_config_windows.json", func(i int) (string, string) {
			switch h := hashMod(int64(i+7), 10); {
			case h < 2:
				return "不符合", "基线项未生效，与制度要求不一致"
			case h < 4:
				return "部分符合", "部分服务器已生效，其余待整改"
			default:
				return "符合", ""
			}
		}},
	} {
		gen, err := svc.TechChecks.GenerateManualChecklist(user.ID, pid, rs.file, ip)
		if err != nil {
			fatal("生成清单 %s: %v", rs.file, err)
		}
		items, _ := gen["items"].([]map[string]any)
		out := make([]map[string]any, 0, len(items))
		for i, it := range items {
			v, note := rs.verdict(i)
			m := map[string]any{}
			for k, val := range it {
				m[k] = val
			}
			m["verdict"] = v
			m["detail"] = note
			out = append(out, m)
		}
		j, _ := json.Marshal(out)
		rid, _ := gen["result_id"].(int64)
		if _, err := svc.TechChecks.SaveManualChecklist(user.ID, rid, string(j), ip); err != nil {
			fatal("保存清单 %s: %v", rs.file, err)
		}
		fmt.Printf("[E4] 现场核查清单 %s：%d 项已判定\n", rs.file, len(out))
	}

	// ⑤ 调度任务 ×2 + 立即执行
	golden := filepath.Join("..", "..", "testdata", "golden")
	jobs := []struct{ name, kind, target string }{
		{"敏感数据周扫描-测试样例", "sensitive_scan", filepath.Join(golden, "sensitive_sample.csv")},
		{"数据库账号周核查", "tech_check", filepath.Join(golden, "tc_mysql_accounts.csv")},
	}
	for _, j := range jobs {
		if _, err := svc.Sched.Create(user.ID, pid, j.name, j.kind, j.target, 168, "", ip); err != nil {
			fatal("调度任务 %s: %v", j.name, err)
		}
	}
	runs, err := svc.Sched.RunDueJobs(user.ID, ip)
	if err != nil {
		fatal("调度执行: %v", err)
	}
	fmt.Printf("[E5] 调度任务 2 个 OK  立即执行 %d 个\n", len(runs))

	// ⑥ 评估方案 Word + 通信矩阵 CSV
	planPath, err := svc.Plan.GeneratePlan(user.ID, pid, outDir, ip)
	if err != nil {
		fatal("评估方案: %v", err)
	}
	mRows, err := svc.Matrix.ExportCommMatrix(user.ID, pid, filepath.Join(outDir, "通信矩阵_20261217.csv"), ip)
	if err != nil {
		fatal("通信矩阵: %v", err)
	}
	fmt.Println("[E6] 评估方案 Word:", planPath)
	fmt.Println("[E6] 通信矩阵 CSV:", mRows, "行")

	// ⑦ KEV 漏洞库导入（可选，环境变量提供文件）
	if kev := os.Getenv("KEV_PATH"); kev != "" {
		if _, err := os.Stat(kev); err == nil {
			n, err := svc.NVD.ImportKEVFile(user.ID, kev, ip)
			if err != nil {
				fmt.Println("[E7] KEV 导入失败:", err)
			} else {
				fmt.Printf("[E7] KEV 漏洞库导入 OK %d 条\n", n)
			}
		}
	}

	// ⑧ 证据导入新生成的风险并入分析 + 快照
	foldTechRisks(svc, user, pid)
}

// confirmAllPending 全量复核确认当前待复核 findings。
func confirmAllPending(svc *services.Services, user *models.User, pid int64) {
	pending, err := svc.EvidenceImports.ListFindings(pid, 0, "pending")
	if err != nil {
		fatal("待复核列表: %v", err)
	}
	n := 0
	for _, f := range pending {
		if _, err := svc.EvidenceImports.ReviewFinding(user.ID, f.ID, "confirmed", ip); err != nil {
			fatal("复核确认 %d: %v", f.ID, err)
		}
		n++
	}
	fmt.Printf("[E2] 证据复核确认 %d 条 OK（fail/partial 自动生成风险）\n", n)
}

// bundle 组装证据交换包。
func bundle(schema, product, version, generated, scope, confirmed string,
	assets []models.EvidenceAsset, findings []models.EvidenceFinding) *models.EvidenceBundle {
	return &models.EvidenceBundle{
		SchemaVersion: schema,
		Producer:      models.EvidenceProducer{Product: product, Version: version},
		GeneratedAt:   generated,
		Authorization: models.EvidenceAuthorization{ScopeRef: scope, ConfirmedBy: confirmed},
		Assets:        assets,
		Findings:      findings,
	}
}

func target(host string, port int, db, table string) *models.EvidenceTarget {
	return &models.EvidenceTarget{Host: host, Port: port, DB: db, Table: table}
}

func finding(findingID, category, ruleID, itemCode string, t *models.EvidenceTarget,
	verdict, severity, summary string, occurrences int, samples []string, rawRef string) models.EvidenceFinding {
	return models.EvidenceFinding{
		FindingID: findingID, Category: category, RuleID: ruleID, ItemCode: itemCode,
		Target: t, Verdict: verdict, SeverityHint: severity, EvidenceSummary: summary,
		Occurrences: occurrences, Samples: samples, RawRef: rawRef,
	}
}

func writeJSON(p string, v any) {
	raw, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		fatal("marshal %s: %v", p, err)
	}
	if err := os.WriteFile(p, raw, 0o600); err != nil {
		fatal("write %s: %v", p, err)
	}
}

// refineAll 重新精调全部风险等级（危害×可能性 + 标准矩阵），并重算快照。
func refineAll(svc *services.Services, user *models.User, pid int64) {
	risks, err := svc.Risks.List(pid, "")
	if err != nil {
		fatal("风险列表: %v", err)
	}
	lv := map[string][2]int{ // 标准矩阵：{5,3}重大 / {4,2}高 / {3,3}中 / {2,2}低
		"未加密存储": {5, 3}, "征信报告与银行卡号": {5, 3},
		"催收外包机构数据安全管控不足": {5, 3},
		"手机号经第三方短信通道明文传输": {5, 3},
		"APP 隐私政策未逐项列明": {4, 2},
		"测试环境使用生产数据脱敏不彻底": {4, 2},
		"营销触达未提供便捷的退出渠道": {3, 3},
		"离职人员账号回收不及时": {3, 3},
		"分类分级制度未覆盖": {2, 2},
		"口令": {3, 3}, "密码": {3, 3}, "账户": {3, 3}, "账号": {3, 3}, "权限": {3, 3},
	}
	dist := map[string]int{}
	for _, r := range risks {
		pair, ok := matchPair(r.RiskDescription, lv)
		if !ok {
			// 未命中关键词：按条目哈希分层（少量高/大部分中/部分低），避免全堆一级
			switch h := hashMod(r.ID, 10); {
			case h < 1:
				pair = [2]int{4, 2} // 高
			case h < 6:
				pair = [2]int{3, 3} // 中
			default:
				pair = [2]int{2, 2} // 低
			}
		}
		out, err := svc.Risks.Analyze(user.ID, r.ID, pair[0], pair[1], ip)
		if err != nil {
			fatal("精调分析 %d: %v", r.ID, err)
		}
		dist[out.StandardLevel]++
	}
	snap, err := svc.Reassess.RecomputeAndSnapshot(user.ID, pid, ip)
	if err != nil {
		fatal("重算快照: %v", err)
	}
	fmt.Println("[10b] 全量精调 OK", len(risks), "条  标准等级分布=", statStr2(dist), " 快照=", snap)
}

func statStr2(m map[string]int) string {
	var b strings.Builder
	for _, k := range []string{"重大", "高", "中", "低", "轻微"} {
		fmt.Fprintf(&b, "%s=%d ", k, m[k])
	}
	return b.String()
}

// ---------- helpers ----------

func fatal(f string, a ...any) {
	fmt.Printf("FATAL: "+f+"\n", a...)
	os.Exit(1)
}

func statStr(m map[string]int) string {
	var b strings.Builder
	for _, k := range []string{"符合", "部分符合", "不符合", "不适用"} {
		b.WriteString(k)
		b.WriteString("=")
		fmt.Fprintf(&b, "%d ", m[k])
	}
	return b.String()
}

func hashMod(n int64, mod int) int {
	h := fnv.New32a()
	fmt.Fprintf(h, "%d", n)
	return int(h.Sum32() % uint32(mod))
}

func containsAny(s string, subs ...string) bool {
	for _, x := range subs {
		if strings.Contains(s, x) {
			return true
		}
	}
	return false
}

func verdictFor(it *models.InterviewItem) (string, string) {
	c := it.Content
	switch {
	case containsAny(c, "出境", "境外", "跨境"):
		return "不适用", ""
	case containsAny(c, "外包", "第三方", "委托处理", "共享", "对外提供"):
		switch h := hashMod(it.ID, 10); {
		case h < 4:
			return "不符合", "访谈确认：外包/第三方管理存在缺口，协议未约定安全责任与审计权，未开展尽调"
		case h < 7:
			return "部分符合", "有合同约束，但缺少常态化安全审计与最小化授权"
		default:
			return "符合", ""
		}
	case containsAny(c, "销毁", "删除", "留存", "保存期限", "到期"):
		switch h := hashMod(it.ID, 10); {
		case h < 5:
			return "部分符合", "制度有规定，超期数据清理执行不到位且无清理台账"
		case h < 8:
			return "符合", ""
		default:
			return "不符合", "未建立到期数据清理机制与记录"
		}
	case containsAny(c, "演练", "应急预案", "应急响应"):
		if hashMod(it.ID, 10) < 6 {
			return "部分符合", "有综合预案，数据泄露专项预案缺失，演练未覆盖数据安全场景"
		}
		return "符合", ""
	case containsAny(c, "备份"):
		if hashMod(it.ID, 10) < 4 {
			return "部分符合", "有备份策略，未开展恢复演练验证"
		}
		return "符合", ""
	}
	switch h := hashMod(it.ID, 20); {
	case h < 15:
		return "符合", ""
	case h < 18:
		return "部分符合", "制度已建立，执行留痕不完整"
	default:
		return "不符合", "未落实，缺少对应制度与操作记录"
	}
}

func findItem(saved []*models.InterviewResult, itemByID map[int64]*models.InterviewItem, kw string) int64 {
	for _, r := range saved {
		if r.Result == "不符合" || r.Result == "部分符合" {
			it := itemByID[r.ItemID]
			if it != nil && (containsAny(it.Content, kw) || containsAny(it.MajorCategory, kw)) {
				return r.ItemID
			}
		}
	}
	for _, r := range saved {
		if r.Result == "不符合" || r.Result == "部分符合" {
			return r.ItemID
		}
	}
	return 0
}

func matchPair(desc string, lv map[string][2]int) ([2]int, bool) {
	for k, v := range lv {
		if strings.Contains(desc, k) {
			return v, true
		}
	}
	return [2]int{}, false
}

type rankedRisk struct {
	id    int64
	desc  string
	score float64
}

func sortScore(rs []rankedRisk) {
	for i := 1; i < len(rs); i++ {
		for j := i; j > 0 && rs[j].score > rs[j-1].score; j-- {
			rs[j], rs[j-1] = rs[j-1], rs[j]
		}
	}
}

func matchRisk(rs []rankedRisk, kw string) int64 {
	for _, r := range rs {
		if strings.Contains(r.desc, kw) {
			return r.id
		}
	}
	return 0
}
