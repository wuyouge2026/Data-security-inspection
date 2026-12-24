package services

// survey_io.go —— 调研问卷/数据资产台账的模板导出、数据导出与 CSV 导入
// （对齐 Python data_asset_dialog"导出清单/Excel"与调研录入的线下填写工作流）。
//
// 统一 kind 定义（五类调研问卷 + 七类数据资产台账），列定义与前端 GenericTable 一致：
//   - ExportTemplate：仅表头的空白 CSV（线下填写模板）
//   - ExportData：表头 + 全部记录（数据交付）
//   - ImportCSV：中文/英文表头自适应 → 逐行 SaveRecord（复用既有校验与审计）→ 成功/失败行统计

import (
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ColDef 台账列定义（Key 与 Go models/前端 cols 一致；Label 为中文表头）。
type ColDef struct {
	Key      string
	Label    string
	Required bool
}

// ioKindDef 导入导出类型定义。
type ioKindDef struct {
	Name string
	Cols []ColDef
}

// ioKindDefs 十二类台账的列定义（survey 五类 + asset 七类）。
var ioKindDefs = map[string]ioKindDef{
	"business_system": {Name: "业务系统", Cols: []ColDef{
		{"name", "系统名称", true}, {"description", "描述", false},
		{"data_types", "数据类型", false}, {"user_scale", "用户规模", false}}},
	"data_classification": {Name: "数据分类分级", Cols: []ColDef{
		{"data_name", "数据名称", true}, {"data_category", "类别", false},
		{"data_level", "级别", false}, {"data_volume", "体量", false},
		{"storage_location", "存储位置", false}}},
	"data_activity": {Name: "处理活动", Cols: []ColDef{
		{"activity_type", "活动类型", true}, {"activity_description", "描述", false},
		{"data_subject", "数据主体", false}, {"data_content", "数据内容", false},
		{"processing_purpose", "处理目的", false}, {"legal_basis", "合法依据", false},
		{"security_measures", "安全措施", false}}},
	"security_measure": {Name: "安全防护措施", Cols: []ColDef{
		{"measure_type", "措施类型", true}, {"measure_name", "措施名称", true},
		{"implementation_status", "落实情况", false}, {"description", "描述", false},
		{"evaluation_date", "评估日期", false}}},
	"security_incident": {Name: "安全事件", Cols: []ColDef{
		{"incident_name", "事件名称", true}, {"incident_date", "日期", false},
		{"incident_content", "内容", false}, {"incident_result", "结果", false},
		{"handling_measures", "处置措施", false}}},
	"structured": {Name: "结构化数据资产", Cols: []ColDef{
		{"app_system", "应用系统", true}, {"database_name", "数据库", false},
		{"table_name", "表", false}, {"field_name", "字段", false},
		{"field_description", "字段描述", false}, {"data_volume", "数据量", false},
		{"data_owner", "责任者", false}}},
	"unstructured": {Name: "非结构化数据资产", Cols: []ColDef{
		{"file_name", "文件名称", true}, {"file_path", "路径", false},
		{"file_format", "格式", false}, {"file_volume", "体量", false},
		{"file_owner", "责任者", false}}},
	"business_mapping": {Name: "业务映射", Cols: []ColDef{
		{"business_category", "业务分类", false}, {"business_line", "业务条线", false},
		{"business_activity", "业务活动", false}, {"business_info_name", "业务信息项", false},
		{"structured_mapping", "结构化映射", false}}},
	"assignment": {Name: "数据资产赋值", Cols: []ColDef{
		{"data_name", "数据名称", true}, {"data_code", "编号", false},
		{"data_owner", "责任者", false}, {"location", "位置", false},
		{"security_level", "安全等级", false}, {"importance_level", "重要程度", false}}},
	"processing_scene": {Name: "数据处理场景", Cols: []ColDef{
		{"scene_code", "场景编号", false}, {"business_activity", "业务活动", true},
		{"subject", "主体", false}, {"environment", "环境", false},
		{"data_processing_activity", "处理活动", false}}},
	"flow": {Name: "数据流向", Cols: []ColDef{
		{"data_source", "数据源", true}, {"data_destination", "目的", true},
		{"data_structure", "数据结构", false}, {"exchange_protocol", "协议", false},
		{"exchange_type", "交换类型", false}}},
	"security_measures": {Name: "资产安全措施", Cols: []ColDef{
		{"measure_name", "措施名称", true}, {"measure_code", "编号", false},
		{"measure_type", "类型", false}, {"measure_effectiveness", "有效性", false},
		{"rectification_status", "整改状态", false}}},
}

// ioSamples 各台账 5 行示例数据（模板预填；首列加【示例】标记便于导入后识别删除）。
var ioSamples = map[string][][]string{
	"business_system": {
		{"【示例】生产业务系统", "承载核心业务流程的系统", "个人信息、业务数据", "10万+"},
		{"【示例】办公OA系统", "内部办公自动化", "员工信息、文档", "5000"},
		{"【示例】客户服务平台", "对外客户服务与工单处理", "客户信息、工单记录", "5万"},
		{"【示例】数据分析平台", "经营分析与报表统计", "业务汇总数据", "100"},
		{"【示例】财务管理系统", "财务核算与费用报销", "财务数据", "300"}},
	"data_classification": {
		{"【示例】客户基本信息", "个人信息", "重要", "50万条", "生产数据库"},
		{"【示例】客户身份证明", "个人敏感信息", "核心", "10万条", "加密存储"},
		{"【示例】交易流水记录", "业务数据", "重要", "500万条", "数据仓库"},
		{"【示例】系统操作日志", "运维数据", "一般", "1亿条", "日志平台"},
		{"【示例】财务报表", "经营数据", "重要", "500份", "文件服务器"}},
	"data_activity": {
		{"收集", "通过业务系统收集客户基本信息", "客户", "个人信息、业务数据", "业务办理需要", "履行合同所必需", "传输加密+存储加密"},
		{"存储", "生产数据库加密存储业务数据", "-", "全部业务数据", "业务连续性", "合同必要", "TDE+访问控制"},
		{"使用加工", "内部分析与报表统计", "内部员工", "汇总统计数据", "经营分析", "授权使用", "脱敏+水印"},
		{"传输", "与合作伙伴系统对接传输订单数据", "合作方", "订单数据", "业务协同", "合同约定", "TLS+白名单"},
		{"提供", "向监管机构报送监管数据", "监管机构", "监管报表数据", "合规报送", "法定义务", "专线报送"}},
	"security_measure": {
		{"技术", "数据库透明加密", "已落实", "生产库全库加密", "2026-01-10"},
		{"技术", "终端DLP", "部分落实", "覆盖研发部门", "2026-02-01"},
		{"管理", "数据安全管理制度", "已落实", "制度文件已发布", "2025-12-01"},
		{"管理", "数据安全全员培训", "已落实", "年度培训计划执行", "2026-03-15"},
		{"技术", "数据库审计系统", "规划中", "采购流程进行中", "-"}},
	"security_incident": {
		{"数据泄露应急演练", "2026-01-20", "模拟数据泄露场景演练", "处置流程验证通过", "已纳入应急预案"},
		{"钓鱼邮件事件", "2026-02-10", "个别员工点击钓鱼邮件链接", "未造成数据泄露", "开展针对性培训"},
		{"弱口令整改", "2026-02-25", "扫描发现弱口令账号", "已限期整改完成", "口令策略强化"},
		{"终端病毒告警", "2026-03-05", "终端检测到病毒文件", "已隔离清除", "终端杀软升级"},
		{"异常访问告警", "2026-03-18", "非工作时间异常批量查询", "核查为授权操作", "优化告警规则"}},
	"structured": {
		{"【示例】客户管理系统", "crm_db", "customer", "phone", "客户联系电话", "50万条", "张三"},
		{"【示例】客户管理系统", "crm_db", "customer", "id_card", "身份证号", "50万条", "李四"},
		{"【示例】订单系统", "order_db", "orders", "order_no", "订单编号", "500万条", "王五"},
		{"【示例】财务系统", "fin_db", "voucher", "amount", "凭证金额", "100万条", "赵六"},
		{"【示例】人事系统", "hr_db", "employee", "salary", "薪资信息", "5000条", "钱七"}},
	"unstructured": {
		{"【示例】员工档案.pdf", "/人事档案/2026/", "员工人事档案", "PDF", "2GB", "HR部门"},
		{"【示例】年度财务报告.docx", "/财务/报表/", "年度财务报告", "DOCX", "500MB", "财务部"},
		{"【示例】产品设计图纸.zip", "/研发/设计图/", "产品设计图纸", "ZIP", "10GB", "研发部"},
		{"【示例】客户合同扫描件.pdf", "/客户/合同/", "客户合同扫描件", "PDF", "5GB", "法务部"},
		{"【示例】运维日志导出.log", "/运营/监控/", "运维日志导出", "LOG", "20GB", "运维组"}},
	"business_mapping": {
		{"客户服务", "客户管理", "客户信息维护", "客户基本信息", "customer 表", "-", "客户主数据"},
		{"经营分析", "财务分析", "财务核算", "财务报表数据", "voucher 表", "-", "财务数据"},
		{"生产运营", "生产管理", "生产计划", "生产工艺参数", "process 表", "-", "工艺数据"},
		{"人力资源", "人事管理", "员工入离职", "员工档案", "employee 表", "-", "人事数据"},
		{"风险合规", "合规管理", "监管报送", "监管报表", "report 表", "-", "监管数据"}},
	"assignment": {
		{"ZD-001", "客户基本信息库", "李四", "生产数据中心A", "50万条", "200GB", "重要", "重要"},
		{"ZD-002", "交易流水库", "王五", "生产数据中心A", "500万条", "1TB", "重要", "重要"},
		{"ZD-003", "财务数据库", "赵六", "生产数据中心B", "100万条", "100GB", "核心", "核心"},
		{"ZD-004", "日志库", "孙七", "DMZ区", "1亿条", "500GB", "一般", "一般"},
		{"ZD-005", "文件服务器", "周八", "办公区", "5000份", "50GB", "一般", "一般"}},
	"processing_scene": {
		{"CJ-001", "客户服务", "客户信息维护", "客服人员", "生产环境", "收集客户信息", "客服系统录入客户资料", "客户基本信息", "CRM系统", "收集→存储→使用"},
		{"CJ-002", "经营分析", "经营分析", "分析人员", "分析环境", "加工业务数据", "报表统计与数据分析", "经营汇总数据", "BI平台", "存储→使用→删除"},
		{"CJ-003", "生产运营", "生产管理", "生产人员", "生产环境", "生产数据处理", "生产执行与监控", "工艺参数", "MES系统", "收集→存储→使用"},
		{"CJ-004", "人力资源", "人事管理", "HR人员", "办公环境", "员工信息处理", "员工入离职管理", "员工档案", "HR系统", "收集→存储→使用→删除"},
		{"CJ-005", "风险合规", "监管报送", "合规人员", "办公环境", "提供监管数据", "监管数据报送", "监管报表", "报送系统", "收集→存储→提供"}},
	"flow": {
		{"CRM系统", "数据仓库", "客户信息", "HTTPS", "REST API", "定时同步"},
		{"订单系统", "数据仓库", "订单数据", "HTTPS", "REST API", "实时推送"},
		{"生产MES", "数据仓库", "工艺参数", "TLS", "中间件", "实时采集"},
		{"财务系统", "报表平台", "财务数据", "SFTP", "文件接口", "每日报送"},
		{"HR系统", "数据仓库", "员工数据", "HTTPS", "REST API", "每月同步"}},
	"security_measures": {
		{"CS-001", "数据库透明加密", "生产库全库加密", "CJ-001", "技术", "有效", "已落实", "-"},
		{"CS-002", "终端DLP", "终端数据防泄漏", "CJ-002", "技术", "部分有效", "整改中", "覆盖率提升计划"},
		{"CS-003", "数据库审计", "SQL审计与告警", "CJ-001", "技术", "有效", "已落实", "-"},
		{"CS-004", "数据安全培训", "全员意识培训", "-", "管理", "有效", "已落实", "年度计划"},
		{"CS-005", "备份恢复体系", "异地备份与演练", "CJ-003", "技术", "有效", "已落实", "季度演练"}},
}

// GetIOKindDef 校验并取 kind 定义。
func GetIOKindDef(kind string) (ioKindDef, error) {
	def, ok := ioKindDefs[kind]
	if !ok {
		return ioKindDef{}, fmt.Errorf("未知台账类型：%s", kind)
	}
	return def, nil
}

// ExportSurveyTemplate 导出空白填写模板（仅中文表头，线下填写后导入）。
func (s *SurveyService) ExportSurveyTemplate(userID, projectID int64, kind, outPath, ip string) (int, error) {
	def, err := GetIOKindDef(kind)
	if err != nil {
		return 0, err
	}
	headers := make([]string, 0, len(def.Cols))
	for _, c := range def.Cols {
		headers = append(headers, c.Label)
	}
	rows := [][]string{headers}
	// 5 行示例数据（首列【示例】标记，导入后可识别删除）
	rows = append(rows, ioSamples[kind]...)
	if err := writeCSV(outPath, rows); err != nil {
		return 0, err
	}
	s.audit.Log(userID, "导出", "调研问卷",
		fmt.Sprintf("项目 %d %s 模板已导出（表头+5 行示例，%s）", projectID, def.Name, filepath.Base(outPath)), "成功", ip)
	return len(rows) - 1, nil
}

// ExportSurveyData 导出台账数据（中文表头 + 全部记录）。
func (s *SurveyService) ExportSurveyData(userID, projectID int64, kind, outPath, ip string) (int, error) {
	def, err := GetIOKindDef(kind)
	if err != nil {
		return 0, err
	}
	records, err := s.repo.ExportRecords(projectID, kind)
	if err != nil {
		return 0, err
	}
	headers := make([]string, 0, len(def.Cols))
	for _, c := range def.Cols {
		headers = append(headers, c.Label)
	}
	rows := [][]string{headers}
	n := 0
	for _, rec := range records {
		line := make([]string, 0, len(def.Cols))
		for _, c := range def.Cols {
			line = append(line, csvSanitize(strAny(rec[c.Key])))
		}
		rows = append(rows, line)
		n++
	}
	if err := writeCSV(outPath, rows); err != nil {
		return 0, err
	}
	s.audit.Log(userID, "导出", "调研问卷",
		fmt.Sprintf("项目 %d %s 导出 %d 条（%s）", projectID, def.Name, n, filepath.Base(outPath)), "成功", ip)
	return n, nil
}

// ImportSurveyCSV 导入台账 CSV（表头自适应中文/英文；逐行复用 SaveRecord 校验与审计）。
// 返回 (成功行数, 失败明细[])。
func (s *SurveyService) ImportCSV(userID, projectID int64, kind, filePath, ip string) (int, []string, error) {
	if st, serr := os.Stat(filePath); serr != nil {
		return 0, nil, fmt.Errorf("导入文件不可读: %w", serr)
	} else if st.Size() > 50<<20 {
		return 0, nil, fmt.Errorf("导入文件过大（%d MB，上限 50MB）", st.Size()>>20)
	}
	def, err := GetIOKindDef(kind)
	if err != nil {
		return 0, nil, err
	}
	fh, err := os.Open(filePath)
	if err != nil {
		return 0, nil, err
	}
	defer fh.Close()
	rd := csv.NewReader(fh)
	rd.FieldsPerRecord = -1
	records, err := rd.ReadAll()
	if err != nil {
		return 0, nil, fmt.Errorf("CSV 解析失败: %w", err)
	}
	if len(records) < 2 {
		return 0, nil, fmt.Errorf("CSV 无数据行（仅表头或空文件）")
	}
	// 表头 → Key 映射（中文 Label / 英文 Key 均可）
	labelToKey := map[string]string{}
	for _, c := range def.Cols {
		labelToKey[c.Label] = c.Key
		labelToKey[strings.ToLower(c.Key)] = c.Key
	}
	headers := records[0]
	colKeys := make([]string, len(headers))
	for i, h := range headers {
		h = strings.TrimPrefix(strings.TrimSpace(h), "\ufeff")
		if k, ok := labelToKey[strings.ToLower(h)]; ok {
			colKeys[i] = k
		} else if k2, ok2 := labelToKey[h]; ok2 {
			colKeys[i] = k2
		}
	}
	okCount, failCount := 0, 0
	var failLines []string
	for li, rec := range records[1:] {
		row := map[string]any{}
		for i, v := range rec {
			if i < len(colKeys) && colKeys[i] != "" && strings.TrimSpace(v) != "" {
				row[colKeys[i]] = strings.TrimSpace(v)
			}
		}
		if len(row) == 0 {
			continue
		}
		if _, err := s.SaveRecord(userID, projectID, kind, row, ip); err != nil {
			failCount++
			failLines = append(failLines, fmt.Sprintf("第 %d 行：%v", li+2, err))
			continue
		}
		okCount++
	}
	if failCount > 0 {
		s.audit.Log(userID, "导入", "调研问卷",
			fmt.Sprintf("项目 %d %s 导入：成功 %d / 失败 %d（%s）",
				projectID, def.Name, okCount, failCount, strings.Join(failLines[:minInt(3, len(failLines))], "；")),
			"部分失败", ip)
	} else {
		s.audit.Log(userID, "导入", "调研问卷",
			fmt.Sprintf("项目 %d %s 导入成功 %d 条（%s）", projectID, def.Name, okCount, filepath.Base(filePath)),
			"成功", ip)
	}
	return okCount, failLines, nil
}

// AssetService 侧：模板导出 / 数据导出 / CSV 导入（复用 AssetRepo 通用读写）。

// ExportAssetTemplate 导出资产台账空白模板。
func (s *AssetService) ExportAssetTemplate(userID, projectID int64, kind, outPath, ip string) (int, error) {
	def, err := GetIOKindDef(kind)
	if err != nil {
		return 0, err
	}
	headers := make([]string, 0, len(def.Cols))
	for _, c := range def.Cols {
		headers = append(headers, c.Label)
	}
	rows := [][]string{headers}
	rows = append(rows, ioSamples[kind]...)
	if err := writeCSV(outPath, rows); err != nil {
		return 0, err
	}
	s.audit.Log(userID, "导出", "数据资产台账",
		fmt.Sprintf("项目 %d %s 模板已导出（表头+5 行示例，%s）", projectID, def.Name, filepath.Base(outPath)), "成功", ip)
	return len(rows) - 1, nil
}

// ImportAssetCSV 导入资产台账 CSV（逐行 SaveRow，复用通用 CRUD）。
func (s *AssetService) ImportAssetCSV(userID, projectID int64, kind, filePath, ip string) (int, []string, error) {
	if st, serr := os.Stat(filePath); serr != nil {
		return 0, nil, fmt.Errorf("导入文件不可读: %w", serr)
	} else if st.Size() > 50<<20 {
		return 0, nil, fmt.Errorf("导入文件过大（%d MB，上限 50MB）", st.Size()>>20)
	}
	def, err := GetIOKindDef(kind)
	if err != nil {
		return 0, nil, err
	}
	fh, err := os.Open(filePath)
	if err != nil {
		return 0, nil, err
	}
	defer fh.Close()
	rd := csv.NewReader(fh)
	rd.FieldsPerRecord = -1
	records, err := rd.ReadAll()
	if err != nil {
		return 0, nil, fmt.Errorf("CSV 解析失败: %w", err)
	}
	if len(records) < 2 {
		return 0, nil, fmt.Errorf("CSV 无数据行")
	}
	labelToKey := map[string]string{}
	for _, c := range def.Cols {
		labelToKey[c.Label] = c.Key
		labelToKey[strings.ToLower(c.Key)] = c.Key
	}
	headers := records[0]
	colKeys := make([]string, len(headers))
	for i, h := range headers {
		h = strings.TrimPrefix(strings.TrimSpace(h), "\ufeff")
		if k, ok := labelToKey[strings.ToLower(h)]; ok {
			colKeys[i] = k
		} else if k2, ok2 := labelToKey[h]; ok2 {
			colKeys[i] = k2
		}
	}
	okCount, failCount := 0, 0
	var failLines []string
	for li, rec := range records[1:] {
		row := map[string]any{}
		for i, v := range rec {
			if i < len(colKeys) && colKeys[i] != "" && strings.TrimSpace(v) != "" {
				row[colKeys[i]] = strings.TrimSpace(v)
			}
		}
		if len(row) == 0 {
			continue
		}
		if _, err := s.repo.SaveAssetRow(projectID, kind, row); err != nil {
			failCount++
			failLines = append(failLines, fmt.Sprintf("第 %d 行：%v", li+2, err))
			continue
		}
		okCount++
	}
	if failCount > 0 {
		s.audit.Log(userID, "导入", "数据资产台账",
			fmt.Sprintf("项目 %d %s 导入：成功 %d / 失败 %d", projectID, def.Name, okCount, failCount),
			"部分失败", ip)
	} else {
		s.audit.Log(userID, "导入", "数据资产台账",
			fmt.Sprintf("项目 %d %s 导入成功 %d 条（%s）", projectID, def.Name, okCount, filepath.Base(filePath)),
			"成功", ip)
	}
	return okCount, failLines, nil
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func strAny(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprintf("%v", v)
}
