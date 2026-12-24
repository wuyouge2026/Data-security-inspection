package services

// interview_level.go —— 访谈判定题项层面规则引擎（用户需求项：企业层面/系统层面）：
//
// 企业层面 = 验证对象是"单位"（管理制度/组织架构/人员培训/外包/流程/合规机制）
// 系统层面 = 验证对象是"某个具体信息系统"（技术实现/配置/账号/日志/加密/备份/接口）
// 方法：大项先验 + 内容关键词信号（系统信号优先；管理机制类双命中归企业）。
// 三处共用：①题库列表（前端层面筛选/列显示）②全量填写表导出列 ③访谈提纲/核查清单材料。

import (
	"encoding/csv"
	"fmt"
	"os"
	"strings"

	"dsra-go/models"
)

var interviewSysKW = []string{
	"数据库", "系统", "平台", "应用", "账号", "口令", "密码", "日志", "加密", "去标识化",
	"匿名化", "脱敏", "备份", "恢复", "接口", "API", "网络", "防火墙", "补丁", "漏洞",
	"扫描", "监测", "审计日志", "留存三年", "保存期限", "自动化决策", "算法", "技术措施",
	"访问控制", "权限", "鉴别", "传输", "存储", "人脸识别", "身份鉴别", "安全保护措施",
	"拦截", "溯源", "匿名",
}

var interviewEntKW = []string{
	"制度", "规范", "部门", "负责人", "责任", "人员", "培训", "考核", "外包", "合同",
	"委托", "协议", "审批", "审核", "应急预案", "演练", "评估记录", "监督检查", "通报",
	"投诉", "举报", "整改", "建立", "设立", "明确其职责", "专人", "归口", "管理机制",
	"工作机制", "流程", "登记", "台账", "定期", "告知个人及监管部门", "复核", "合规审计",
}

// 管理机制类双命中词（内容含这些词即使同时出现技术词也归企业层面）
var interviewMgmtPriorityKW = []string{
	"制度", "审计", "记录留存三年", "评估记录", "告知个人及监管部门", "应急预案", "培训",
}

var interviewMajorPrior = map[string]string{
	"1": "企业层面", "2": "企业层面", "3": "系统层面", "4": "企业层面",
}

// InterviewLevel 层面判定（返回 层面, 归类理由）。
func InterviewLevel(code, content string) (string, string) {
	major := ""
	if parts := strings.SplitN(code, "-", 2); len(parts) > 0 {
		major = parts[0]
	}
	sysHit, entHit := "", ""
	for _, k := range interviewSysKW {
		if strings.Contains(content, k) {
			sysHit = k
			break
		}
	}
	for _, k := range interviewEntKW {
		if strings.Contains(content, k) {
			entHit = k
			break
		}
	}
	switch {
	case sysHit != "" && entHit == "":
		return "系统层面", fmt.Sprintf("命中系统信号：%s", sysHit)
	case entHit != "" && sysHit == "":
		return "企业层面", fmt.Sprintf("命中企业信号：%s", entHit)
	case sysHit != "" && entHit != "":
		for _, k := range interviewMgmtPriorityKW {
			if strings.Contains(content, k) {
				return "企业层面", fmt.Sprintf("管理机制为主（双信号：%s）", entHit)
			}
		}
		return "系统层面", fmt.Sprintf("技术实现为主（双信号：%s）", sysHit)
	default:
		return interviewMajorPrior[major], fmt.Sprintf("按大项先验")
	}
}

// interviewAdvisor 建议对象/方式提示（访谈提纲与核查清单用）。
func interviewAdvisor(level, content string) (advisor, method string) {
	switch level {
	case "系统层面":
		switch {
		case strings.Contains(content, "数据库"):
			return "数据库管理员（DBA）", "配置查验 + 技术验证"
		case strings.Contains(content, "日志") || strings.Contains(content, "留存"):
			return "系统运维负责人", "日志查验 + 抽样核对"
		case strings.Contains(content, "账号") || strings.Contains(content, "权限") || strings.Contains(content, "双人双岗"):
			return "系统管理员 / 安全管理员", "账号权限清单查验"
		case strings.Contains(content, "加密") || strings.Contains(content, "去标识化") || strings.Contains(content, "匿名化"):
			return "安全工程师", "技术方案查验 + 现场验证"
		case strings.Contains(content, "备份") || strings.Contains(content, "恢复"):
			return "运维负责人", "备份策略查验 + 恢复演练记录"
		case strings.Contains(content, "接口") || strings.Contains(content, "API"):
			return "应用开发负责人", "接口清单与调用日志查验"
		default:
			return "系统管理员 / 运维负责人", "配置查验 + 截图取证"
		}
	default:
		switch {
		case strings.Contains(content, "部门") || strings.Contains(content, "负责人") || strings.Contains(content, "明确其职责"):
			return "数据安全负责人 / 管理层", "访谈 + 任命文件查验"
		case strings.Contains(content, "培训") || strings.Contains(content, "考核"):
			return "人力资源部门 / 安全管理部门", "访谈 + 培训记录查验"
		case strings.Contains(content, "外包") || strings.Contains(content, "委托") || strings.Contains(content, "合同") || strings.Contains(content, "协议"):
			return "采购与法务部门", "访谈 + 合同文本查验"
		case strings.Contains(content, "应急预案") || strings.Contains(content, "演练"):
			return "应急管理归口部门", "访谈 + 预案与演练记录查验"
		case strings.Contains(content, "投诉") || strings.Contains(content, "举报"):
			return "个人信息保护负责人", "访谈 + 渠道与处理记录查验"
		default:
			return "数据安全管理归口部门", "访谈 + 制度文件查验"
		}
	}
}

// ExportEnterpriseOutline 企业层面访谈提纲（用户需求项②）。
func (s *InterviewService) ExportEnterpriseOutline(userID, projectID int64, outPath, ip string) (int, error) {
	items, err := s.repo.ListItems("")
	if err != nil {
		return 0, err
	}
	results, err := s.repo.ListResults(projectID)
	if err != nil {
		return 0, err
	}
	resByItem := map[int64]*models.InterviewResult{}
	for i := range results {
		resByItem[results[i].ItemID] = results[i]
	}
	f, err := os.Create(outPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if _, err := f.WriteString("\ufeff"); err != nil {
		return 0, err
	}
	w := newCsvWriter(f)
	_ = w.Write([]string{"题号", "评估大项", "子类", "访谈内容", "建议访谈对象", "建议访谈方式", "判定结果", "备注"})
	n := 0
	for _, it := range items {
		lv, _ := InterviewLevel(it.ItemCode, it.Content)
		if lv != "企业层面" {
			continue
		}
		advisor, method := interviewAdvisor(lv, it.Content)
		result, notes := "", ""
		if r := resByItem[it.ID]; r != nil {
			result, notes = r.Result, r.Notes
		}
		_ = w.Write([]string{it.ItemCode, it.MajorCategory, it.SubCategory, it.Content, advisor, method, result, notes})
		n++
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return 0, err
	}
	s.audit.Log(userID, "导出", "调研访谈",
		fmt.Sprintf("项目 %d 导出企业层面访谈提纲 %d 条（%s）", projectID, n, outPath), "成功", ip)
	return n, nil
}

// ExportSystemChecklist 系统层面核查清单（用户需求项②）。
func (s *InterviewService) ExportSystemChecklist(userID, projectID int64, outPath, ip string) (int, error) {
	items, err := s.repo.ListItems("")
	if err != nil {
		return 0, err
	}
	results, err := s.repo.ListResults(projectID)
	if err != nil {
		return 0, err
	}
	resByItem := map[int64]*models.InterviewResult{}
	for i := range results {
		resByItem[results[i].ItemID] = results[i]
	}
	f, err := os.Create(outPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if _, err := f.WriteString("\ufeff"); err != nil {
		return 0, err
	}
	w := newCsvWriter(f)
	_ = w.Write([]string{"题号", "评估大项", "子类", "核查内容", "建议核查对象", "建议核查方式", "判定结果", "备注"})
	n := 0
	for _, it := range items {
		lv, _ := InterviewLevel(it.ItemCode, it.Content)
		if lv != "系统层面" {
			continue
		}
		advisor, method := interviewAdvisor(lv, it.Content)
		result, notes := "", ""
		if r := resByItem[it.ID]; r != nil {
			result, notes = r.Result, r.Notes
		}
		_ = w.Write([]string{it.ItemCode, it.MajorCategory, it.SubCategory, it.Content, advisor, method, result, notes})
		n++
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return 0, err
	}
	s.audit.Log(userID, "导出", "调研访谈",
		fmt.Sprintf("项目 %d 导出系统层面核查清单 %d 条（%s）", projectID, n, outPath), "成功", ip)
	return n, nil
}

func newCsvWriter(f *os.File) *csv.Writer {
	return csv.NewWriter(f)
}
