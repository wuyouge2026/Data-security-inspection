package services

import (
	_ "embed"
	"bufio"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xuri/excelize/v2"

	"dsra-go/models"
	"dsra-go/repositories"
)

//go:embed assets/interview_items.json
var interviewItemsJSON []byte

// itemJSON 题库文件字段映射。
type itemJSON struct {
	ID            string `json:"ID"`
	MajorCategory string `json:"评估大项"`
	SubCategory   string `json:"评估分项"`
	Content       string `json:"评估内容"`
	AssessmentObj string `json:"评估对象"`
	RiskDesc      string `json:"评价指标风险说明"`
	Solution      string `json:"解决建议"`
}

// InterviewService 调研访谈服务（题库加载 + 结果读写）。
type InterviewService struct {
	repo     *repositories.InterviewRepo
	projects *repositories.ProjectRepo
	audit    *AuditService
	itemsLoaded bool
}

// EnsureItemsLoaded 首次启动导入题库（幂等：题库非空则跳过）。
func (s *InterviewService) EnsureItemsLoaded() error {
	if s.itemsLoaded {
		return nil
	}
	items, err := s.repo.ListItems("")
	if err != nil {
		return err
	}
	if len(items) > 0 {
		s.itemsLoaded = true
		return nil
	}
	// 优先嵌入式题库；磁盘 data/interview_items.json 存在时允许离线替换
	src := ""
	if _, err := os.Stat("data/interview_items.json"); err == nil {
		src = "data/interview_items.json"
	}
	if src != "" {
		n, err := s.repo.ImportItemsJSON(src)
		if err != nil {
			return err
		}
		s.itemsLoaded = true
		fmt.Printf("[OK] 题库已从磁盘导入 %d 项\n", n)
		return nil
	}
	var items2 []itemJSON
	if err := json.Unmarshal(interviewItemsJSON, &items2); err != nil {
		return fmt.Errorf("内嵌题库解析失败: %w", err)
	}
	if err := s.importFromStruct(items2); err != nil {
		return err
	}
	s.itemsLoaded = true
	return nil
}

// importFromStruct 批量 UPSERT（事务，复用仓储 SQL 语义）。
func (s *InterviewService) importFromStruct(items []itemJSON) error {
	tmp, err := os.CreateTemp("", "items-*.json")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	enc, _ := json.Marshal(items)
	if _, err := tmp.Write(enc); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_, err = s.repo.ImportItemsJSON(tmp.Name())
	return err
}

// LoadItems 列出评估项（可按大类筛选）。
func (s *InterviewService) LoadItems(majorCategory string) ([]*models.InterviewItem, error) {
	return s.repo.ListItems(majorCategory)
}

// GetResults 项目访谈结果。
func (s *InterviewService) GetResults(projectID int64) ([]*models.InterviewResult, error) {
	return s.repo.ListResults(projectID)
}

// SaveResults 批量保存访谈结果（UPSERT，原子；写审计）。
func (s *InterviewService) SaveResults(userID, projectID int64, results []models.InterviewResult, ip string) error {
	if _, err := s.projects.GetByID(projectID); err != nil {
		return fmt.Errorf("项目不存在: %w", err)
	}
	for i := range results {
		results[i].CreatedBy = userID
		results[i].UpdatedBy = userID
	}
	if err := s.repo.SaveResultsBatch(projectID, results); err != nil {
		s.audit.Log(userID, "保存", "调研访谈",
			fmt.Sprintf("项目 %d 访谈结果保存失败（%d 条）", projectID, len(results)), "失败："+err.Error(), ip)
		return err
	}
	s.audit.Log(userID, "保存", "调研访谈",
		fmt.Sprintf("项目 %d 访谈结果保存（%d 条）", projectID, len(results)), "成功", ip)
	return nil
}

// ExportWorksheet 导出评估底稿 CSV（对齐 Python interview_widget "导出评估底稿(CSV)"）：
// 题号/评估大项/评估内容/判定结果/备注 逐行，含 UTF-8 BOM。
func (s *InterviewService) ExportWorksheet(userID, projectID int64, outPath, ip string) (int, error) {
	results, err := s.repo.ListResults(projectID)
	if err != nil {
		return 0, err
	}
	items, err := s.repo.ListItems("")
	if err != nil {
		return 0, err
	}
	// ListResults 不含 item_code（表结构按 item_id 关联），经 ItemID 反查题库
	itemByID := map[int64]*models.InterviewItem{}
	for _, it := range items {
		itemByID[it.ID] = it
	}

	f, err := os.Create(outPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if _, err := f.WriteString("\ufeff"); err != nil {
		return 0, err
	}
	w := csv.NewWriter(f)
	_ = w.Write([]string{"题号", "评估大项", "评估内容", "判定结果", "备注"})
	n := 0
	for _, r := range results {
		it := itemByID[r.ItemID]
		code, major, content := r.ItemCode, "", ""
		if it != nil {
			code, major, content = it.ItemCode, it.MajorCategory, it.Content
		}
		if err := w.Write([]string{csvSanitize(code), csvSanitize(major), csvSanitize(content),
			csvSanitize(r.Result), csvSanitize(r.Notes)}); err != nil {
			return 0, err
		}
		n++
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return 0, err
	}
	s.audit.Log(userID, "导出", "调研访谈",
		fmt.Sprintf("项目 %d 导出评估底稿 %d 行（%s）", projectID, n, outPath), "成功", ip)
	return n, nil
}

// ListItemsAll 全量题库（保存大项验证/前端 cats 用）。
func (s *InterviewService) ListItemsAll() ([]*models.InterviewItem, error) {
	items, err := s.repo.ListItems("")
	if err != nil {
		return nil, err
	}
	// 层面标注（企业层面/系统层面）：前端筛选/列显示与导出共用同一规则口径
	for _, it := range items {
		it.Level, it.LevelReason = InterviewLevel(it.ItemCode, it.Content)
	}
	return items, nil
}

// ExportAllWorksheet 全量判定填写表导出（用户需求：四大项统一导出填写）——
// 与 ExportWorksheet 的区别：导出**全量题库**（169 项四大项，含未判定项），
// 判定/备注列为当前值（未判定留空），离线填写后经 ImportWorksheet 统一导入。
func (s *InterviewService) ExportAllWorksheet(userID, projectID int64, outPath, ip string) (int, error) {
	items, err := s.repo.ListItems("")
	if err != nil {
		return 0, err
	}
	results, err := s.repo.ListResults(projectID)
	if err != nil {
		return 0, err
	}
	resultByItem := map[int64]*models.InterviewResult{}
	for i := range results {
		resultByItem[results[i].ItemID] = results[i] // ListResults 返回 []*（元素即指针）
	}

	f, err := os.Create(outPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if _, err := f.WriteString("\ufeff"); err != nil {
		return 0, err
	}
	w := csv.NewWriter(f)
	_ = w.Write([]string{"题号", "评估大项", "评估内容", "判定结果", "备注", "层面"})
	n := 0
	for _, it := range items {
		result, notes := "", ""
		if r := resultByItem[it.ID]; r != nil {
			result, notes = r.Result, r.Notes
		}
		lv, _ := InterviewLevel(it.ItemCode, it.Content)
		if err := w.Write([]string{csvSanitize(it.ItemCode), csvSanitize(it.MajorCategory),
			csvSanitize(it.Content), csvSanitize(result), csvSanitize(notes), csvSanitize(lv)}); err != nil {
			return 0, err
		}
		n++
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return 0, err
	}
	s.audit.Log(userID, "导出", "调研访谈",
		fmt.Sprintf("项目 %d 导出全量判定填写表 %d 行（四大项，%s）", projectID, n, outPath), "成功", ip)
	return n, nil
}

// ImportWorksheet 全量判定填写表导入（用户需求：填写完成后统一导入，判定结果随导入生效）。
// 校验：题号匹配题库（未匹配行跳过并记录）；判定结果须 ∈ {符合,部分符合,不符合,不适用}
// （空 = 不修改该项）；合法行批量 UPSERT。
func (s *InterviewService) ImportWorksheet(userID, projectID int64, filePath, ip string) (int, int, []string, error) {
	// 审计修复：导入文件大小上限（50MB）——防超大文件全量载入内存
	if st, serr := os.Stat(filePath); serr != nil {
		return 0, 0, nil, fmt.Errorf("导入文件不可读: %w", serr)
	} else if st.Size() > 50<<20 {
		return 0, 0, nil, fmt.Errorf("导入文件过大（%d MB，上限 50MB）", st.Size()>>20)
	}
	items, err := s.repo.ListItems("")
	if err != nil {
		return 0, 0, nil, err
	}
	itemByCode := map[string]*models.InterviewItem{}
	for _, it := range items {
		itemByCode[it.ItemCode] = it
	}
	valid := map[string]bool{"符合": true, "部分符合": true, "不符合": true, "不适用": true}

	// 按扩展名分发：.xlsx（提纲/核查清单导回）走 excelize；其余按 CSV（判定填写表）
	var records [][]string
	if strings.EqualFold(filepath.Ext(filePath), ".xlsx") {
		xf, xlErr := excelize.OpenFile(filePath)
		if xlErr != nil {
			return 0, 0, nil, fmt.Errorf("xlsx 打开失败: %w", xlErr)
		}
		defer xf.Close()
		sheets := xf.GetSheetList()
		if len(sheets) == 0 {
			return 0, 0, nil, fmt.Errorf("xlsx 无工作表")
		}
		if records, err = xf.GetRows(sheets[0]); err != nil {
			return 0, 0, nil, fmt.Errorf("xlsx 读取失败: %w", err)
		}
	} else {
		f, ferr := os.Open(filePath)
		if ferr != nil {
			return 0, 0, nil, fmt.Errorf("打开导入文件失败: %w", ferr)
		}
		defer f.Close()
		br := bufio.NewReader(f)
		if b, _ := br.Peek(3); len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
			_, _ = br.Discard(3)
		}
		cr := csv.NewReader(br)
		if records, err = cr.ReadAll(); err != nil {
			return 0, 0, nil, fmt.Errorf("CSV 解析失败: %w", err)
		}
	}
	if len(records) == 0 {
		return 0, 0, nil, fmt.Errorf("导入文件为空")
	}

	// 表头驱动列映射（修复：原按固定列序解析，导入访谈提纲/核查清单时把"访谈内容"
	// 当判定值全部非法。现按表头列名定位——判定填写表/访谈提纲/核查清单三种文件均可导回）
	headerIdx := map[string]int{}
	for i, h := range records[0] {
		headerIdx[strings.TrimSpace(strings.TrimPrefix(h, "\ufeff"))] = i
	}
	colOf := func(names ...string) int {
		for _, n := range names {
			if idx, ok := headerIdx[n]; ok {
				return idx
			}
		}
		return -1
	}
	codeCol := colOf("题号")
	resultCol := colOf("判定结果", "判定", "判定记录")
	notesCol := colOf("备注", "整改备注")
	if codeCol < 0 || resultCol < 0 {
		return 0, 0, nil, fmt.Errorf(
			"文件缺少「题号」或「判定结果」列（检测到表头：%s）——请使用导出的判定填写表/访谈提纲/核查清单文件",
			strings.Join(records[0], " | "))
	}

	var results []models.InterviewResult
	var warnings []string
	skipped := 0
	for i, rec := range records[1:] {
		rowNo := i + 2
		if codeCol >= len(rec) || resultCol >= len(rec) {
			continue // 列数不足的空行
		}
		code := strings.TrimSpace(rec[codeCol])
		result := strings.TrimSpace(rec[resultCol])
		notes := ""
		if notesCol >= 0 && notesCol < len(rec) {
			notes = strings.TrimSpace(rec[notesCol])
		}
		// 导出侧 csvSanitize 公式防护前缀（'）在导入时剥离，避免污染入库数据
		code, result, notes = strings.TrimPrefix(code, "'"),
			strings.TrimPrefix(result, "'"), strings.TrimPrefix(notes, "'")
		if code == "" && result == "" {
			continue
		}
		it := itemByCode[code]
		if it == nil {
			skipped++
			warnings = append(warnings, fmt.Sprintf("第 %d 行：题号 %q 不在题库中，已跳过", rowNo, truncateGen(code, 24)))
			continue
		}
		if result == "" {
			continue // 未填判定 = 不修改该项（不计入跳过统计，属正常留空）
		}
		if !valid[result] {
			skipped++
			warnings = append(warnings, fmt.Sprintf("第 %d 行：题号 %q 判定值非法（应为 符合/部分符合/不符合/不适用），已跳过", rowNo, truncateGen(code, 24)))
			continue
		}
		results = append(results, models.InterviewResult{
			ItemID: it.ID, ItemCode: code, Result: result, Notes: notes,
		})
	}
	if len(results) == 0 {
		return 0, skipped, warnings, fmt.Errorf("无可导入的有效判定行（共跳过 %d 行）%s", skipped, warningsHead(warnings))
	}
	if err := s.SaveResults(userID, projectID, results, ip); err != nil {
		return 0, skipped, warnings, err
	}
	s.audit.Log(userID, "导入", "调研访谈",
		fmt.Sprintf("项目 %d 判定填写表导入：生效 %d 条 / 跳过 %d 条（判定结果随导入生效）", projectID, len(results), skipped),
		"成功", ip)
	return len(results), skipped, warnings, nil
}

func warningsHead(warnings []string) string {
	if len(warnings) == 0 {
		return ""
	}
	head := warnings[0]
	if len(warnings) > 1 {
		head += fmt.Sprintf("（等 %d 条警告）", len(warnings))
	}
	return "；" + head
}

// SaveResultsJSON 保存访谈结果（JSON 字符串入口，与前端 api.saveResults 等价）。
func (s *InterviewService) SaveResultsJSON(userID, projectID int64, resultsJSON, ip string) error {
	var results []models.InterviewResult
	if err := json.Unmarshal([]byte(resultsJSON), &results); err != nil {
		return fmt.Errorf("results JSON 解析失败: %w", err)
	}
	return s.SaveResults(userID, projectID, results, ip)
}

// ListResultsForProject 项目访谈结果读取。
func (s *InterviewService) ListResultsForProject(projectID int64) ([]*models.InterviewResult, error) {
	return s.repo.ListResults(projectID)
}

// LoadQuestionBank 项目题库加载（WP6 AC-016：questionbank_id 绑定 + 回退默认）。
func (s *InterviewService) LoadQuestionBank(projectID int64) (string, []*models.InterviewItem, error) {
	return s.repo.LoadQuestionBank(projectID)
}

// ImportQuestionBank 题库包导入（WP6 AC-017，写审计；校验失败不落库）。
func (s *InterviewService) ImportQuestionBank(userID int64, path, ip string) (*repositories.QuestionBankMeta, []string, error) {
	meta, errs, err := s.repo.ImportQuestionBank(path)
	if err != nil {
		return nil, nil, err
	}
	if len(errs) == 0 {
		s.audit.Log(userID, "导入", "题库包",
			fmt.Sprintf("题库包 %s（%s）导入成功", meta.StdID, meta.Version), "成功", ip)
	} else {
		s.audit.Log(userID, "导入", "题库包",
			fmt.Sprintf("题库包导入校验失败：%d 项错误", len(errs)), "失败", ip)
	}
	return meta, errs, nil
}
