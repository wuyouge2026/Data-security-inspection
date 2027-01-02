package services

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"dsra-go/crypto"
	"dsra-go/models"
	"dsra-go/repositories"
)

// EvidenceImportService 证据导入服务（F1 融合阶段一）。
//
// 语义（开发方案 5.2 / 评估报告附录 B）：
//   - 证据交换 JSON（schema_version 兼容解析）→ 逐条 finding 草稿入库（不自动定级）；
//   - 证据原始 JSON 以 DSRA-ENC1 加密留存（原始材料不外泄）；
//   - 逐条人工复核：confirmed 后 fail/partial 类 finding 自动生成风险识别记录
//     （RiskSource 携带证据溯源锚点），pass/not_found 仅记录"已核对无风险"；
//   - 资产清单可一键填充数据资产台账（结构化资产表）。
//
// 加密密钥：与 EvidenceService 共用随机数据密钥（data/evidence/.evidence_key）。
type EvidenceImportService struct {
	repo     *repositories.EvidenceImportRepo
	risks    *repositories.RiskRepo
	survey   *repositories.SurveyRepo
	projects *repositories.ProjectRepo
	audit    *AuditService
	dbPath   string
	keyMu    sync.Mutex // 保护 key 懒加载（修复 P2 并发首用数据竞争）
	key      []byte
}

func (s *EvidenceImportService) SetDBPath(p string) { s.dbPath = p }

// supportedSchemaVersions 兼容的交换 Schema 主版本。
const supportedSchemaMajor = "1"

// categoryDimension 证据类别 → 风险维度映射（可后续配置化）。
var categoryDimension = map[string]string{
	"sensitive_storage": "数据处理活动",
	"weak_password":     "数据安全技术",
	"config_baseline":   "数据安全技术",
	"vulnerability":     "数据安全技术",
	"tls":               "数据安全技术",
	"asset":             "数据安全管理",
}

func mapDimension(category string) string {
	if d, ok := categoryDimension[category]; ok {
		return d
	}
	return "数据安全技术"
}

// validVerdict 证据判定五态（与 DSRA 层次 A 对齐）。
func validVerdict(v string) bool {
	switch v {
	case "pass", "partial", "fail", "not_found", "error":
		return true
	}
	return false
}

// ImportResult 导入摘要。
type ImportResult struct {
	ImportID int64    `json:"import_id"`
	Findings int      `json:"findings"`
	Assets   int      `json:"assets"`
	Skipped  int      `json:"skipped"`
	Warnings []string `json:"warnings,omitempty"`
	RawFile  string   `json:"raw_file"`
}

// ImportFile 解析并导入证据交换 JSON（写审计；原始 JSON 加密留存）。
func (s *EvidenceImportService) ImportFile(userID, projectID int64, jsonPath, ip string) (*ImportResult, error) {
	// AUD-P2-05：与其他导入入口统一的内存防护（500MB 上限）。
	if err := errIfFileTooLarge(jsonPath, MaxEvidenceBytes, "证据 JSON"); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		return nil, fmt.Errorf("读取证据文件失败: %w", err)
	}
	var bundle models.EvidenceBundle
	if err := json.Unmarshal(raw, &bundle); err != nil {
		return nil, fmt.Errorf("证据 JSON 解析失败: %w", err)
	}
	if bundle.SchemaVersion == "" ||
		!strings.HasPrefix(bundle.SchemaVersion, supportedSchemaMajor+".") {
		return nil, fmt.Errorf("schema_version %q 不受支持（当前兼容 %s.x）",
			bundle.SchemaVersion, supportedSchemaMajor)
	}
	if _, err := s.projects.GetByID(projectID); err != nil {
		return nil, fmt.Errorf("项目不存在: %w", err)
	}

	res := &ImportResult{Findings: 0, Assets: len(bundle.Assets)}
	var warnings []string

	// 登记批次（先无 raw 路径，拿到 ID 后加密留存并回填）
	importID, err := s.repo.CreateImport(projectID,
		filepath.Base(jsonPath), bundle.SchemaVersion,
		bundle.Producer.Product, bundle.Producer.Version,
		bundle.GeneratedAt, "", "", userID)
	if err != nil {
		return nil, err
	}
	res.ImportID = importID
	// 原始 JSON DSRA-ENC1 加密留存
	evDir := filepath.Join(s.evidenceImportDir(), fmt.Sprintf("%d", importID))
	if err := os.MkdirAll(evDir, 0o755); err != nil {
		return nil, err
	}
	rawPath := filepath.Join(evDir, "bundle.json.enc")
	k, err := s.dataKey()
	if err != nil {
		return nil, err
	}
	if err := crypto.WriteEncryptedFile(rawPath, raw, k); err != nil {
		return nil, fmt.Errorf("证据加密留存失败: %w", err)
	}
	_ = s.repo.SetImportRawPath(importID, rawPath)

	// 资产清单留存
	if len(bundle.Assets) > 0 {
		assetsJSON, _ := json.Marshal(bundle.Assets)
		if err := s.repo.SetImportAssetsJSON(importID, string(assetsJSON)); err != nil {
			return nil, err
		}
	}

	// 逐条 finding 草稿入库
	for _, f := range bundle.Findings {
		if f.RuleID == "" || !validVerdict(f.Verdict) {
			res.Skipped++
			warnings = append(warnings, fmt.Sprintf("跳过无效 finding（rule_id=%q verdict=%q）",
				f.RuleID, f.Verdict))
			continue
		}
		targetJSON := ""
		if f.Target != nil {
			if b, e := json.Marshal(f.Target); e == nil {
				targetJSON = string(b)
			}
		}
		row := &repositories.FindingRow{
			ImportID: importID, ProjectID: projectID,
			RuleID: f.RuleID, Category: f.Category, ItemCode: f.ItemCode,
			Verdict: f.Verdict, SeverityHint: f.SeverityHint,
			SummaryText: f.EvidenceSummary, DetailText: f.RawRef,
			TargetJSON: targetJSON, RawRef: f.RawRef,
		}
		if _, err := s.repo.InsertFinding(row); err != nil {
			warnings = append(warnings, fmt.Sprintf("finding %s 入库失败: %v", f.RuleID, err))
			res.Skipped++
			continue
		}
		res.Findings++
	}
	if len(warnings) > 0 {
		res.Warnings = warnings
	}
	res.RawFile = rawPath

	s.audit.Log(userID, "导入", "证据导入",
		fmt.Sprintf("项目 %d 证据批次 #%d 导入（findings %d / 资产 %d / 跳过 %d，原始件加密留存）",
			projectID, importID, res.Findings, res.Assets, res.Skipped), "成功", ip)
	return res, nil
}

func (s *EvidenceImportService) evidenceImportDir() string {
	root := s.dbPath
	if root == "" {
		root = "data"
	}
	return filepath.Join(filepath.Dir(root), "evidence_imports")
}

// dataKey 随机数据密钥（与 EvidenceService 同一密钥文件，懒加载共享）。
// AUD-P1-06：密钥不可用时 fail-closed，不得降级公开默认密钥。
func (s *EvidenceImportService) dataKey() ([]byte, error) {
	s.keyMu.Lock()
	defer s.keyMu.Unlock()
	if s.key != nil {
		return s.key, nil
	}
	root := s.dbPath
	if root == "" {
		root = "data"
	}
	k, err := crypto.LoadOrCreateDataKey(filepath.Join(filepath.Dir(root), "evidence", ".evidence_key"))
	if err != nil {
		if s.audit != nil {
			s.audit.Log(0, "证据加密", "证据导入",
				"数据密钥不可用，已拒绝加密操作（请从备份恢复 .evidence_key）: "+err.Error(), "失败", "")
		}
		return nil, fmt.Errorf("证据数据密钥不可用（请从备份恢复 .evidence_key）：%w", err)
	}
	s.key = k
	return k, nil
}

// ImportInternal 内部扫描结果持久化（层次 B/Web 探测复用 F1 复核链路；写审计）。
func (s *EvidenceImportService) ImportInternal(userID, projectID int64, sourceName string,
	findings []repositories.FindingRow, assetsJSON string, ip string) (int64, error) {
	importID, err := s.repo.CreateImport(projectID, sourceName, "1.0", "DSRA-Go",
		ServiceVersion, time.Now().Format(time.RFC3339), assetsJSON, "", userID)
	if err != nil {
		return 0, err
	}
	for i := range findings {
		findings[i].ImportID = importID
		findings[i].ProjectID = projectID
		if _, ierr := s.repo.InsertFinding(&findings[i]); ierr != nil {
			return importID, ierr
		}
	}
	s.audit.Log(userID, "导入", "证据导入",
		fmt.Sprintf("内部核查批次 #%d 入库（%s，finding %d 条，草稿待复核）",
			importID, sourceName, len(findings)), "成功", ip)
	return importID, nil
}

// ListImports 导入批次列表。
func (s *EvidenceImportService) ListImports(projectID int64) ([]repositories.ImportRow, error) {
	return s.repo.ListImports(projectID)
}

// ListFindings finding 列表（状态可选）。
func (s *EvidenceImportService) ListFindings(projectID, importID int64, status string) ([]repositories.FindingRow, error) {
	return s.repo.ListFindings(projectID, importID, status)
}

// ReviewFinding 逐条人工复核：
//   - confirmed：fail/partial/error 类 finding 自动生成风险识别记录（溯源锚点回填）；
//     pass/not_found 仅标记"已核对无风险"，不生成风险；
//   - rejected：不采纳。
func (s *EvidenceImportService) ReviewFinding(userID int64, findingID int64, status, ip string) (*models.Risk, error) {
	f, err := s.repo.GetFinding(findingID)
	if err != nil {
		return nil, err
	}
	if f.ReviewStatus != "pending" {
		return nil, fmt.Errorf("finding %d 已复核（%s），不可重复操作", f.ID, f.ReviewStatus)
	}
	switch status {
	case "confirmed":
		var created *models.Risk
		if f.Verdict == "fail" || f.Verdict == "partial" || f.Verdict == "error" {
			desc := f.SummaryText
			if desc == "" {
				desc = f.DetailText
			}
			if desc == "" {
				desc = "证据 finding " + f.RuleID
			}
			risk := &models.Risk{
				ProjectID: f.ProjectID, RiskDimension: mapDimension(f.Category),
				RiskCategory: f.RuleID, RiskDescription: desc,
				RiskSource: fmt.Sprintf("证据导入 #%d / finding %d", f.ImportID, f.ID),
				CreatedBy:  userID,
			}
			riskID, err := s.risks.CreateRisk(risk)
			if err != nil {
				return nil, err
			}
			created = risk
			created.ID = riskID
			// AUD-P2-10：任一后续步骤失败即回滚已建风险/解除关联，
			// 避免复核重试产生重复风险。
			if err := s.repo.LinkRisk(f.ID, riskID); err != nil {
				if derr := s.risks.DeleteRisk(riskID); derr != nil {
					return nil, fmt.Errorf("关联 finding 失败（%v），且回滚已建风险 %d 也失败（%v），请手工清理", err, riskID, derr)
				}
				return nil, fmt.Errorf("关联 finding 失败（已回滚已建风险）: %w", err)
			}
		}
		if err := s.repo.SetFindingReview(f.ID, "confirmed", userID); err != nil {
			if created != nil {
				_ = s.repo.UnlinkRisk(f.ID)
				if derr := s.risks.DeleteRisk(created.ID); derr != nil {
					return nil, fmt.Errorf("更新复核状态失败（%v），且回滚已建风险 %d 也失败（%v），请手工清理", err, created.ID, derr)
				}
			}
			return nil, fmt.Errorf("更新复核状态失败（已回滚本次确认）: %w", err)
		}
		if created != nil {
			s.audit.Log(userID, "复核", "证据导入",
				fmt.Sprintf("finding %d（%s / %s）确认并生成风险 #%d（溯源：item_code=%s）",
					f.ID, f.RuleID, f.Verdict, created.ID, f.ItemCode), "成功", ip)
		} else {
			s.audit.Log(userID, "复核", "证据导入",
				fmt.Sprintf("finding %d（%s / %s）确认：核对无风险，不生成风险项",
					f.ID, f.RuleID, f.Verdict), "成功", ip)
		}
		return created, nil
	case "rejected":
		if err := s.repo.SetFindingReview(f.ID, "rejected", userID); err != nil {
			return nil, err
		}
		s.audit.Log(userID, "复核", "证据导入",
			fmt.Sprintf("finding %d（%s）驳回，不作为评估依据", f.ID, f.RuleID), "成功", ip)
		return nil, nil
	}
	return nil, fmt.Errorf("复核状态仅允许 confirmed/rejected")
}

// ImportAssets 将批次资产清单填充数据资产台账（结构化资产表；写审计）。
func (s *EvidenceImportService) ImportAssets(userID int64, importID int64, ip string) (int, error) {
	assetsJSON, _, err := s.repo.GetImportAssetsJSON(importID)
	if err != nil {
		return 0, err
	}
	if assetsJSON == "" {
		return 0, fmt.Errorf("该批次不含资产清单")
	}
	var assets []models.EvidenceAsset
	if err := json.Unmarshal([]byte(assetsJSON), &assets); err != nil {
		return 0, fmt.Errorf("资产清单解析失败: %w", err)
	}
	n := 0
	for _, a := range assets {
		desc := "工具箱检测资产"
		if len(a.Services) > 0 {
			var svcs []string
			for _, sv := range a.Services {
				svcs = append(svcs, fmt.Sprintf("%s:%d", sv.Type, sv.Port))
			}
			desc += "（" + strings.Join(svcs, "、") + "）"
		}
		if _, err := s.survey.InsertDataAssetStructured(
			importProjectID(s.repo, importID), a.IP, "", "", desc); err != nil {
			return n, err
		}
		n++
	}
	s.audit.Log(userID, "导入", "证据导入",
		fmt.Sprintf("批次 #%d 资产清单填充数据资产台账（%d 条）", importID, n), "成功", ip)
	return n, nil
}

// importProjectID 由仓储读取批次归属项目。
func importProjectID(repo *repositories.EvidenceImportRepo, importID int64) int64 {
	_, pid, _ := repo.GetImportAssetsJSON(importID)
	return pid
}
