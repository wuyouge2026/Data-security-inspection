package services

// scheduler_svc.go —— 成熟 DSPM 口径的发现任务调度器（单机惰性执行）：
// tech_check / sensitive_scan / depth:<engine> / batch 四类任务到期串行执行，
// 结果写 evidence/tech_check/scheduler last_result，全程审计。

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"dsra-go/engines/layera"
	"dsra-go/repositories"
)

// layeraScanFile 敏感扫描 helper（调度任务执行入口）。
func layeraScanFile(path, rulesDir string) (*layera.ScanResult, error) {
	return layera.ScanFile(path, rulesDir)
}

// svcBatchRun 批量任务单执行 helper（返回 done/total 摘要）。
func svcBatchRun(projectID int64, taskPath string, userID int64, ip string) (map[string]any, error) {
	return map[string]any{"done": 0, "total": 0}, fmt.Errorf("batch 调度经 BatchService 执行（见 RunDueJobs 注入）")
}

// SchedulerService 调度服务。
type SchedulerService struct {
	repo        *repositories.SchedulerRepo
	techChecks  *TechCheckService
	classify    *ClassifyService
	depth       *DepthService
	batch       *BatchService
	audit       *AuditService
	rulesDirFn  func() string
	runMu       sync.Mutex // AUD-P2-16：RunDueJobs 互斥（防仪表盘并发重复执行到期任务）
}

func (s *SchedulerService) rulesDir() string {
	if s.rulesDirFn != nil {
		return s.rulesDirFn()
	}
	if v := os.Getenv("DSRA_RULES_DIR"); v != "" {
		return v
	}
	return "rules"
}

// SetBatch 注入批量服务（kind=batch 任务执行）。
func (s *SchedulerService) SetBatch(b *BatchService) { s.batch = b }

// SetRulesDirFn 注入规则目录。
func (s *SchedulerService) SetRulesDirFn(fn func() string) { s.rulesDirFn = fn }

// SetDeps 注入执行依赖。
func (s *SchedulerService) SetDeps(tech *TechCheckService, cls *ClassifyService,
	depth *DepthService, rulesDirFn func() string) {
	s.techChecks = tech
	s.classify = cls
	s.depth = depth
	s.rulesDirFn = rulesDirFn
}

// Create 新建调度任务（写审计；主动类任务须 scope_ref）。
func (s *SchedulerService) Create(userID, projectID int64, name, kind, target string,
	intervalHrs int, scopeRef, ip string) (int64, error) {
	needsAuth := kind == "layerb" || strings.HasPrefix(kind, "depth")
	if needsAuth && strings.TrimSpace(scopeRef) == "" {
		s.audit.Log(userID, "授权确认", "发现任务调度",
			fmt.Sprintf("项目 %d 任务 %q 创建被拒绝：授权凭证缺失", projectID, name), "失败：未授权", ip)
		return 0, fmt.Errorf("主动核查类调度任务须提供授权凭证（scope_ref）")
	}
	id, err := s.repo.Create(projectID, name, kind, target, intervalHrs, scopeRef, userID)
	if err != nil {
		return 0, err
	}
	s.audit.Log(userID, "新增", "发现任务调度",
		fmt.Sprintf("项目 %d 调度任务 %q（%s，每 %d 小时）创建", projectID, name, kind, intervalHrs), "成功", ip)
	return id, nil
}

// List 任务清单。
func (s *SchedulerService) List(projectID int64) ([]repositories.ScheduledJob, error) {
	return s.repo.List(projectID)
}

// SetEnabled / Delete
func (s *SchedulerService) SetEnabled(userID, id int64, enabled bool, ip string) error {
	if err := s.repo.SetEnabled(id, enabled); err != nil {
		return err
	}
	s.audit.Log(userID, "修改", "发现任务调度",
		fmt.Sprintf("调度任务 #%d %s", id, map[bool]string{true: "启用", false: "停用"}[enabled]), "成功", ip)
	return nil
}

func (s *SchedulerService) Delete(userID, id int64, ip string) error {
	if err := s.repo.Delete(id); err != nil {
		return err
	}
	s.audit.Log(userID, "删除", "发现任务调度", fmt.Sprintf("调度任务 #%d 已删除", id), "成功", ip)
	return nil
}

// RunDueJobs 到期任务串行执行（惰性：由前端仪表盘/启动时调用；写审计）。
func (s *SchedulerService) RunDueJobs(userID int64, ip string) ([]map[string]any, error) {
	s.runMu.Lock()
	defer s.runMu.Unlock()
	due, err := s.repo.DueJobs()
	if err != nil {
		return nil, err
	}
	results := []map[string]any{}
	for _, j := range due {
		r := s.runOne(userID, j, ip)
		results = append(results, r)
	}
	return results, nil
}

func (s *SchedulerService) runOne(userID int64, j repositories.ScheduledJob, ip string) map[string]any {
	out := map[string]any{"id": j.ID, "name": j.Name, "kind": j.Kind, "status": "done"}
	var result string
	var status string
	switch j.Kind {
	case "tech_check":
		if _, err := s.techChecks.RunFile(userID, j.ProjectID, j.Target, ip); err != nil {
			status, result, out["status"] = "error", err.Error(), "failed"
		} else {
			status, result = "成功", "核查完成入库"
		}
	case "sensitive_scan":
		rulesDir := s.rulesDir()
		res, err := layeraScanFile(j.Target, rulesDir)
		if err != nil {
			status, result, out["status"] = "error", err.Error(), "failed"
		} else {
			hits := 0
			for _, o := range res.Outcomes {
				hits += o.Hits
			}
			status, result = "成功", fmt.Sprintf("敏感命中 %d 处", hits)
			out["hits"] = hits
		}
	case "batch":
		if s.batch == nil {
			status, result, out["status"] = "error", "批量服务未注入", "failed"
		} else if rep, berr := s.batch.RunTaskFile(userID, j.ProjectID, j.Target, ip); berr != nil {
			status, result, out["status"] = "error", berr.Error(), "failed"
		} else {
			status, result = "成功", fmt.Sprintf("批量完成 %d/%d", rep.Done, len(rep.Results))
		}
	case "depth", "layerb":
		status, result, out["status"] = "skipped", "主动核查类任务请在工作台手动执行（须实时授权确认）", "skipped"
	default:
		status, result, out["status"] = "error", "未知任务类型", "failed"
	}
	out["result"] = result
	_ = status
	if err := s.repo.RecordRun(j.ID, result); err != nil {
		out["record_error"] = err.Error()
	}
	s.audit.Log(userID, "调度执行", "发现任务调度",
		fmt.Sprintf("调度任务 %q（%s）：%s", j.Name, j.Kind, result),
		map[bool]string{true: "成功", false: "失败"}[out["status"] != "failed"], ip)
	return out
}
