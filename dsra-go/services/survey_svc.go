package services

// survey_svc.go —— 调研问卷服务（对齐 Python interview_widget 调研数据录入）：
// 业务系统 / 数据分类分级 / 处理活动 / 安全防护措施 / 安全事件 五类台账 CRUD，
// 全部写操作入审计；数据供报告第 3 章装配（data.toReportgen）。

import (
	"fmt"
	"strings"

	"dsra-go/models"
	"dsra-go/repositories"
)

// SurveyService 调研问卷服务。
type SurveyService struct {
	repo  *repositories.SurveyRepo
	audit *AuditService
}

// surveyKind 调研记录类型定义（kind → 校验与保存分派）。
const (
	kindBusinessSystem     = "business_system"
	kindDataClassification = "data_classification"
	kindDataActivity       = "data_activity"
	kindSecurityMeasure    = "security_measure"
	kindSecurityIncident   = "security_incident"
)

func mapStr(m map[string]any, key string) string {
	if v, ok := m[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func mapInt64(m map[string]any, key string) int64 {
	switch v := m[key].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	case int:
		return int64(v)
	}
	return 0
}

// GetAll 调研问卷聚合读取（五类；供前端问卷页签一次拉取）。
func (s *SurveyService) GetAll(projectID int64) (map[string]any, error) {
	bs, err := s.repo.ListBusinessSystems(projectID)
	if err != nil {
		return nil, err
	}
	dc, err := s.repo.ListDataClassification(projectID)
	if err != nil {
		return nil, err
	}
	da, err := s.repo.ListDataActivities(projectID)
	if err != nil {
		return nil, err
	}
	sm, err := s.repo.ListSecurityMeasures(projectID)
	if err != nil {
		return nil, err
	}
	si, err := s.repo.ListSecurityIncidents(projectID)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"business_systems": bs, "data_classification": dc, "data_activities": da,
		"security_measures": sm, "security_incidents": si,
	}, nil
}

// SaveRecord 保存调研记录（kind 分派；ID>0 更新）。
func (s *SurveyService) SaveRecord(userID, projectID int64, kind string, record map[string]any, ip string) (int64, error) {
	var (
		id      int64
		err     error
		title   string
		nameKey string
	)
	switch kind {
	case kindBusinessSystem:
		m := &models.BusinessSystem{ID: mapInt64(record, "id"), ProjectID: projectID,
			Name: mapStr(record, "name"), Description: mapStr(record, "description"),
			DataTypes: mapStr(record, "data_types"), UserScale: mapStr(record, "user_scale")}
		if strings.TrimSpace(m.Name) == "" {
			return 0, fmt.Errorf("业务系统名称为必填项")
		}
		id, err = s.repo.SaveBusinessSystem(m)
		title, nameKey = "业务系统", m.Name
	case kindDataClassification:
		m := &models.DataClassification{ID: mapInt64(record, "id"), ProjectID: projectID,
			DataName: mapStr(record, "data_name"), DataCategory: mapStr(record, "data_category"),
			DataLevel: mapStr(record, "data_level"), DataVolume: mapStr(record, "data_volume"),
			StorageLocation: mapStr(record, "storage_location")}
		if strings.TrimSpace(m.DataName) == "" {
			return 0, fmt.Errorf("数据名称为必填项")
		}
		id, err = s.repo.SaveDataClassification(m)
		title, nameKey = "分类分级", m.DataName
	case kindDataActivity:
		m := &models.DataActivity{ID: mapInt64(record, "id"), ProjectID: projectID,
			ActivityType: mapStr(record, "activity_type"), ActivityDescription: mapStr(record, "activity_description"),
			DataSubject: mapStr(record, "data_subject"), DataContent: mapStr(record, "data_content"),
			ProcessingPurpose: mapStr(record, "processing_purpose"), LegalBasis: mapStr(record, "legal_basis"),
			SecurityMeasures: mapStr(record, "security_measures")}
		if strings.TrimSpace(m.ActivityType) == "" {
			return 0, fmt.Errorf("活动类型为必填项")
		}
		id, err = s.repo.SaveDataActivity(m)
		title, nameKey = "处理活动", m.ActivityType
	case kindSecurityMeasure:
		m := &models.SecurityMeasure{ID: mapInt64(record, "id"), ProjectID: projectID,
			MeasureType: mapStr(record, "measure_type"), MeasureName: mapStr(record, "measure_name"),
			ImplementationStatus: mapStr(record, "implementation_status"), Description: mapStr(record, "description"),
			EvaluationDate: mapStr(record, "evaluation_date")}
		if strings.TrimSpace(m.MeasureName) == "" {
			return 0, fmt.Errorf("措施名称为必填项")
		}
		id, err = s.repo.SaveSecurityMeasure(m)
		title, nameKey = "防护措施", m.MeasureName
	case kindSecurityIncident:
		m := &models.SecurityIncident{ID: mapInt64(record, "id"), ProjectID: projectID,
			IncidentName: mapStr(record, "incident_name"), IncidentDate: mapStr(record, "incident_date"),
			IncidentContent: mapStr(record, "incident_content"), IncidentResult: mapStr(record, "incident_result"),
			HandlingMeasures: mapStr(record, "handling_measures")}
		if strings.TrimSpace(m.IncidentName) == "" {
			return 0, fmt.Errorf("事件名称为必填项")
		}
		id, err = s.repo.SaveSecurityIncident(m)
		title, nameKey = "安全事件", m.IncidentName
	default:
		return 0, fmt.Errorf("未知调研记录类型：%s", kind)
	}
	if err != nil {
		return 0, err
	}
	s.audit.Log(userID, "保存", "调研访谈",
		fmt.Sprintf("项目 %d %s「%s」已保存", projectID, title, nameKey), "成功", ip)
	return id, nil
}

// DeleteRecord 删除调研记录（写审计）。
func (s *SurveyService) DeleteRecord(userID, projectID int64, kind string, id int64, ip string) error {
	var err error
	switch kind {
	case kindBusinessSystem:
		err = s.repo.DeleteBusinessSystem(projectID, id)
	case kindDataClassification:
		err = s.repo.DeleteDataClassification(projectID, id)
	case kindDataActivity:
		err = s.repo.DeleteDataActivity(projectID, id)
	case kindSecurityMeasure:
		err = s.repo.DeleteSecurityMeasure(projectID, id)
	case kindSecurityIncident:
		err = s.repo.DeleteSecurityIncident(projectID, id)
	default:
		return fmt.Errorf("未知调研记录类型：%s", kind)
	}
	if err != nil {
		return err
	}
	s.audit.Log(userID, "删除", "调研访谈",
		fmt.Sprintf("项目 %d %s 记录 #%d 已删除", projectID, kind, id), "成功", ip)
	return nil
}
