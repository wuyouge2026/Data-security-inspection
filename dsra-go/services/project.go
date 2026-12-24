package services

import (
	"fmt"

	"dsra-go/models"
	"dsra-go/repositories"
)

// ProjectService 评估项目与团队服务。
type ProjectService struct {
	projects *repositories.ProjectRepo
	team     *repositories.TeamRepo
	audit    *AuditService
}

// Create 新建项目（写审计）。
func (s *ProjectService) Create(userID int64, name, organization, ip string) (int64, error) {
	id, err := s.projects.Create(name, organization, userID)
	if err != nil {
		s.audit.Log(userID, "新增", "项目管理", fmt.Sprintf("项目「%s」创建失败", name), "失败："+err.Error(), ip)
		return 0, err
	}
	s.audit.Log(userID, "新增", "项目管理", fmt.Sprintf("项目「%s」（单位：%s）创建", name, organization), "成功", ip)
	return id, nil
}

// UpdateBasicInfo 更新评估主体信息（写审计；对齐 Python basic_info_widget）。
func (s *ProjectService) UpdateBasicInfo(userID int64, p *models.Project, ip string) error {
	if err := s.projects.UpdateBasicInfo(p); err != nil {
		s.audit.Log(userID, "修改", "基础信息配置",
			fmt.Sprintf("项目 %d 评估主体信息更新失败", p.ID), "失败："+err.Error(), ip)
		return err
	}
	s.audit.Log(userID, "修改", "基础信息配置",
		fmt.Sprintf("项目 %d（%s）评估主体信息已更新：单位 %s / 负责人 %s / %s",
			p.ID, p.Name, p.Organization, p.DataSecurityOfficer, p.AssessmentType), "成功", ip)
	return nil
}

// Get 查询项目。
func (s *ProjectService) Get(id int64) (*models.Project, error) { return s.projects.GetByID(id) }

// List 列出有效项目。
func (s *ProjectService) List() ([]*models.Project, error) { return s.projects.ListActive() }

// SoftDelete 软删除项目（写审计）。
func (s *ProjectService) SoftDelete(userID int64, id int64, ip string) error {
	p, err := s.projects.GetByID(id)
	if err != nil {
		return err
	}
	if err := s.projects.SoftDelete(id); err != nil {
		return err
	}
	s.audit.Log(userID, "删除", "项目管理", fmt.Sprintf("项目「%s」（ID=%d）删除", p.Name, id), "成功", ip)
	return nil
}

// AddTeamMember 添加评估团队成员（写审计）。
func (s *ProjectService) AddTeamMember(userID int64, m *models.AssessmentTeamMember, ip string) (int64, error) {
	id, err := s.team.AddMember(m)
	if err != nil {
		return 0, err
	}
	s.audit.Log(userID, "新增", "评估团队",
		fmt.Sprintf("项目 %d 添加成员「%s」（%s）", m.ProjectID, m.Name, m.Role), "成功", ip)
	return id, nil
}

// ListTeamMembers 团队成员列表。
func (s *ProjectService) ListTeamMembers(projectID int64) ([]*models.AssessmentTeamMember, error) {
	return s.team.ListMembers(projectID)
}

// RemoveTeamMember 删除团队成员（写审计）。
func (s *ProjectService) RemoveTeamMember(userID int64, projectID, memberID int64, ip string) error {
	if err := s.team.DeleteMember(projectID, memberID); err != nil {
		return err
	}
	s.audit.Log(userID, "删除", "评估团队",
		fmt.Sprintf("项目 %d 移除成员 ID=%d", projectID, memberID), "成功", ip)
	return nil
}
