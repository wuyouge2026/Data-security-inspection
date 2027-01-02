package services

// report_national_test.go —— 国家影响层条件化验证：
// 仅 InvolvesCoreData=true 的项目在风险描述后追加“对国家而言”层；普通项目不含。

import (
	"strings"
	"testing"

	"dsra-go/models"
)

func TestNationalLayerConditional(t *testing.T) {
	newData := func(cii bool) *ReportData {
		return &ReportData{
			Project: &models.Project{Name: "测试项目", IsCII: cii}, // 决策④：触发改为 IsCII
			Risks: []*models.Risk{
				{RiskDimension: "数据安全管理", RiskCategory: "1-1. 安全管理制度",
					RiskDescription: "数据安全管理制度缺失或不完善，制度约束全面缺位，影响层面：对企业而言，安全事件易发多发。"},
				{RiskDimension: "个人信息保护", RiskCategory: "4-3. 个人信息同意",
					RiskDescription: "处理个人信息未取得同意，影响层面：对个人而言，同意权受损；对企业而言，直接违法。"},
				{RiskDimension: "未知维度", RiskCategory: "X",
					RiskDescription: "测试描述，影响层面：对企业而言，损失。"},
			},
		}
	}

	// 普通项目：不含国家层
	out := newData(false).toReportgen()
	for _, row := range out.Risks {
		if strings.Contains(row[3], "对国家而言") {
			t.Errorf("普通项目描述不应含国家层: %s", row[3])
		}
		if !strings.Contains(row[3], "影响层面：") {
			t.Errorf("描述应保留影响层面: %s", row[3])
		}
	}

	// 核心数据（关基口径）项目：每条追加国家层，且按维度取句
	out = newData(true).toReportgen()
	if got := out.Risks[0][3]; !strings.Contains(got, "对国家而言，数据安全管理体系失效") {
		t.Errorf("管理类风险未按维度追加国家层: %s", got)
	}
	if got := out.Risks[1][3]; !strings.Contains(got, "对国家而言，大规模个人信息违规处理") {
		t.Errorf("个人信息类风险未按维度追加国家层: %s", got)
	}
	if got := out.Risks[2][3]; !strings.Contains(got, "对国家而言，上述风险失控") {
		t.Errorf("未知维度未落默认国家层: %s", got)
	}
}
