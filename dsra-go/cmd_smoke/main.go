package main

// smoke_disposal.go —— 服务层真模型全链路冒烟工具（须在 dsra-go cwd 下运行：
// go run ./cmd_smoke —— 连生产库 data/dsra-go.db + LoadAIConfig + 直连 LLM）。
// 用途：AI 生成链路（处置建议/描述规范化）的真模型质量验证；只读业务数据 + 写审计。

import (
	"flag"
	"fmt"
	"os"

	"dsra-go/core"
	"dsra-go/services"
)

func main() {
	riskID := flag.Int64("risk", 91, "风险 ID")
	flag.Parse()
	db, err := core.MustOpen("data/dsra-go.db") // 经 core 层打开（架构边界：cmd 不直接 import database/sql）
	if err != nil {
		fmt.Println("open:", err)
		os.Exit(1)
	}
	defer db.Close()
	svc := services.New(db) // 不调 Bootstrap：冒烟只需 repo/audit/LLM 链路
	adv, err := svc.Risks.GenerateDisposalSuggestion(1, *riskID, "127.0.0.1")
	if err != nil {
		fmt.Println("generate:", err)
		os.Exit(1)
	}
	fmt.Printf("method=%s risk_source=%s\nreason=%s\n--- 回填到处置措施表单的文本 ---\n%s\n--- PASS ---\n",
		adv.Method, adv.RiskSourceID, adv.Reason, adv.Suggestion)
}
