package services

// capture.go —— 实时抓包（对齐 Python pcap_capture，外部工具调用降级方案）：
//   - 探测本机可用抓包工具（tcpdump / tshark / dumpcap），PATH + 常见安装路径；
//   - 不引入 gopacket/CGO（保持"纯 Go 无 CGO"交付优势），抓包执行委托外部工具；
//   - 授权门禁：CaptureLive 须 scopeRef（主动采集红线，与层次B一致）；
//   - 抓包产物（pcap 文件）衔接 depth.pcap_analyze 离线解析链路。
//
// 部署边界：Windows 现场需安装 Npcap（随附 dumpcap）；Linux/macOS 需 tcpdump
// 且进程具备抓包权限（root/cap_net_raw）。工具缺失时明确诊断，不阻塞主流程。

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"

	"dsra-go/engines/depth"
)

// CaptureService 实时抓包服务（外部工具委托）。
type CaptureService struct {
	depth *DepthService
	audit *AuditService
	// runFn 可注入（测试 mock）；默认 exec.CommandContext
	runFn func(ctx context.Context, name string, args ...string) ([]byte, error)
	// lookPath 可注入（测试 mock）
	lookPath func(name string) (string, error)
}

// captureTool 候选工具（按优先级）。
var captureTools = []string{"dumpcap", "tcpdump", "tshark"}

// CaptureToolInfo 抓包工具探测结果。
type CaptureToolInfo struct {
	Tool      string `json:"tool"`
	Path      string `json:"path"`
	Available bool   `json:"available"`
	Notes     string `json:"notes,omitempty"`
}

func (s *CaptureService) lookup(name string) (string, error) {
	if s.lookPath != nil {
		return s.lookPath(name)
	}
	return exec.LookPath(name)
}

// CheckTool 探测可用抓包工具。
func (s *CaptureService) CheckTool() CaptureToolInfo {
	for _, name := range captureTools {
		if p, err := s.lookup(name); err == nil {
			return CaptureToolInfo{Tool: name, Path: p, Available: true,
				Notes: "实时抓包将委托该工具执行（产物为 pcap 文件，衔接离线解析）"}
		}
	}
	return CaptureToolInfo{Available: false,
		Notes: "未找到抓包工具（Windows 需安装 Npcap 随附的 dumpcap；Linux/macOS 需 tcpdump）；请使用离线 pcap 文件导入解析"}
}

// CaptureLive 实时抓包：iface 抓秒级时长落盘 pcap，可选立即解析入库。
func (s *CaptureService) CaptureLive(userID, projectID int64, iface string,
	seconds int, outPath, scopeRef, ip string, analyze bool) (map[string]any, error) {

	if len(scopeRef) == 0 {
		if s.audit != nil {
			s.audit.Log(userID, "授权确认", "实时抓包",
				fmt.Sprintf("项目 %d 抓包被拒绝：授权凭证缺失", projectID), "失败：未授权", ip)
		}
		return nil, fmt.Errorf("未提供授权范围凭证（scope_ref）：实时采集必须在书面授权范围内执行")
	}
	tool := s.CheckTool()
	if !tool.Available {
		return nil, fmt.Errorf("%s", tool.Notes)
	}
	if iface == "" {
		return nil, fmt.Errorf("未指定抓包网卡（iface）")
	}
	if seconds <= 0 || seconds > 3600 {
		return nil, fmt.Errorf("抓包时长须在 1-3600 秒之间")
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(seconds+10)*time.Second)
	defer cancel()
	var args []string
	switch tool.Tool {
	case "tcpdump":
		args = []string{"-i", iface, "-w", outPath, "-U", "-G", fmt.Sprintf("%d", seconds), "-W", "1"}
	case "dumpcap":
		args = []string{"-i", iface, "-w", outPath, "-a", fmt.Sprintf("duration:%d", seconds)}
	case "tshark":
		args = []string{"-i", iface, "-w", outPath, "-a", fmt.Sprintf("duration:%d", seconds)}
	}
	run := s.runFn
	if run == nil {
		run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
			return exec.CommandContext(ctx, name, args...).CombinedOutput()
		}
	}
	out, err := run(ctx, tool.Tool, args...)
	if err != nil {
		msg := fmt.Sprintf("抓包执行失败（%s）：%v；输出：%s", tool.Tool, err, truncateRun(string(out), 400))
		if runtime.GOOS == "windows" {
			msg += "（Windows 抓包需要管理员权限 + Npcap）"
		}
		if s.audit != nil {
			s.audit.Log(userID, "抓包", "实时采集", msg, "失败", ip)
		}
		return nil, fmt.Errorf("%s", msg)
	}
	if _, serr := os.Stat(outPath); serr != nil {
		return nil, fmt.Errorf("抓包产物未生成：%s", outPath)
	}
	if s.audit != nil {
		s.audit.Log(userID, "抓包", "实时采集",
			fmt.Sprintf("项目 %d 于 %s 抓包 %d 秒 → %s（授权 %s）",
				projectID, iface, seconds, outPath, scopeRef), "成功", ip)
	}

	result := map[string]any{
		"tool": tool.Tool, "iface": iface, "seconds": seconds,
		"output": outPath, "analyzed": false,
	}
	if analyze {
		importID, count, derr := s.depth.Run(userID, projectID, "pcap_analyze", outPath, ip)
		if derr == nil {
			result["analyzed"] = true
			result["evidence_import_id"] = importID
			result["findings"] = count
		} else {
			result["analyze_error"] = derr.Error()
		}
	}
	return result, nil
}

func truncateRun(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

var _ = depth.DefaultWindowConfig // 引用保持（能力清单可见性）
