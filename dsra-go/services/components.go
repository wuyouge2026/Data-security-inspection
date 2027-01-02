package services

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ComponentService 可选组件服务（F3）：manifest 探测 + stdio-JSON 协议运行器。
//
// 组件形态：components/<name>/manifest.json 声明 {name, version, capabilities, binary}；
// 协议：stdio-json-v1 —— 主程序将请求 JSON 写入组件 stdin，组件以 JSON 响应写 stdout。
// 组件缺失/超时/异常 → 诊断降级，不阻塞主程序。
type ComponentService struct {
	audit *AuditService
	root  string // 组件目录（默认 components；测试可注入绝对路径）
}

// SetRoot 注入组件目录。
func (s *ComponentService) SetRoot(p string) { s.root = p }

// componentsRoot 组件目录（exe 同目录 components/）。
func (s *ComponentService) componentsRoot() string {
	if s.root != "" {
		return s.root
	}
	return "components"
}

// ComponentStatus 组件状态。
type ComponentStatus struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Capabilities []string `json:"capabilities"`
	Available   bool   `json:"available"`
	Diagnostic  string `json:"diagnostic,omitempty"`
}

type componentManifest struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	Protocol     string   `json:"protocol"`
	Binary       string   `json:"binary"`
	Capabilities []string `json:"capabilities"`
}

// ListComponents 探测 components/ 目录全部组件状态。
func (s *ComponentService) ListComponents() ([]ComponentStatus, error) {
	root := s.componentsRoot()
	entries, err := os.ReadDir(root)
	if err != nil {
		if os.IsNotExist(err) {
			return []ComponentStatus{}, nil
		}
		return nil, err
	}
	var out []ComponentStatus
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		mf := filepath.Join(root, e.Name(), "manifest.json")
		data, rerr := os.ReadFile(mf)
		if rerr != nil {
			continue // 无 manifest 的目录跳过
		}
		var m componentManifest
		if jerr := json.Unmarshal(data, &m); jerr != nil || m.Name == "" {
			out = append(out, ComponentStatus{
				Name: e.Name(), Diagnostic: "manifest 解析失败: " + jerr.Error(),
			})
			continue
		}
		st := ComponentStatus{
			Name: m.Name, Version: m.Version, Capabilities: m.Capabilities,
		}
		if m.Protocol != "stdio-json-v1" {
			st.Diagnostic = fmt.Sprintf("不支持协议 %q", m.Protocol)
			out = append(out, st)
			continue
		}
		bin := filepath.Join(root, e.Name(), m.Binary)
		if _, berr := os.Stat(bin); berr != nil {
			st.Diagnostic = fmt.Sprintf("组件二进制缺失（%s）：请从组件包安装或现场构建", m.Binary)
			out = append(out, st)
			continue
		}
		st.Available = true
		out = append(out, st)
	}
	return out, nil
}

// validComponentName 组件名必须是单级目录名（AUD-P1-08：组件名来自前端，
// 回退分支会以它拼 manifest 与二进制路径——不做白名单即构成路径穿越执行任意二进制）。
func validComponentName(name string) bool {
	if name == "" || len(name) > 64 || strings.TrimSpace(name) != name {
		return false
	}
	if strings.ContainsAny(name, `/\.`) || filepath.Base(name) != name {
		return false
	}
	return true
}

// RunComponent 调用组件（stdio-JSON 协议；超时保护）。
func (s *ComponentService) RunComponent(name string, request any, timeout time.Duration) ([]byte, error) {
	if !validComponentName(name) {
		return nil, fmt.Errorf("组件名非法：%q", name)
	}
	statusList, err := s.ListComponents()
	if err != nil {
		return nil, err
	}
	var manifest *componentManifest
	var binPath string
	for _, st := range statusList {
		if st.Name == name {
			if !st.Available {
				return nil, fmt.Errorf("组件 %s 不可用：%s", name, st.Diagnostic)
			}
			break
		}
	}
	if manifest == nil {
		// 再读一次 manifest 拿 binary（探测只回了状态摘要）
		mf := filepath.Join(s.componentsRoot(), name, "manifest.json")
		data, rerr := os.ReadFile(mf)
		if rerr != nil {
			return nil, fmt.Errorf("组件 %s 不存在", name)
		}
		m := componentManifest{}
		if jerr := json.Unmarshal(data, &m); jerr != nil {
			return nil, jerr
		}
		manifest = &m
		binPath = filepath.Join(s.componentsRoot(), name, m.Binary)
		if _, berr := os.Stat(binPath); berr != nil {
			return nil, fmt.Errorf("组件二进制缺失（%s）", m.Binary)
		}
	}
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	reqJSON, _ := json.Marshal(request)
	out, err := runStdioComponent(binPath, reqJSON, timeout)
	if err != nil {
		return nil, err
	}
	return out, nil
}

// runStdioComponent 子进程执行：stdin 请求 / stdout 响应（超时保护）。
func runStdioComponent(binPath string, request []byte, timeout time.Duration) ([]byte, error) {
	cmd := execCommand(binPath)
	cmd.Stdin = strings.NewReader(string(request))
	var outBuf strings.Builder
	cmd.Stdout = &outBuf
	cmd.Stderr = &strings.Builder{}
	done := make(chan error, 1)
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("组件启动失败: %w", err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			return nil, fmt.Errorf("组件执行失败: %w（stdout: %s）", err, outBuf.String())
		}
	case <-time.After(timeout):
		_ = killProcess(cmd)
		return nil, fmt.Errorf("组件执行超时（%v）", timeout)
	}
	out := strings.TrimSpace(outBuf.String())
	if out == "" {
		return nil, fmt.Errorf("组件无输出")
	}
	return []byte(out), nil
}

func execCommand(bin string) *exec.Cmd { return exec.Command(bin) }

func killProcess(cmd *exec.Cmd) error {
	if cmd.Process != nil {
		return cmd.Process.Kill()
	}
	return nil
}

func sha256Hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// VerifyRulesPack 规则包完整性校验：rules/manifest.json 记录各文件 SHA256，
// 与实际文件比对，返回不一致清单（空 = 全部一致）。
func (s *ComponentService) VerifyRulesPack(rulesDir string) ([]string, error) {
	mf := filepath.Join(rulesDir, "manifest.json")
	data, err := os.ReadFile(mf)
	if err != nil {
		return nil, fmt.Errorf("规则包 manifest 缺失: %w", err)
	}
	var pack struct {
		Files []struct {
			Name   string `json:"name"`
			Sha256 string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(data, &pack); err != nil {
		return nil, fmt.Errorf("manifest 解析失败: %w", err)
	}
	var mismatch []string
	for _, f := range pack.Files {
		p := filepath.Join(rulesDir, f.Name)
		raw, err := os.ReadFile(p)
		if err != nil {
			mismatch = append(mismatch, f.Name+"（缺失）")
			continue
		}
		sum := sha256Hex(raw)
		if !strings.EqualFold(sum, f.Sha256) {
			mismatch = append(mismatch, fmt.Sprintf("%s（SHA256 不一致）", f.Name))
		}
	}
	return mismatch, nil
}
