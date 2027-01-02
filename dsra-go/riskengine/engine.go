// Package riskengine 是全项目唯一的风险等级评定实现（Go 版移植自 Python risk_engine.py）。
//
// 双口径（与 Python v2.1 标准合规改造一致，GB/T 45577-2025 第 9 章）：
//  1. 主评价路径：标准定性矩阵（9.3 表 4）——危害程度 5 级（低/中/较高/高/很高，赋值 1-5）
//     × 发生可能性 3 级（低/中/高，赋值 1-3）→ 风险等级 5 级（重大/高/中/低/轻微）；
//  2. 乘积法 1-25 分保留为附录 D.3（R=σ×V）量化参考路径：
//     得分 = 危害程度 × 发生可能性；>= 高阈值 → high；>= 中阈值 → medium；否则 low。
//
// 对等硬要求（开发方案 3.2/4）：与 Python 版输出逐格一致，含钳制语义
// （Python round() 为银行家舍入，Go 用 math.RoundToEven 复刻）。
package riskengine

import (
	"math"
	"strconv"
	"strings"
)

// 标准定性评价常量（9.2/9.3）
const (
	StandardLikelihoodMin = 1
	StandardLikelihoodMax = 3
	HazardMin             = 1
	HazardMax             = 5
)

// 标准风险等级（9.3）：重大/高/中/低/轻微
const (
	LevelCritical = "重大"
	LevelHigh     = "高"
	LevelMedium   = "中"
	LevelLow      = "低"
	LevelMinor    = "轻微"
)

// HazardLevelNames 危害程度赋值 → 级别名称（9.2.2 表 2）
var HazardLevelNames = map[int]string{
	1: "低", 2: "中", 3: "较高", 4: "高", 5: "很高",
}

// LikelihoodLevelNames 发生可能性赋值 → 级别名称（9.2.3 表 3）
var LikelihoodLevelNames = map[int]string{
	1: "低", 2: "中", 3: "高",
}

// standardRiskMatrix 标准风险评价矩阵（9.3 表 4），键为 {可能性赋值, 危害赋值}。
// 与 Python 版 _STANDARD_MATRIX_ROWS 逐元素 reversed() 后 zip(range(1,6)) 结果一致：
//	l=3（高）: 原列('重大','重大','中','低','轻微') 反序 → h1轻微 h2低 h3中 h4重大 h5重大
//	l=2（中）: 原列('重大','高','低','低','轻微') 反序 → h1轻微 h2低 h3低 h4高   h5重大
//	l=1（低）: 原列('中','中','轻微','轻微','轻微') 反序 → h1轻微 h2轻微 h3轻微 h4中 h5中
var standardRiskMatrix = map[[2]int]string{
	{3, 1}: LevelMinor, {3, 2}: LevelLow, {3, 3}: LevelMedium, {3, 4}: LevelCritical, {3, 5}: LevelCritical,
	{2, 1}: LevelMinor, {2, 2}: LevelLow, {2, 3}: LevelLow, {2, 4}: LevelHigh, {2, 5}: LevelCritical,
	{1, 1}: LevelMinor, {1, 2}: LevelMinor, {1, 3}: LevelMinor, {1, 4}: LevelMedium, {1, 5}: LevelMedium,
}

// 乘积法默认阈值（1-25 分制）
const (
	DefaultHighThreshold   = 15
	DefaultMediumThreshold = 6
	ScoreMin               = HazardMin * HazardMin // 1
	ScoreMax               = HazardMax * HazardMax // 25
)

// Clamp 钳制到 [lo, hi]；复刻 Python 语义：int(round(float(v)))（银行家舍入），
// 非数值输入返回下界。
func Clamp(value float64, lo, hi int) int {
	v := int(math.RoundToEven(value))
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// ClampHazard 钳制危害程度赋值（1-5）。非法输入（非数值）返回下界 1。
func ClampHazard(raw string) int {
	if v, ok := parseNumeric(raw); ok {
		return Clamp(v, HazardMin, HazardMax)
	}
	return HazardMin
}

// ClampLikelihood 钳制发生可能性赋值（1-5，乘积法口径）。
func ClampLikelihood(raw string) int {
	if v, ok := parseNumeric(raw); ok {
		return Clamp(v, HazardMin, HazardMax)
	}
	return HazardMin
}

func parseNumeric(raw string) (float64, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, false
	}
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return 0, false
	}
	// AUD-P3：显式拒绝 NaN/±Inf（int() 转换跨平台结果不一致）。
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0, false
	}
	return v, true
}

// GetHazardLevelName 危害程度赋值（1-5）→ 级别名称。
func GetHazardLevelName(hazardLevel int) string {
	return HazardLevelNames[Clamp(float64(hazardLevel), HazardMin, HazardMax)]
}

// GetLikelihoodLevelName 发生可能性赋值（1-3）→ 级别名称。
func GetLikelihoodLevelName(likelihood int) string {
	return LikelihoodLevelNames[Clamp(float64(likelihood), StandardLikelihoodMin, StandardLikelihoodMax)]
}

// ClassifyStandard 按标准 9.3 表 4 定性矩阵评定风险等级。
func ClassifyStandard(hazardLevel, likelihood int) string {
	h := Clamp(float64(hazardLevel), HazardMin, HazardMax)
	l := Clamp(float64(likelihood), StandardLikelihoodMin, StandardLikelihoodMax)
	return standardRiskMatrix[[2]int{l, h}]
}

// AssessStandard 标准定性评价：一步返回（危害名称, 可能性名称, 标准等级）。
func AssessStandard(hazardLevel, likelihood int) (string, string, string) {
	return GetHazardLevelName(hazardLevel), GetLikelihoodLevelName(likelihood),
		ClassifyStandard(hazardLevel, likelihood)
}

// CalculateRiskScore 乘积法得分 = clamp(危害,1,5) × clamp(可能性,1,5)。
func CalculateRiskScore(hazardLevel, likelihood int) int {
	h := Clamp(float64(hazardLevel), HazardMin, HazardMax)
	l := Clamp(float64(likelihood), HazardMin, HazardMax)
	return h * l
}

// ClassifyScore 按阈值划分等级：high / medium / low。
func ClassifyScore(score int, highThreshold, mediumThreshold int) string {
	if score >= highThreshold {
		return "high"
	}
	if score >= mediumThreshold {
		return "medium"
	}
	return "low"
}

// GetRiskLevel 乘积法评定（默认阈值 15/6）。
func GetRiskLevel(hazardLevel, likelihood int) string {
	return ClassifyScore(CalculateRiskScore(hazardLevel, likelihood),
		DefaultHighThreshold, DefaultMediumThreshold)
}

// AssessRisk 乘积法一步返回（得分, 等级）。
func AssessRisk(hazardLevel, likelihood int) (int, string) {
	score := CalculateRiskScore(hazardLevel, likelihood)
	return score, ClassifyScore(score, DefaultHighThreshold, DefaultMediumThreshold)
}

// ParseThreshold 复刻 Python _parse_threshold：非法或超出 1-25（旧百分制遗留）返回 ok=false。
func ParseThreshold(raw string) (int, bool) {
	v, ok := parseNumeric(raw)
	if !ok {
		return 0, false
	}
	n := int(math.RoundToEven(v))
	if n < ScoreMin || n > ScoreMax {
		return 0, false
	}
	return n, true
}

// LoadThresholdsDefense 阈值防御：medium 不得 >= high（对齐 Python load_thresholds 防御分支）。
func LoadThresholdsDefense(high, medium int) (int, int) {
	if medium >= high {
		if high == DefaultHighThreshold {
			medium = DefaultMediumThreshold
		} else {
			medium = high - 1
		}
	}
	return high, medium
}
