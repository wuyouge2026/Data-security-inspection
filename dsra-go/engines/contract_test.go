package engines

import (
	"testing"
)

type stubEngine struct{ spec EngineSpec }

func (s stubEngine) Spec() EngineSpec { return s.spec }
func (s stubEngine) Run(RunContext) (*EngineResult, error) {
	return &EngineResult{EngineID: s.spec.ID, Findings: []Finding{
		{RuleID: "baseline.x", ItemCode: "4-2-1-001", Verdict: VerdictPartial},
	}}, nil
}

// TestRegistryLifecycle 注册表：注册/查询/冲突/分层过滤。
func TestRegistryLifecycle(t *testing.T) {
	r := NewRegistry()
	a := stubEngine{spec: EngineSpec{ID: "baseline_mysql", Layer: LayerA, Version: "1.0", Capabilities: []string{"baseline"}}}
	b := stubEngine{spec: EngineSpec{ID: "asset_discovery", Layer: LayerB, Version: "0.1", RequiresAuth: true}}
	if err := r.Register(a); err != nil {
		t.Fatal(err)
	}
	if err := r.Register(b); err != nil {
		t.Fatal(err)
	}
	// 重复注册冲突
	if err := r.Register(a); err == nil {
		t.Error("duplicate registration should fail")
	}
	got, err := r.Get("baseline_mysql")
	if err != nil {
		t.Fatal(err)
	}
	res, err := got.Run(RunContext{})
	if err != nil || len(res.Findings) != 1 || res.Findings[0].Verdict != VerdictPartial {
		t.Fatalf("run stub: %+v err=%v", res, err)
	}
	layerB := r.List(LayerB)
	if len(layerB) != 1 || layerB[0].ID != "asset_discovery" {
		t.Errorf("layer_b list = %+v", layerB)
	}
	all := r.List("")
	if len(all) != 2 || all[0].ID > all[1].ID {
		t.Errorf("all list not sorted/stable: %+v", all)
	}
	if _, err := r.Get("ghost"); err == nil {
		t.Error("unregistered engine should error")
	}
}
