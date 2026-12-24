# -*- coding: utf-8 -*-
"""ai_nlp/sidecar.py —— WP10 后续扩展：ML/NER 语义检测 sidecar（NDJSON stdio 协议）。

架构（INV-1 可降级）：
    Go 主程序（engines/layera/nlp.go）以子进程方式启动本脚本（常驻），通过
    stdin/stdout 逐行交换 NDJSON。模型缺失/torch 缺失/超时 → Go 侧自动降级为
    纯规则模式（INV-4），主流程不受任何影响。

模型：chinese-roberta-wwm-ext（HFL 哈工大讯飞中文 RoBERTa-wwm-ext，MLM 架构）。
用法（语义打分）：模型输出 mean-pooling 768 维句子向量，与预置"语义锚点"集合
（电话/证件/银行卡/姓名/地址/邮箱/测试样例/无关文本）计算余弦相似度，
实现：①规则命中候选的语义置信度二次判定（降噪）②未知字段的语义归类（发现）。

协议（每行一个 JSON）：
    请求 {"op":"ping"}                                          → {"ok":true,"model":...}
    请求 {"op":"semantic_score","texts":["客户手机号码 138..."]}  → {"ok":true,"results":[{"text":...,"best":...,"score":...,"scores":{...}}]}
    请求 {"op":"shutdown"}                                      → 退出
"""
import json
import os
import sys
import time

MODEL_DIR = os.environ.get("DSRA_NLP_MODEL", "")

# 语义锚点（中文上下文/字段名样例，代表各敏感类别；测试样例/无关文本用于降噪反向判定）
ANCHORS = {
    "phone":     ["手机号码", "联系电话", "手机号字段值", "客户手机"],
    "idcard":    ["身份证号码", "证件号码字段", "居民身份证", "证件号"],
    "bankcard":  ["银行卡号", "银行账户", "卡号字段值", "银行账号"],
    "name":      ["客户姓名", "人员姓名字段", "联系人姓名", "真实姓名"],
    "address":   ["家庭住址", "办公地址字段", "联系地址", "通讯地址"],
    "email":     ["电子邮箱", "邮件地址字段", "邮箱账号"],
    "secret":    ["密码", "密钥", "访问令牌", "API 密钥"],
    "testdata":  ["测试样例数据", "示例数据", "测试账号", "演示用假数据", "样例文本"],
    "irrelevant": ["订单编号", "备注说明", "系统日志", "页面标题", "商品名称"],
}

_state = {"tok": None, "model": None, "anchor_emb": None}


def load_model():
    """加载模型与锚点向量（一次性，约 24s）。"""
    import torch  # noqa: 延迟导入（INV-1 可降级）
    from transformers import AutoTokenizer, AutoModel
    _state["tok"] = AutoTokenizer.from_pretrained(MODEL_DIR)
    _state["model"] = AutoModel.from_pretrained(MODEL_DIR)
    _state["model"].eval()
    # 锚点向量预计算（每锚点取多条样例平均）
    anchor_emb = {}
    with torch.no_grad():
        for label, samples in ANCHORS.items():
            vecs = []
            for s in samples:
                inputs = _state["tok"](s, return_tensors="pt", truncation=True, max_length=64)
                out = _state["model"](**inputs)
                vecs.append(out.last_hidden_state[0].mean(dim=0))
            if vecs:
                anchor_emb[label] = torch.stack(vecs).mean(dim=0)
    _state["anchor_emb"] = anchor_emb
    return "hfl/chinese-roberta-wwm-ext"


def semantic_score(texts):
    """语义打分：每条文本 → 最相似锚点 + 余弦分数 + 全锚点分数表。"""
    import torch
    tok, model, anchor_emb = _state["tok"], _state["model"], _state["anchor_emb"]
    if tok is None:
        raise RuntimeError("模型未加载")
    results = []
    with torch.no_grad():
        for text in texts:
            inputs = tok(text, return_tensors="pt", truncation=True, max_length=128)
            emb = model(**inputs).last_hidden_state[0].mean(dim=0)
            scores = {}
            best_label, best_score = "unknown", -1.0
            for label, a in anchor_emb.items():
                cos = float(torch.nn.functional.cosine_similarity(emb, a, dim=0))
                scores[label] = round(cos, 4)
                if cos > best_score:
                    best_label, best_score = label, cos
            results.append({
                "text": text[:200],
                "best": best_label,
                "score": round(best_score, 4),
                "scores": scores,
            })
    return results


# ---- 风险评定语义锚点（4.17.8 NLP 智能评定）----
# 危害等级锚点（hazard_h5 很高 ~ h1 很低）：与风险描述句的语义相似度 → 危害初值
RISK_HAZARD_ANCHORS = {
    "h5": ["核心数据大规模泄露造成重大社会影响", "重要数据出境违规引发严重后果", "批量个人信息泄露造成重大损害"],
    "h4": ["特权账户失控导致数据泄露", "敏感数据未加密存储", "关键岗位未设双人双岗", "弱口令导致系统被入侵"],
    "h3": ["数据安全管理制度缺失", "岗位职责不清晰", "审计日志留存不足", "监督检查不到位"],
    "h2": ["人员培训考核不到位", "台账记录维护不及时", "制度文档未定期更新"],
    "h1": ["一般性文档记录问题", "轻微管理疏漏"],
}
# 可能性锚点（l3 高 ~ l1 低）
RISK_LIKELIHOOD_ANCHORS = {
    "l3": ["控制措施完全未建立未落实", "无任何防护措施", "未开展任何风险评估"],
    "l2": ["控制措施部分落实存在缺口", "制度不完善执行不到位", "监督不足定期检查缺失"],
    "l1": ["已有完善管控措施", "定期审核更新", "已有双人复核机制"],
}
_state["risk_haz_emb"] = None
_state["risk_lik_emb"] = None


def load_risk_anchors():
    """风险评定锚点向量预计算（随 load_model 一次性完成）。"""
    import torch
    tok, model = _state["tok"], _state["model"]
    def embed(anchors):
        out = {}
        with torch.no_grad():
            for label, samples in anchors.items():
                vecs = []
                for s in samples:
                    inputs = tok(s, return_tensors="pt", truncation=True, max_length=64)
                    vecs.append(model(**inputs).last_hidden_state[0].mean(dim=0))
                if vecs:
                    out[label] = torch.stack(vecs).mean(dim=0)
        return out
    _state["risk_haz_emb"] = embed(RISK_HAZARD_ANCHORS)
    _state["risk_lik_emb"] = embed(RISK_LIKELIHOOD_ANCHORS)


def risk_assess(texts):
    """风险评定：每条文本 → 危害(1-5)/可能性(1-3) + 各锚点余弦分数。"""
    import torch
    tok, model = _state["tok"], _state["model"]
    haz_emb, lik_emb = _state["risk_haz_emb"], _state["risk_lik_emb"]
    if tok is None or haz_emb is None:
        raise RuntimeError("模型未加载")
    haz_order = ["h5", "h4", "h3", "h2", "h1"]
    lik_order = ["l3", "l2", "l1"]
    results = []
    with torch.no_grad():
        for text in texts:
            inputs = tok(text, return_tensors="pt", truncation=True, max_length=128)
            emb = model(**inputs).last_hidden_state[0].mean(dim=0)
            haz_scores = {k: round(float(torch.nn.functional.cosine_similarity(emb, a, dim=0)), 4)
                          for k, a in haz_emb.items()}
            lik_scores = {k: round(float(torch.nn.functional.cosine_similarity(emb, a, dim=0)), 4)
                          for k, a in lik_emb.items()}
            # 相对分数（减去组内均值）取最高，避免相似度绝对值偏差
            haz_best = max(haz_order, key=lambda k: haz_scores[k] - sum(haz_scores.values()) / len(haz_scores))
            lik_best = max(lik_order, key=lambda k: lik_scores[k] - sum(lik_scores.values()) / len(lik_scores))
            results.append({
                "text": text[:200],
                "hazard": int(haz_best[1]),
                "likelihood": int(lik_best[1]),
                "hazard_scores": haz_scores,
                "likelihood_scores": lik_scores,
                "hazard_best": haz_best,
                "likelihood_best": lik_best,
            })
    return results


def similarity_match(texts, anchors, top_k=3):
    """动态锚点语义匹配（M1-T6 风险源匹配 / 通用）：每条 text → top-K 相似锚点。
    anchors: {label: [样例...]}；每次请求临时计算锚点向量（量小可接受）。"""
    import torch
    tok, model = _state["tok"], _state["model"]
    if tok is None:
        raise RuntimeError("模型未加载")
    def embed_batch(samples):
        vecs = []
        with torch.no_grad():
            for s in samples:
                inputs = tok(s, return_tensors="pt", truncation=True, max_length=64)
                vecs.append(model(**inputs).last_hidden_state[0].mean(dim=0))
        return torch.stack(vecs).mean(dim=0) if vecs else None
    anchor_emb = {}
    for label, samples in (anchors or {}).items():
        vec = embed_batch(samples)
        if vec is not None:
            anchor_emb[label] = vec
    results = []
    with torch.no_grad():
        for text in texts:
            inputs = tok(text, return_tensors="pt", truncation=True, max_length=128)
            emb = model(**inputs).last_hidden_state[0].mean(dim=0)
            scored = [(label, round(float(torch.nn.functional.cosine_similarity(emb, a, dim=0)), 4))
                      for label, a in anchor_emb.items()]
            scored.sort(key=lambda x: -x[1])
            results.append({
                "text": text[:200],
                "matches": [{"label": lb, "score": sc} for lb, sc in scored[:top_k]],
            })
    return results


def handle(req):
    op = req.get("op")
    if op == "ping":
        return {"ok": True, "model": "hfl/chinese-roberta-wwm-ext", "loaded": _state["tok"] is not None}
    if op == "similarity_match":
        t0 = time.time()
        try:
            results = similarity_match(req.get("texts", []), req.get("anchors", {}),
                                       int(req.get("top_k", 3)))
        except Exception as exc:  # noqa: 降级
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "results": results, "duration_ms": int((time.time() - t0) * 1000)}
    if op == "risk_assess":
        t0 = time.time()
        results = risk_assess(req.get("texts", []))
        return {"ok": True, "results": results, "duration_ms": int((time.time() - t0) * 1000)}
    if op == "semantic_score":
        t0 = time.time()
        results = semantic_score(req.get("texts", []))
        return {"ok": True, "results": results, "duration_ms": int((time.time() - t0) * 1000)}
    if op == "shutdown":
        return None
    return {"ok": False, "error": f"unknown op: {op}"}


def main():
    global MODEL_DIR
    if not MODEL_DIR:
        # 本地模型目录解析：模型随仓库放在 dsra-go/chinese-roberta-wwm-ext
        # （ai_nlp 的上一级）；兼容旧布局 dsra_software/（再上一级）。
        # 修复：原默认只找上一级路径（差一级），导致本地目录永不命中、
        # 回退到 HuggingFace hub——离线/网络抖动环境下加载失败。
        here = os.path.dirname(os.path.abspath(__file__))
        for cand in (os.path.join(here, "..", "chinese-roberta-wwm-ext"),
                     os.path.join(here, "..", "..", "chinese-roberta-wwm-ext")):
            if os.path.isdir(cand):
                MODEL_DIR = os.path.abspath(cand)
                break
        if not MODEL_DIR:
            MODEL_DIR = os.path.abspath(os.path.join(here, "..", "chinese-roberta-wwm-ext"))
    if os.path.isdir(MODEL_DIR):
        # 本地目录加载时强制离线：禁止 transformers 探测 HF hub（离线单机口径，
        # 消除网络抖动导致的加载失败）。
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        os.environ.setdefault("TRANSFORMERS_OFFLINE", "1")
    else:
        # fail-fast：模型目录不存在时禁止把目录名当 hub 仓库名去连 HF——
        # 网络不可达时 transformers 重试会拖满超时（曾致 Go 侧测试挂死 10 分钟）。
        # 对齐 INV-1：模型缺失由 Go 侧降级为纯规则模式。
        print(json.dumps({"ok": False, "error": f"模型目录不存在: {MODEL_DIR}", "fatal": True},
                         ensure_ascii=False), flush=True)
        sys.exit(1)
    try:
        model_name = load_model()
        load_risk_anchors()
    except Exception as exc:  # noqa: INV-4 降级：加载失败输出错误并退出（Go 侧降级为纯规则）
        print(json.dumps({"ok": False, "error": f"模型加载失败: {exc}", "fatal": True}, ensure_ascii=False), flush=True)
        sys.exit(1)
    print(json.dumps({"ok": True, "event": "ready", "model": model_name}, ensure_ascii=False), flush=True)

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except json.JSONDecodeError as exc:
            print(json.dumps({"ok": False, "error": f"请求解析失败: {exc}"}, ensure_ascii=False), flush=True)
            continue
        resp = handle(req)
        if resp is None:
            break
        print(json.dumps(resp, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
