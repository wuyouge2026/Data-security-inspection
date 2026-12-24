# -*- coding: utf-8 -*-
"""ai_llm/sidecar.py —— LLM sidecar（M1-T1，实施计划 §三.T1）。

OpenAI 兼容协议客户端（stdio NDJSON，与 ai_nlp/sidecar.py 同风格）。
默认指向本地 Ollama（http://localhost:11434/v1 + qwen2.5:7b）——评估数据不出机；
云端 API 需在 AI 增强页显式配置并审计。

协议（每行一个 JSON）：
    请求 {"op":"ping"}                                    → {"ok":true,"connected":bool,"api_base":...,"model":...,"error":...}
    请求 {"op":"chat","system":"…","prompt":"…",
          "max_tokens":512,"temperature":0.3}             → {"ok":true,"text":"…","duration_ms":...}
                                                            失败 → {"ok":false,"error":"…","degraded":true}
    请求 {"op":"shutdown"}                                → 退出

降级红线（INV-1/INV-4）：API 不可用/超时 → 返回 ok:false（sidecar 进程不退出，
服务恢复后下次请求自动成功）；Go 侧调用方降级为规则/模板模式。

环境变量：DSRA_LLM_API_BASE（默认 http://localhost:11434/v1）、
          DSRA_LLM_MODEL（默认 qwen2.5:7b）、DSRA_LLM_API_KEY（云端用，可空）。
仅用标准库 urllib——无第三方依赖。
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

API_BASE = os.environ.get("DSRA_LLM_API_BASE", "http://localhost:11434/v1").rstrip("/")
MODEL = os.environ.get("DSRA_LLM_MODEL", "qwen2.5:7b")
API_KEY = os.environ.get("DSRA_LLM_API_KEY", "")
CHAT_TIMEOUT = int(os.environ.get("DSRA_LLM_TIMEOUT", "60"))


def _http_chat(system, prompt, max_tokens, temperature):
    """POST /chat/completions（OpenAI 兼容）。返回 (text, err)。"""
    body = json.dumps({
        "model": MODEL,
        "messages": ([{"role": "system", "content": system}] if system else []) +
                    [{"role": "user", "content": prompt}],
        "max_tokens": max_tokens,
        "temperature": temperature,
        "stream": False,
    }).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if API_KEY:
        headers["Authorization"] = "Bearer " + API_KEY
    req = urllib.request.Request(API_BASE + "/chat/completions", data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=CHAT_TIMEOUT) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        text = ""
        try:
            text = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError):
            return "", "响应缺少 choices[0].message.content: " + json.dumps(data)[:200]
        return text, ""
    except urllib.error.URLError as exc:
        reason = getattr(exc, "reason", exc)
        return "", f"LLM 服务不可达（{API_BASE}）: {reason}"
    except Exception as exc:  # noqa: 广义降级
        return "", f"LLM 调用失败: {exc}"


def handle(req):
    op = req.get("op")
    if op == "ping":
        text, err = _http_chat("You are a health checker.", "回复 OK", 8, 0.0)
        return {"ok": True, "connected": err == "", "api_base": API_BASE, "model": MODEL,
                "error": err, "reply": text[:32]}
    if op == "chat":
        t0 = time.time()
        text, err = _http_chat(req.get("system", ""), req.get("prompt", ""),
                               int(req.get("max_tokens", 512)), float(req.get("temperature", 0.3)))
        if err:
            return {"ok": False, "error": err, "degraded": True,
                    "duration_ms": int((time.time() - t0) * 1000)}
        return {"ok": True, "text": text, "duration_ms": int((time.time() - t0) * 1000)}
    if op == "shutdown":
        return None
    return {"ok": False, "error": f"unknown op: {op}"}


def main():
    print(json.dumps({"ok": True, "event": "ready", "api_base": API_BASE, "model": MODEL},
                     ensure_ascii=False), flush=True)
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
        try:
            print(json.dumps(resp, ensure_ascii=False), flush=True)
        except OSError:
            # 管道读端已关闭（Go 侧超时/退出）——静默继续，等待下一条或 shutdown
            continue


if __name__ == "__main__":
    main()
