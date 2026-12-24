# -*- coding: utf-8 -*-
"""技术核查任务编排器（P1-1）。

输入：JSON 任务单（目标清单 × 工具 × 参数 × 授权），输出：汇总交付包
    out/
      results/<tool>.json / .csv
      reports/<tool>.docx
      manifest.json（含各文件 SHA-256、运行统计）
      bundle.zip（可选口令保护）
支持并发执行、单任务失败隔离、可选写入 tool_runs / evidence_findings。
"""
import hashlib
import json
import os
import time
import zipfile
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

import tool_runtime


# ============================================================
# 单任务执行
# ============================================================
def _run_db_scan(task: Dict[str, Any], spec: Dict[str, Any],
                 progress=None, db=None) -> Dict[str, Any]:
    import db_probe_engine
    from sensitive_scanner import load_sensitive_patterns
    started = time.monotonic()
    cfgs = []
    if task.get("credentials_csv"):
        cfgs.extend(db_probe_engine.credentials_from_csv(task["credentials_csv"]))
    cfgs.extend(task.get("credentials") or [])
    result = tool_runtime.new_result(
        "db-scan",
        targets=[f"{c.get('kind')}://{c.get('host')}:{c.get('port')}" for c in cfgs],
        params={"weak": bool(task.get("weak")), "sampling": task.get("sampling") or {}},
        authorization=spec.get("authorization", ""),
        operator=spec.get("operator", ""),
        project_id=spec.get("project_id"))
    if not cfgs:
        result["environment"]["warnings"].append("未提供数据库凭据（credentials_csv/credentials）")
        return tool_runtime.finalize(result, started)
    patterns = load_sensitive_patterns(task.get("rules_dir"))
    reports = db_probe_engine.probe_many_databases(
        cfgs, patterns, do_sensitive=task.get("sensitive", True),
        do_config=task.get("config_checks", True),
        max_workers=int(task.get("concurrency", 4)),
        progress=progress, sampling=task.get("sampling"))
    for rep in reports:
        label = rep.get("label") or rep.get("host")
        if not rep.get("connected"):
            result["environment"]["warnings"].append(
                f"{label} 连接失败：{rep.get('error', '')}")
        if rep.get("readonly") is False:
            result["environment"]["warnings"].append(
                f"{label} 使用了可写账号（非只读），建议改用只读账号")
        for f in rep.get("findings", []):
            f = dict(f)
            f["target_text"] = f.get("target_text") or str(label)
            tool_runtime.add_findings(result, [f])
        if task.get("weak"):
            user = next((c.get("user") for c in cfgs
                         if (c.get("label") or c.get("host")) == label), None)
            if user:
                meta = {}
                weak = db_probe_engine.test_weak_passwords(
                    rep.get("host"), int(rep.get("port") or 0),
                    rep.get("kind") or "mysql", [user], meta=meta)
                for w in meta.get("warnings", []):
                    result["environment"]["warnings"].append(f"{label}：{w}")
                tool_runtime.add_findings(result, weak)
    # C：分级一致性核查（项目模式）：敏感表 × 数据资产台账
    if spec.get("project_id") and db is not None:
        try:
            assets = db.get_data_asset_structured(spec["project_id"])
            registered = {(a.get("table_name") or "").strip().lower()
                          for a in assets if a.get("table_name")}
            hit_tables = set()
            for f in result.get("findings", []):
                if not str(f.get("rule_id", "")).startswith("DBSTOR-"):
                    continue
                table = str(f.get("target_text", "")).split("://", 1)[-1]
                table = table.split(".")[-1].lower()
                if table and "key:" not in table:
                    hit_tables.add(table)
            unregistered = sorted(t for t in hit_tables if t not in registered)
            if unregistered:
                tool_runtime.add_findings(result, [{
                    "rule_id": "DBASSET-UNREGISTERED", "category": "数据分类分级",
                    "item_code": "1-3-1-003", "severity": "medium",
                    "verdict": "fail",
                    "title": f"敏感数据表未登记数据资产台账（{len(unregistered)} 张）",
                    "target_text": "、".join(unregistered[:10]),
                    "evidence_summary": "存储侧检出的敏感数据表未在数据资产台账中登记："
                                        + "、".join(unregistered[:10])
                                        + "；建议补录台账并完成分类分级（1-3 分类分级管理）。",
                    "samples": unregistered[:10],
                }])
        except Exception as e:
            result["environment"]["warnings"].append(f"分级一致性核查失败：{e}")
    return tool_runtime.finalize(result, started)


def _run_api(task: Dict[str, Any], spec: Dict[str, Any],
             progress=None, db=None) -> Dict[str, Any]:
    import web_probe
    started = time.monotonic()
    urls = list(task.get("urls") or [])
    if task.get("urls_file"):
        urls.extend(web_probe.load_url_list(task["urls_file"]))
    result = tool_runtime.new_result(
        "api", targets=urls,
        params={"level": task.get("level", "standard"),
                "concurrency": task.get("concurrency", 3)},
        authorization=spec.get("authorization", ""),
        operator=spec.get("operator", ""),
        project_id=spec.get("project_id"))
    if not urls:
        result["environment"]["warnings"].append("未提供 URL 清单")
        return tool_runtime.finalize(result, started)
    results = web_probe.probe_many(
        urls, probe_level=task.get("level", "standard"),
        concurrency=int(task.get("concurrency", 3)),
        delay=float(task.get("delay", 0.3)),
        retries=int(task.get("retries", 1)),
        headers=task.get("headers") or {},
        rules_dir=task.get("rules_dir", ""),
        progress=progress)
    wl_rules = []
    if spec.get("project_id") and db is not None:
        try:
            wl_rules = db.list_layerb_whitelist(spec["project_id"])
        except Exception:
            wl_rules = []
    for r in results:
        if r.get("error"):
            result["environment"]["warnings"].append(f"{r.get('url')}：{r['error']}")
            continue
        findings = r.get("findings", [])
        if wl_rules:
            try:
                from layerb_engine import filter_findings_by_whitelist
                findings, suppressed, hit_ids = filter_findings_by_whitelist(
                    findings, wl_rules)
                if hit_ids and db is not None:
                    db.bump_layerb_whitelist_hits(hit_ids)
                if suppressed:
                    result["environment"]["warnings"].append(
                        f"{r.get('url')}：白名单抑制 {suppressed} 条")
            except Exception:
                pass
        tool_runtime.add_findings(result, findings)
        api = r.get("api_surface") or {}
        if api.get("endpoints"):
            import api_inventory as api_inv
            inv = api_inv.build_inventory(r["url"], api)
            result["extra"].setdefault("api_inventory", {})[r["url"]] = inv
            result["environment"]["warnings"].append(
                f"{r['url']}：{inv['summary']}")
    # A：接口清单台账（项目模式落盘，供报告与复核引用）
    if spec.get("project_id") and result["extra"].get("api_inventory"):
        try:
            _write_api_inventory(spec["project_id"], result["extra"]["api_inventory"])
            result["environment"]["warnings"].append(
                f"接口清单已写入 data/api_inventory/project_{spec['project_id']}.json")
        except Exception as e:
            result["environment"]["warnings"].append(f"接口清单落盘失败：{e}")
    return tool_runtime.finalize(result, started)


def _write_api_inventory(project_id: int, inventory: Dict[str, Any]):
    """合并写入项目接口台账（结构化：归一化路径/方法/风险标签/等级）。"""
    inv_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "data", "api_inventory")
    os.makedirs(inv_dir, exist_ok=True)
    path = os.path.join(inv_dir, f"project_{project_id}.json")
    existing = []
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as fh:
                existing = json.load(fh)
        except Exception:
            existing = []
    known = {(i.get("host"), i.get("endpoint")) for i in existing
             if isinstance(i, dict)}
    for host, inv in (inventory or {}).items():
        if isinstance(inv, dict) and inv.get("endpoints") and isinstance(
                inv["endpoints"][0], dict):
            items = inv["endpoints"]
            doc_url = inv.get("doc_url", "")
        else:  # 兼容旧结构（纯字符串清单）
            import api_inventory as api_inv
            items = api_inv.enrich_endpoints(
                (inv or {}).get("endpoints") or [] if isinstance(inv, dict) else [])
            doc_url = (inv or {}).get("doc_url", "") if isinstance(inv, dict) else ""
        for item in items:
            key = (host, item.get("endpoint"))
            if key in known:
                continue
            known.add(key)
            existing.append({
                "host": host, "doc_url": doc_url,
                "endpoint": item.get("endpoint"),
                "method": item.get("method"),
                "normalized_path": item.get("normalized_path"),
                "risk_tags": item.get("risk_tags", []),
                "risk_level": item.get("risk_level", "low"),
            })
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(existing, fh, ensure_ascii=False, indent=2)


def _run_outbound(task: Dict[str, Any], spec: Dict[str, Any],
                  progress=None, db=None) -> Dict[str, Any]:
    import outbound_engine
    started = time.monotonic()
    result = tool_runtime.new_result(
        "outbound", targets=[task.get("log", "")],
        params={"field_map": task.get("field_map", "")},
        authorization=spec.get("authorization", ""),
        operator=spec.get("operator", ""), project_id=spec.get("project_id"))
    paths = list(task.get("logs") or [])
    if task.get("log"):
        paths.append(task["log"])
    if not paths:
        result["environment"]["warnings"].append("未提供连接日志")
        return tool_runtime.finalize(result, started)
    field_maps = outbound_engine.load_field_maps(task.get("rules_dir"))
    mapping = field_maps.get(task.get("field_map") or "", {})
    domain_map = outbound_engine.load_domain_map(task.get("domain_map") or "")
    if task.get("field_map") and not mapping:
        result["environment"]["warnings"].append(
            f"字段映射模板不存在：{task['field_map']}（已按原字段名解析）")
    for path in paths:
        try:
            rows = outbound_engine.load_connections(path, mapping)
            analysis = outbound_engine.analyze_outbound(
                rows, task.get("rules_dir"), domain_map=domain_map)
            result["extra"].setdefault("analysis", {})[path] = {
                k: analysis[k] for k in ("summary", "by_region", "unknown_count")
            }
            tool_runtime.add_findings(
                result, outbound_engine.outbound_to_findings(analysis))
        except Exception as e:
            result["environment"]["warnings"].append(f"{path} 分析失败：{e}")
    return tool_runtime.finalize(result, started)


def _run_pcap(task: Dict[str, Any], spec: Dict[str, Any],
              progress=None, db=None) -> Dict[str, Any]:
    import pcap_engine
    from sensitive_scanner import load_sensitive_patterns
    started = time.monotonic()
    paths = list(task.get("files") or [])
    if task.get("dir") and os.path.isdir(task["dir"]):
        for name in sorted(os.listdir(task["dir"])):
            if name.lower().endswith((".pcap", ".pcapng", ".cap")):
                paths.append(os.path.join(task["dir"], name))
    result = tool_runtime.new_result(
        "pcap", targets=paths,
        params={"max_packets": task.get("max_packets", 200000)},
        authorization=spec.get("authorization", ""),
        operator=spec.get("operator", ""), project_id=spec.get("project_id"))
    if not paths:
        result["environment"]["warnings"].append("未提供 pcap/pcapng 文件或目录")
        return tool_runtime.finalize(result, started)
    analysis = pcap_engine.analyze_paths(
        paths, patterns=load_sensitive_patterns(task.get("rules_dir")),
        max_packets=int(task.get("max_packets", 200000)),
        threat_config=task.get("threat_windows") or None,
        disabled_threat_rules=task.get("threat_disabled") or None)
    result["extra"]["pcap"] = {k: analysis[k] for k in
                               ("packets", "http_requests", "tls_records",
                                "plaintext_protocols", "files")}
    tool_runtime.add_findings(result, analysis.get("findings", []))
    return tool_runtime.finalize(result, started)


def _run_backup(task: Dict[str, Any], spec: Dict[str, Any],
                progress=None, db=None) -> Dict[str, Any]:
    import backup_verify
    started = time.monotonic()
    files = list(task.get("files") or [])
    infos: List[Dict[str, Any]] = []
    if task.get("dir") and os.path.isdir(task["dir"]):
        infos.extend(backup_verify.verify_backup_dir(
            task["dir"], limit=int(task.get("limit", 20))))
    result = tool_runtime.new_result(
        "backup", targets=files + [i["path"] for i in infos],
        params={"deep": task.get("deep", True)},
        authorization=spec.get("authorization", ""),
        operator=spec.get("operator", ""), project_id=spec.get("project_id"))
    if not files and not infos:
        result["environment"]["warnings"].append("未提供备份文件或目录")
        return tool_runtime.finalize(result, started)
    for path in files:
        try:
            infos.append(backup_verify.verify_backup_file(
                path, deep=task.get("deep", True)))
        except Exception as e:
            result["environment"]["warnings"].append(f"{path} 校验失败：{e}")
    for info in infos:
        path = info.get("path", "")
        if info.get("ok"):
            tool_runtime.add_findings(result, [{
                "rule_id": "BACKUP-OK", "severity": "low", "verdict": "pass",
                "title": f"备份文件校验通过：{os.path.basename(path)}",
                "target_text": path,
                "evidence_summary": "；".join(info.get("checks", []))[:400],
            }])
        else:
            tool_runtime.add_findings(result, [{
                "rule_id": "BACKUP-BROKEN", "severity": "high", "verdict": "fail",
                "title": f"备份文件存在可用性问题：{os.path.basename(path)}",
                "target_text": path,
                "evidence_summary": "；".join(info.get("issues", []))[:400],
            }])
    return tool_runtime.finalize(result, started)


TOOL_RUNNERS = {
    "db-scan": _run_db_scan,
    "api": _run_api,
    "outbound": _run_outbound,
    "pcap": _run_pcap,
    "backup": _run_backup,
}


# ============================================================
# 任务单执行
# ============================================================
def load_task(path: str) -> Dict[str, Any]:
    with open(path, encoding="utf-8") as fh:
        spec = json.load(fh)
    if not isinstance(spec, dict) or not isinstance(spec.get("tasks"), list):
        raise ValueError("任务单格式错误：需要 {\"tasks\": [...]}")
    return spec


def run_task(spec: Dict[str, Any], output_dir: str = None, db=None,
             cancel_check: Optional[Callable[[], bool]] = None,
             progress=None, concurrency: int = None) -> Dict[str, Any]:
    """执行任务单，返回 {results, output_dir, manifest_path, bundle_path}。"""
    started = datetime.now()
    output_dir = output_dir or spec.get("output_dir") or os.path.join(
        os.getcwd(), "tool_output",
        f"batch_{started.strftime('%Y%m%d_%H%M%S')}")
    results_dir = os.path.join(output_dir, "results")
    reports_dir = os.path.join(output_dir, "reports")
    os.makedirs(results_dir, exist_ok=True)
    os.makedirs(reports_dir, exist_ok=True)

    tasks = spec.get("tasks") or []
    # E：任务单级策略（路径或内联 dict），逐工具套用
    policy = None
    try:
        import policy_engine
        if spec.get("policy_path"):
            policy = policy_engine.load_policy(spec["policy_path"])
        elif isinstance(spec.get("policy"), dict):
            policy = policy_engine.validate_policy(spec["policy"])
    except Exception:
        policy = None
    if policy:
        applied = []
        for task in tasks:
            tool = (task or {}).get("tool", "")
            task = policy_engine.apply_to_task(task, policy, tool)
            if tool == "pcap":
                task["threat_windows"] = policy_engine.threat_config(policy)
                task["threat_disabled"] = policy_engine.disabled_threat_rules(policy)
            applied.append(task)
        tasks = applied
    workers = int(concurrency or spec.get("concurrency") or 1)
    results: List[Dict[str, Any]] = []

    def _one(task):
        tool = (task or {}).get("tool")
        runner = TOOL_RUNNERS.get(tool)
        if runner is None:
            bad = tool_runtime.new_result(
                tool or "unknown", targets=[],
                authorization=spec.get("authorization", ""),
                operator=spec.get("operator", ""))
            bad["environment"]["warnings"].append(f"不支持的工具：{tool}")
            return bad
        try:
            return runner(task, spec, progress=progress, db=db)
        except Exception as e:
            failed = tool_runtime.new_result(
                tool, targets=[],
                authorization=spec.get("authorization", ""),
                operator=spec.get("operator", ""),
                project_id=spec.get("project_id"))
            failed["status"] = "failed"
            failed["environment"]["warnings"].append(f"执行失败：{e}")
            return failed

    if workers > 1:
        with ThreadPoolExecutor(max_workers=min(workers, 8)) as pool:
            futures = [pool.submit(_one, t) for t in tasks]
            for fut in as_completed(futures):
                results.append(fut.result())
    else:
        for task in tasks:
            if cancel_check and cancel_check():
                break
            results.append(_one(task))

    manifest = {
        "name": spec.get("name", "技术核查批处理"),
        "authorization": spec.get("authorization", ""),
        "operator": spec.get("operator", ""),
        "started_at": started.strftime("%Y-%m-%d %H:%M:%S"),
        "finished_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "files": [],
        "results": [],
    }
    for result in results:
        stem = f"{result.get('tool', 'tool')}_{len(manifest['results']) + 1}"
        tool_runtime.export_all(result, results_dir, formats=("json", "csv"),
                                stem=stem)
        try:
            rt = tool_runtime.build_report(
                result, os.path.join(reports_dir, f"{stem}.docx"))
        except Exception as e:
            result["environment"]["warnings"].append(f"报告生成失败：{e}")
            rt = None
        if db is not None:
            tool_runtime.save_tool_run(db, result)
        manifest["results"].append({
            "tool": result.get("tool"),
            "summary": result.get("summary"),
            "warnings": result.get("environment", {}).get("warnings", []),
            "artifacts": [os.path.basename(p) for p in result.get("artifacts", [])],
            "report": os.path.basename(rt) if rt else "",
        })

    for root, _dirs, files in os.walk(output_dir):
        for name in files:
            full = os.path.join(root, name)
            rel = os.path.relpath(full, output_dir).replace("\\", "/")
            manifest["files"].append({
                "path": rel,
                "size": os.path.getsize(full),
                "sha256": _sha256(full),
            })
    manifest_path = os.path.join(output_dir, "manifest.json")
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=2)

    bundle_path = ""
    if spec.get("password"):
        from utils_zipcrypto import create_encrypted_zip
        bundle_path = os.path.join(output_dir, "技术核查交付包.zip")
        create_encrypted_zip(
            [(os.path.join(output_dir, f["path"]), f["path"])
             for f in manifest["files"]] + [(manifest_path, "manifest.json")],
            bundle_path, str(spec["password"]))
    else:
        bundle_path = os.path.join(output_dir, "技术核查交付包.zip")
        with zipfile.ZipFile(bundle_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for f in manifest["files"]:
                zf.write(os.path.join(output_dir, f["path"]), f["path"])
            zf.write(manifest_path, "manifest.json")
    manifest["bundle"] = os.path.basename(bundle_path)
    with open(manifest_path, "w", encoding="utf-8") as fh:
        json.dump(manifest, fh, ensure_ascii=False, indent=2)

    return {"results": results, "output_dir": output_dir,
            "manifest_path": manifest_path, "bundle_path": bundle_path,
            "manifest": manifest}


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
