# -*- coding: utf-8 -*-
r"""技术核查工具命令行（独立运行入口，P0-1）。

用法示例：
    python tool_cli.py env-check
    python tool_cli.py db-scan --host 10.0.0.5 --kind mysql --user audit \
        --password-env DBPASS --authorization AUTH-001 --out out
    python tool_cli.py api --urls-file urls.txt --level deep --out out
    python tool_cli.py pcap --dir D:\cap --out out
    python tool_cli.py outbound --log conn.csv --field-map firewall_generic --out out
    python tool_cli.py backup --dir D:\backups --out out
    python tool_cli.py batch --task task.json --out out --password ******
    python tool_cli.py capture --ip 192.168.1.10 --seconds 10 --out cap.pcap

约定：
    - 所有子命令默认输出 JSON/CSV/XLSX + Word 报告到 --out 目录；
    - --project-id 存在时写入 tool_runs 与证据草稿（需 --db 指向库文件）；
    - 未提供 --project-id 时为"临时会话"，不落库、不校验评估流程（仍要求 --authorization）。
"""
import argparse
import json
import os
import sys
from datetime import datetime

import tool_orchestrator
import tool_runtime


def _parse_formats(text: str):
    return tuple(x.strip().lower() for x in (text or "json,csv,xlsx").split(",")
                 if x.strip())


def _build_spec(args) -> dict:
    spec = {
        "authorization": getattr(args, "authorization", "") or "",
        "operator": getattr(args, "operator", "") or "",
        "project_id": getattr(args, "project_id", None),
    }
    if getattr(args, "policy", ""):
        spec["policy_path"] = args.policy
    return spec


def _apply_policy(task, args, tool):
    """E：命令行 --policy 套用到任务参数。"""
    path = getattr(args, "policy", "")
    if not path:
        return task
    import policy_engine
    policy = policy_engine.load_policy(path)
    task = policy_engine.apply_to_task(task, policy, tool)
    if tool == "pcap":
        task["threat_windows"] = policy_engine.threat_config(policy)
        task["threat_disabled"] = policy_engine.disabled_threat_rules(policy)
    return task


def _get_password(args) -> str:
    if getattr(args, "password_env", None):
        return os.environ.get(args.password_env, "")
    return getattr(args, "password", "") or ""


def _emit(result, args) -> int:
    out_dir = args.out or os.path.join(
        os.getcwd(), "tool_output",
        f"{result['tool']}_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
    tool_runtime.export_all(result, out_dir, formats=_parse_formats(args.formats))
    if getattr(args, "report", None):
        tool_runtime.build_report(result, args.report)
    elif getattr(args, "no_report", False) is False:
        report_dir = os.path.join(out_dir, "reports")
        os.makedirs(report_dir, exist_ok=True)
        fmt = "pdf" if (getattr(args, "report_format", "docx") or "docx").lower() == "pdf" else "docx"
        tool_runtime.build_report(result, os.path.join(report_dir, f"report.{fmt}"))

    saved_run = None
    if getattr(args, "db", None) and result.get("project_id"):
        try:
            from database import DatabaseManager
            db = DatabaseManager(db_path=args.db)
            saved_run = tool_runtime.save_tool_run(db, result)
            result["extra"]["tool_run_id"] = saved_run
        except Exception as e:
            print(f"[警告] 写入项目库失败：{e}")
    for line in tool_runtime.result_to_console_lines(result):
        print(line)
    print(f"输出目录：{out_dir}")
    if saved_run:
        print(f"运行记录：tool_runs #{saved_run}")
    artifacts = result.get("artifacts", [])
    if artifacts:
        print("产物：")
        for p in artifacts:
            print(f"  - {p}")
    return 0


# ------------------------------------------------------------
# 子命令实现
# ------------------------------------------------------------
def cmd_db_scan(args) -> int:
    task = {
        "credentials_csv": args.credentials_csv,
        "credentials": [],
        "weak": args.weak,
        "sensitive": not args.no_sensitive,
        "config_checks": not args.no_config,
        "concurrency": args.concurrency,
        "sampling": {"max_tables": args.max_tables, "max_rows": args.max_rows},
    }
    if args.host:
        task["credentials"].append({
            "label": args.label or f"{args.host}:{args.port or ''}",
            "kind": args.kind,
            "host": args.host,
            "port": args.port,
            "user": args.user,
            "password": _get_password(args),
            "database": args.database,
            "use_tls": args.tls,
        })
    if not task["credentials"] and not task["credentials_csv"]:
        print("错误：需要 --host 或 --credentials-csv", file=sys.stderr)
        return 2
    spec = _build_spec(args)
    task = _apply_policy(task, args, "db-scan")
    db = None
    if getattr(args, "db", "") and spec.get("project_id"):
        from database import DatabaseManager
        db = DatabaseManager(db_path=args.db)
    result = tool_orchestrator._run_db_scan(
        task, spec, progress=lambda m: print(f"  {m}"), db=db)
    return _emit(result, args)


def cmd_api(args) -> int:
    headers = {}
    for raw in args.header or []:
        if ":" in raw:
            k, v = raw.split(":", 1)
            headers[k.strip()] = v.strip()
    task = {"urls": args.url or [], "urls_file": args.urls_file,
            "level": args.level, "concurrency": args.concurrency,
            "delay": args.delay, "retries": args.retries, "headers": headers}
    if not task["urls"] and not task["urls_file"]:
        print("错误：需要 --url 或 --urls-file", file=sys.stderr)
        return 2
    spec = _build_spec(args)
    task = _apply_policy(task, args, "api")
    db = None
    if getattr(args, "db", "") and spec.get("project_id"):
        from database import DatabaseManager
        db = DatabaseManager(db_path=args.db)
    result = tool_orchestrator._run_api(
        task, spec, progress=lambda m: print(f"  {m}"), db=db)
    return _emit(result, args)


def cmd_outbound(args) -> int:
    task = {"log": args.log, "logs": args.logs or [],
            "field_map": args.field_map, "domain_map": args.domain_map}
    if not args.log and not args.logs:
        print("错误：需要 --log 或 --logs", file=sys.stderr)
        return 2
    result = tool_orchestrator._run_outbound(task, _build_spec(args))
    return _emit(result, args)


def cmd_pcap(args) -> int:
    task = {"files": args.file or [], "dir": args.dir,
            "max_packets": args.max_packets}
    if not task["files"] and not task["dir"]:
        print("错误：需要 --file 或 --dir", file=sys.stderr)
        return 2
    task = _apply_policy(task, args, "pcap")
    result = tool_orchestrator._run_pcap(task, _build_spec(args),
                                         progress=lambda m: print(f"  {m}"))
    return _emit(result, args)


def cmd_backup(args) -> int:
    task = {"files": args.file or [], "dir": args.dir, "deep": not args.shallow}
    if not task["files"] and not task["dir"]:
        print("错误：需要 --file 或 --dir", file=sys.stderr)
        return 2
    result = tool_orchestrator._run_backup(task, _build_spec(args))
    return _emit(result, args)


def cmd_env_check(args) -> int:
    info = tool_runtime.environment_selfcheck()
    width = max(len(c["name"]) for c in info["checks"]) + 2
    for c in info["checks"]:
        mark = "OK  " if c["ok"] else "WARN"
        print(f"[{mark}] {c['name']:<{width}} {c['detail']}")
    print(f"总体：{'可用' if info['ok'] else '存在缺失项（详见上文）'}")
    if args.json:
        print(json.dumps(info, ensure_ascii=False, indent=2))
    return 0


def cmd_geoip_import(args) -> int:
    import outbound_engine
    info = outbound_engine.import_geoip_csv(args.csv, args.out, args.regions)
    print(f"已导入 {info['entries']} 条 CIDR → {info['path']}")
    return 0


def cmd_discover(args) -> int:
    """P1-2：从层次 B 扫描结果生成工具目标清单（凭据 CSV + URL 清单）。"""
    import layerb_engine
    findings = []
    if args.from_json:
        with open(args.from_json, encoding="utf-8") as fh:
            data = json.load(fh)
        findings = data.get("findings") if isinstance(data, dict) else data
    else:
        if not args.db or not args.project_id:
            print("错误：需要 --db 与 --project-id（或 --from-json）", file=sys.stderr)
            return 2
        from database import DatabaseManager
        db = DatabaseManager(db_path=args.db)
        findings = [f for f in db.get_evidence_findings(args.project_id)
                    if str(f.get("source_type", "")).startswith("layerb")]
    cands = layerb_engine.discovery_candidates(findings)
    out_dir = args.out or os.path.join(
        os.getcwd(), "tool_output",
        f"discovery_{datetime.now().strftime('%Y%m%d_%H%M%S')}")
    os.makedirs(out_dir, exist_ok=True)
    cred_csv = os.path.join(out_dir, "credentials.csv")
    with open(cred_csv, "w", encoding="utf-8-sig", newline="") as fh:
        import csv as _csv
        writer = _csv.DictWriter(
            fh, fieldnames=["label", "kind", "host", "port", "user", "password"])
        writer.writeheader()
        for c in cands["credentials"]:
            writer.writerow(c)
    urls_txt = os.path.join(out_dir, "urls.txt")
    with open(urls_txt, "w", encoding="utf-8") as fh:
        fh.write("\n".join(cands["urls"]) + ("\n" if cands["urls"] else ""))
    print(f"数据库目标 {len(cands['credentials'])} 个 → {cred_csv}")
    print(f"Web/接口目标 {len(cands['urls'])} 个 → {urls_txt}")
    return 0


def cmd_batch(args) -> int:
    spec = tool_orchestrator.load_task(args.task)
    if args.authorization:
        spec["authorization"] = args.authorization
    if args.operator:
        spec["operator"] = args.operator
    if args.project_id:
        spec["project_id"] = args.project_id
    if args.password:
        spec["password"] = args.password
    if getattr(args, "policy", ""):
        spec["policy_path"] = args.policy
    db = None
    if args.db and spec.get("project_id"):
        from database import DatabaseManager
        db = DatabaseManager(db_path=args.db)
    bundle = tool_orchestrator.run_task(
        spec, output_dir=args.out, db=db,
        progress=lambda m: print(f"  {m}"), concurrency=args.concurrency)
    for result in bundle["results"]:
        for line in tool_runtime.result_to_console_lines(result):
            print(line)
    print(f"交付包：{bundle['bundle_path']}")
    print(f"清单：{bundle['manifest_path']}")
    return 0


def cmd_capture(args) -> int:
    import pcap_capture
    cap = pcap_capture.capability()
    print(f"抓包能力：{cap['detail']}")
    if not cap["available"]:
        print("当前环境不可用；请以管理员运行或使用 Wireshark/tcpdump 采集后导入",
              file=sys.stderr)
        return 3
    info = pcap_capture.capture(args.ip, args.out, args.seconds)
    print(f"已采集 {info['packets']} 个报文（{info['bytes']} 字节）→ {info['path']}")
    if args.analyze:
        task = {"files": [info["path"]], "max_packets": 200000}
        result = tool_orchestrator._run_pcap(task, _build_spec(args))
        args.out = os.path.dirname(os.path.abspath(info["path"]))
        return _emit(result, args)
    return 0



def cmd_rulepack(args) -> int:
    import rule_package
    action = args.action
    try:
        if action == "keygen":
            info = rule_package.generate_keypair(args.key, args.public or
                                                 (os.path.splitext(args.key)[0] + "_public.pem"))
            print(f"私钥：{info['private']}\n公钥：{info['public']}")
            return 0
        if action == "sign":
            files = list(args.files or [])
            if args.rules_dir:
                for name in os.listdir(args.rules_dir):
                    if name in rule_package.ALLOWED_FILES:
                        files.append(os.path.join(args.rules_dir, name))
            out = rule_package.build_package(
                args.name or "dsra-rules", args.version or "1.0.0", files,
                args.out, args.key)
            print(f"规则包：{out}")
            return 0
        if action == "verify":
            result = rule_package.verify_package(args.package, args.public)
            for e in result["errors"]:
                print(f"  ✗ {e}")
            m = result.get("manifest") or {}
            print(f"{'通过' if result['ok'] else '失败'}：{m.get('name')} "
                  f"v{m.get('package_version')}（公钥 {result['public_key']}）")
            return 0 if result["ok"] else 1
        if action == "install":
            result = rule_package.install_package(
                args.package, args.rules_dir or "rules", args.public)
            print(f"已安装 {result['name']} v{result['version']}；"
                  f"备份 {result['backup_dir']}")
            return 0
        if action == "rollback":
            result = rule_package.rollback(args.rules_dir or "rules")
            print(f"已回滚：恢复 {len(result['restored'])}，"
                  f"移除 {len(result['removed'])}")
            return 0
        if action == "status":
            info = rule_package.package_status(args.rules_dir or "rules")
            print(json.dumps(info, ensure_ascii=False, indent=2))
            return 0
    except Exception as e:
        print(f"规则包操作失败：{e}", file=sys.stderr)
        return 2
    return 2


def cmd_policy(args) -> int:
    import policy_engine
    if args.action == "list":
        for t in policy_engine.list_templates():
            print(f"- {t['name']}（{t.get('industry')}）")
        return 0
    if args.action == "export":
        tpls = policy_engine.list_templates()
        policy = next((t for t in tpls if t["name"] == args.template), tpls[0])
        path = policy_engine.export_policy(policy, args.out)
        print(f"策略已导出：{path}")
        return 0
    return 2


def cmd_evi(args) -> int:
    import evidence_package
    if args.action == "pack":
        files = list(args.file or [])
        if args.dir and os.path.isdir(args.dir):
            files.extend(os.path.join(args.dir, f) for f in sorted(os.listdir(args.dir))
                         if os.path.isfile(os.path.join(args.dir, f)))
        if not files:
            print("错误：需要 --file 或 --dir", file=sys.stderr)
            return 2
        path = evidence_package.build_evi(
            files, args.out, args.password,
            {"operator": args.operator, "authorization": args.authorization})
        print(f"取证包：{path}")
        return 0
    if args.action == "verify":
        info = evidence_package.verify_evi(args.package, args.password)
        for e in info["errors"]:
            print(f"  ✗ {e}")
        print(f"{'通过' if info['ok'] else '失败'}：{len(info['files'])} 个文件")
        return 0 if info["ok"] else 1
    return 2


def cmd_matrix(args) -> int:
    import comm_matrix
    from database import DatabaseManager
    db = DatabaseManager(db_path=args.db)
    matrix = comm_matrix.build_matrix(db, args.project_id)
    path = args.out or os.path.join(
        os.getcwd(), "tool_output",
        f"comm_matrix_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx")
    comm_matrix.write_matrix_xlsx(matrix, path)
    print(matrix["summary"])
    print(f"文件：{path}")
    return 0


def cmd_db_protect(args) -> int:
    import db_protection
    key_path = args.key or os.path.join(
        os.path.dirname(os.path.abspath(args.db_path)), "evidence.key")
    info = db_protection.diagnose(args.db_path, key_path)
    print(info["summary"])
    for c in info["checks"]:
        print(f"[{'OK' if c['ok'] else 'WARN'}] {c['item']}：{c['detail']}")
    for r in info["recommendations"]:
        print(f"  - {r}")
    return 0


def cmd_nvd_sync(args) -> int:
    """在线同步 NVD（按组件 CPE）；可选导入 KEV。"""
    import nvd_sync
    from database import DatabaseManager
    db = DatabaseManager(db_path=args.db)
    specs = nvd_sync.DEFAULT_PRODUCT_SPECS
    if args.products:
        wanted = [x.strip().lower() for x in args.products.split(",") if x.strip()]
        specs = [s for s in specs
                 if any(w in (s["label"] + " " + s["cpe"]).lower() for w in wanted)]
        if not specs:
            print(f"错误：未匹配到产品（可用：{', '.join(x['label'] for x in nvd_sync.DEFAULT_PRODUCT_SPECS)}）",
                  file=sys.stderr)
            return 2
    if args.kev:
        info = nvd_sync.import_kev(db, args.kev)
        print(f"KEV 导入：{info['entries']} 条（打标/占位 {info['marked']}）")
    stats = nvd_sync.sync_products(
        db, specs, limit_per_product=args.limit, page_size=args.page_size,
        delay=args.delay, api_key=args.api_key,
        progress=lambda m: print(f"  {m}"))
    total_new = sum(s["inserted"] for s in stats)
    print(f"同步完成：{len(stats)} 个组件，新增 CVE {total_new} 条；"
          f"库内共 {db.count_nvd_cves()} 条")
    for s in stats:
        print(f"  - {s['label']}：总 {s['total']}，取 {s['fetched']}，新增 {s['inserted']}"
              + (f"，错误：{s['error']}" if s["error"] else ""))
    return 0 if any(not s["error"] for s in stats) else 1


def cmd_nvd_import(args) -> int:
    """离线导入 NVD / KEV / CNVD 文件。"""
    import nvd_sync
    from database import DatabaseManager
    db = DatabaseManager(db_path=args.db)
    kind = args.kind
    if kind == "kev":
        info = nvd_sync.import_kev(db, args.file)
        print(f"KEV：{info['entries']} 条，打标/占位 {info['marked']}")
    elif kind == "cnvd":
        info = nvd_sync.import_cnvd_offline(db, args.file)
        print(f"CNVD：{info['rows']} 条，新增 {info['inserted']}")
    else:
        info = nvd_sync.import_nvd_offline(db, args.file)
        print(f"NVD：{info['rows']} 条，新增 {info['inserted']}")
    for w in info.get("warnings", []):
        print(f"  ! {w}")
    print(f"库内共 {db.count_nvd_cves()} 条")
    return 0

# ------------------------------------------------------------
# 参数解析
# ------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dsra-tool", description="DSRA 技术核查工具（独立运行）")
    sub = parser.add_subparsers(dest="command", required=True)

    def add_common(p, output=True):
        p.add_argument("--authorization", default="", help="授权凭证（必填，写入审计）")
        p.add_argument("--operator", default="", help="操作人")
        p.add_argument("--db", default="", help="项目库文件（配合 --project-id 落库）")
        p.add_argument("--project-id", type=int, default=None,
                       help="写入该项目的证据草稿（缺省为临时会话）")
        if output:
            p.add_argument("--out", default="", help="输出目录")
            p.add_argument("--report", default="", help="报告路径（.docx/.pdf）")
            p.add_argument("--report-format", default="docx", choices=["docx", "pdf"])
            p.add_argument("--formats", default="json,csv,xlsx")
            p.add_argument("--no-report", action="store_true")
        if output:
            p.add_argument("--policy", default="", help="检查策略 JSON（可选）")

    p = sub.add_parser("db-scan", help="数据库敏感/配置/弱口令核查")
    add_common(p)
    p.add_argument("--credentials-csv", default="")
    p.add_argument("--host"); p.add_argument("--port", type=int)
    p.add_argument("--kind", default="mysql", choices=["mysql", "pg", "redis"])
    p.add_argument("--user", default=""); p.add_argument("--password", default="")
    p.add_argument("--password-env", default="")
    p.add_argument("--database", default="")
    p.add_argument("--label", default="")
    p.add_argument("--tls", action="store_true")
    p.add_argument("--weak", action="store_true")
    p.add_argument("--no-sensitive", action="store_true")
    p.add_argument("--no-config", action="store_true")
    p.add_argument("--concurrency", type=int, default=4)
    p.add_argument("--max-tables", type=int, default=50)
    p.add_argument("--max-rows", type=int, default=20)
    p.set_defaults(func=cmd_db_scan)

    p = sub.add_parser("api", help="接口/站点暴露面核查（批量）")
    add_common(p)
    p.add_argument("--url", action="append")
    p.add_argument("--urls-file", default="")
    p.add_argument("--level", default="standard", choices=["passive", "standard", "deep"])
    p.add_argument("--concurrency", type=int, default=3)
    p.add_argument("--delay", type=float, default=0.3)
    p.add_argument("--retries", type=int, default=1)
    p.add_argument("--header", action="append", help='附加请求头，如 --header "Cookie: a=1"')
    p.set_defaults(func=cmd_api)

    p = sub.add_parser("outbound", help="数据出境分析")
    add_common(p)
    p.add_argument("--log", default=""); p.add_argument("--logs", action="append")
    p.add_argument("--field-map", default="")
    p.add_argument("--domain-map", default="")
    p.set_defaults(func=cmd_outbound)

    p = sub.add_parser("pcap", help="pcap/pcapng 离线解析（含流重组）")
    add_common(p)
    p.add_argument("--file", action="append"); p.add_argument("--dir", default="")
    p.add_argument("--max-packets", type=int, default=200000)
    p.set_defaults(func=cmd_pcap)

    p = sub.add_parser("backup", help="备份可用性查验（批量/目录）")
    add_common(p)
    p.add_argument("--file", action="append"); p.add_argument("--dir", default="")
    p.add_argument("--shallow", action="store_true", help="仅完整性，不做深层校验")
    p.set_defaults(func=cmd_backup)

    p = sub.add_parser("env-check", help="环境与依赖自检")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_env_check)

    p = sub.add_parser("geoip-import", help="导入 GeoIP CIDR 区域表")
    p.add_argument("--csv", required=True)
    p.add_argument("--regions", default="", help="MaxMind Locations CSV（可选）")
    p.add_argument("--out", default="")
    p.set_defaults(func=cmd_geoip_import)

    p = sub.add_parser("discover", help="从层次B结果生成工具目标清单")
    p.add_argument("--db", default=""); p.add_argument("--project-id", type=int)
    p.add_argument("--from-json", default="")
    p.add_argument("--out", default="")
    p.set_defaults(func=cmd_discover)

    p = sub.add_parser("batch", help="按任务单批量编排执行")
    p.add_argument("--task", required=True)
    p.add_argument("--out", default="")
    p.add_argument("--authorization", default="")
    p.add_argument("--operator", default="")
    p.add_argument("--db", default="")
    p.add_argument("--project-id", type=int, default=None)
    p.add_argument("--password", default="")
    p.add_argument("--policy", default="", help="策略 JSON（可选，覆盖任务参数）")
    p.add_argument("--concurrency", type=int, default=1)
    p.set_defaults(func=cmd_batch)


    p = sub.add_parser("rulepack", help="规则包签名/校验/安装/回滚")
    p.add_argument("--action", required=True,
                   choices=["sign", "verify", "install", "rollback", "keygen", "status"])
    p.add_argument("--name", default="dsra-rules")
    p.add_argument("--version", default="1.0.0")
    p.add_argument("--files", nargs="*")
    p.add_argument("--rules-dir", default="")
    p.add_argument("--out", default="")
    p.add_argument("--key", default="")
    p.add_argument("--public", default="")
    p.add_argument("--package", default="")
    p.set_defaults(func=cmd_rulepack)

    p = sub.add_parser("policy", help="策略模板列表/导出")
    p.add_argument("--action", default="list", choices=["list", "export"])
    p.add_argument("--template", default="")
    p.add_argument("--out", default="policy.json")
    p.set_defaults(func=cmd_policy)

    p = sub.add_parser("evi", help="取证包生成/校验（链式哈希+AES）")
    p.add_argument("--action", default="pack", choices=["pack", "verify"])
    p.add_argument("--file", action="append")
    p.add_argument("--dir", default="")
    p.add_argument("--out", default="")
    p.add_argument("--package", default="")
    p.add_argument("--password", default="")
    p.add_argument("--operator", default="")
    p.add_argument("--authorization", default="")
    p.set_defaults(func=cmd_evi)

    p = sub.add_parser("matrix", help="导出通信矩阵 Excel")
    p.add_argument("--db", required=True)
    p.add_argument("--project-id", type=int, required=True)
    p.add_argument("--out", default="")
    p.set_defaults(func=cmd_matrix)

    p = sub.add_parser("db-protect", help="数据库文件保护诊断")
    p.add_argument("--db-path", required=True)
    p.add_argument("--key", default="")
    p.set_defaults(func=cmd_db_protect)


    p = sub.add_parser("nvd-sync", help="在线同步 NVD（按组件 CPE，需网络）")
    p.add_argument("--db", required=True)
    p.add_argument("--products", default="", help="逗号分隔的组件名/关键字（默认全部）")
    p.add_argument("--limit", type=int, default=400, help="每组件最多取多少条")
    p.add_argument("--page-size", type=int, default=200)
    p.add_argument("--delay", type=float, default=6.5, help="请求间隔秒（无 Key 建议 ≥6.5）")
    p.add_argument("--api-key", default="")
    p.add_argument("--kev", default="", help="可选：CISA KEV JSON 路径")
    p.set_defaults(func=cmd_nvd_sync)

    p = sub.add_parser("nvd-import", help="离线导入 NVD/KEV/CNVD")
    p.add_argument("--db", required=True)
    p.add_argument("--file", required=True)
    p.add_argument("--kind", default="nvd", choices=["nvd", "kev", "cnvd"])
    p.set_defaults(func=cmd_nvd_import)

    p = sub.add_parser("capture", help="实时抓包（需管理员/Npcap）")
    p.add_argument("--ip", required=True, help="本机监听网卡 IP")
    p.add_argument("--seconds", type=float, default=10)
    p.add_argument("--out", required=True)
    p.add_argument("--analyze", action="store_true", help="采集后立即分析")
    p.add_argument("--authorization", default="")
    p.add_argument("--operator", default="")
    p.set_defaults(func=cmd_capture, formats="json,csv")
    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command in ("db-scan", "api", "outbound", "pcap", "backup",
                        "capture", "batch") and not getattr(args, "authorization", ""):
        print("[提示] 未提供 --authorization：运行记录将标注为未授权凭证", file=sys.stderr)
    try:
        return args.func(args)
    except KeyboardInterrupt:
        print("已中断", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
