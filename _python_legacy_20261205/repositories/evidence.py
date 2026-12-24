# -*- coding: utf-8 -*-
"""佐证材料与证据导入复核仓储（含 A2 工作流）

O6 拆分：方法体自 database.py 原样迁入（Mixin 组合，行为不变）。
依赖的连接管理/锁/迁移由 repositories.base.DatabaseCore 提供（运行时经 MRO 解析）。
"""
import json
import logging
from datetime import datetime
from typing import Any, Dict, List, Optional


logger = logging.getLogger("dsra.database")


class EvidenceRepoMixin:

    # 类别 → 风险维度映射（复核生成风险时使用）

    _CATEGORY_DIMENSION = {
        'sensitive_storage': '数据处理活动',
        'weak_password': '数据安全技术',
        'config_baseline': '数据安全技术',
        'vulnerability': '数据安全技术',
        'tls': '数据安全技术',
        'asset': '数据安全管理',
    }



    def save_evidence(self, project_id: int, result_id: int, file_name: str,
                      file_path: str, file_size: int, file_type: str,
                      user_id: int = None, auto_check: str = None) -> int:
        """保存佐证材料

        Args:
            project_id: 项目ID
            result_id: 评估结果ID
            file_name: 文件名
            file_path: 文件路径
            file_size: 文件大小
            file_type: 文件类型
            user_id: 上传用户ID
            auto_check: 自动核查摘要（JSON 文本；None=未核查）

        Returns:
            佐证材料ID
        """
        conn = self._get_connection()
        cursor = conn.cursor()

        try:
            cursor.execute('''
                INSERT INTO evidence_materials
                (project_id, result_id, file_name, file_path, file_size, file_type,
                 uploaded_by, auto_check)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ''', (project_id, result_id, file_name, file_path, file_size, file_type,
                  user_id, auto_check))

            evidence_id = cursor.lastrowid
            self._close_conn(conn)
            return evidence_id
        except Exception as e:
            self._close_conn(conn)
            raise e


    def get_evidence_materials(self, result_id: int) -> List[Dict[str, Any]]:
        """获取评估结果的佐证材料

        Args:
            result_id: 评估结果ID

        Returns:
            佐证材料列表
        """
        with self._conn_ctx() as conn:
            cursor = conn.cursor()
            cursor.execute('''
                SELECT * FROM evidence_materials
                WHERE result_id = ?
                ORDER BY upload_time DESC
            ''', (result_id,))
            materials = [dict(row) for row in cursor.fetchall()]

        return materials

    # ------------------------------------------------------------------
    # 技术核查（层次 A P1：tech_check_results 表）
    # ------------------------------------------------------------------


    def delete_evidence(self, evidence_id: int) -> Optional[str]:
        """删除证据记录并清理落盘文件（整改 R6）

        Args:
            evidence_id: 证据记录ID

        Returns:
            Optional[str]: 被删记录对应的落盘路径；记录不存在返回 None
        """
        with self._conn_ctx() as conn:
            row = conn.execute(
                "SELECT file_path FROM evidence_materials WHERE id = ?",
                (evidence_id,),
            ).fetchone()
            if row is None:
                return None
            file_path = row["file_path"]
            conn.execute("DELETE FROM evidence_materials WHERE id = ?", (evidence_id,))
        self._remove_file_quiet(file_path)
        return file_path


    def save_evidence_import(self, project_id: int, source_file: str,
                             schema_version: str, producer_product: str,
                             producer_version: str, generated_at: str,
                             raw_path: str = "", assets_json: str = "",
                             user_id: int = None) -> int:
        """登记一个证据导入批次"""
        with self._conn_ctx() as conn:
            cursor = conn.execute(
                "INSERT INTO evidence_imports (project_id, source_file, schema_version, "
                "producer_product, producer_version, generated_at, raw_path, assets_json, created_by) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (project_id, source_file, schema_version, producer_product,
                 producer_version, generated_at, raw_path, assets_json, user_id),
            )
            return cursor.lastrowid


    def set_import_counts(self, import_id: int, findings_count: int,
                          assets_count: int, skipped_count: int):
        with self._conn_ctx() as conn:
            conn.execute(
                "UPDATE evidence_imports SET findings_count=?, assets_count=?, skipped_count=? "
                "WHERE id=?", (findings_count, assets_count, skipped_count, import_id))


    def set_import_raw_path(self, import_id: int, raw_path: str):
        """回填加密留存的原始件路径（A2）"""
        with self._conn_ctx() as conn:
            conn.execute("UPDATE evidence_imports SET raw_path=? WHERE id=?",
                         (raw_path, import_id))


    def save_evidence_finding(self, import_id: Optional[int], project_id: int,
                              source_type: str, category: str, rule_id: str,
                              item_code: str, verdict: str, severity: str,
                              title: str, evidence_summary: str = "",
                              samples: str = "", target_text: str = "",
                              asset_payload: str = "") -> int:
        """写入一条 finding 草稿（状态 pending，待人工复核）"""
        with self._conn_ctx() as conn:
            cursor = conn.execute(
                "INSERT INTO evidence_findings (import_id, project_id, source_type, category, "
                "rule_id, item_code, target_text, verdict, severity, title, "
                "evidence_summary, samples, asset_payload) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (import_id, project_id, source_type, category, rule_id, item_code,
                 target_text, verdict, severity, title, evidence_summary,
                 samples, asset_payload),
            )
            return cursor.lastrowid


    def list_evidence_imports(self, project_id: int) -> List[Dict[str, Any]]:
        with self._conn_ctx() as conn:
            rows = conn.execute(
                "SELECT i.*, "
                "(SELECT COUNT(*) FROM evidence_findings f WHERE f.import_id = i.id) AS findings_rows, "
                "(SELECT COUNT(*) FROM evidence_findings f WHERE f.import_id = i.id "
                " AND f.status = 'pending') AS pending_count, "
                "(SELECT COUNT(*) FROM evidence_findings f WHERE f.import_id = i.id "
                " AND f.status = 'confirmed') AS confirmed_count, "
                "(SELECT COUNT(*) FROM evidence_findings f WHERE f.import_id = i.id "
                " AND f.status = 'rejected') AS rejected_count "
                "FROM evidence_imports i WHERE i.project_id = ? ORDER BY i.id DESC",
                (project_id,),
            ).fetchall()
        return [dict(r) for r in rows]


    def get_evidence_findings(self, project_id: int, import_id: int = None,
                              status: str = None) -> List[Dict[str, Any]]:
        conditions, params = ["f.project_id = ?"], [project_id]
        if import_id:
            conditions.append("f.import_id = ?")
            params.append(import_id)
        if status:
            conditions.append("f.status = ?")
            params.append(status)
        with self._conn_ctx() as conn:
            rows = conn.execute(
                "SELECT f.* FROM evidence_findings f WHERE "
                + " AND ".join(conditions) + " ORDER BY f.id DESC",
                params,
            ).fetchall()
        return [dict(r) for r in rows]



    def review_evidence_finding(self, finding_id: int, status: str,
                                user_id: int = None) -> Dict[str, Any]:
        """复核一条 finding（对齐 Go 版语义）：

        - 仅 pending 可复核；
        - confirmed 且 verdict ∈ {fail, partial, error} → 自动生成风险识别记录
          （风险来源携带证据溯源锚点）；pass/not_found 仅记录“已核对无风险”；
        - rejected → 不作为评估依据。

        Returns:
            dict: {status, risk_id(或 None), message}
        """
        if status not in ('confirmed', 'rejected'):
            raise ValueError("复核状态仅允许 confirmed/rejected")
        hazard_hint = None
        cvss = None
        with self._conn_ctx() as conn:
            f = conn.execute(
                "SELECT * FROM evidence_findings WHERE id = ?", (finding_id,)
            ).fetchone()
            if f is None:
                raise ValueError(f"finding {finding_id} 不存在")
            if f["status"] != "pending":
                raise ValueError(f"finding {finding_id} 已复核（{f['status']}），不可重复操作")

            risk_id = None
            if status == "confirmed" and f["verdict"] in ("fail", "partial", "error"):
                dimension = self._CATEGORY_DIMENSION.get(f["category"] or "", "数据安全技术")
                description = f["title"] or f["evidence_summary"] or f"证据 finding {f['rule_id']}"
                source = (f"证据导入 #{f['import_id']} / finding {f['id']}"
                          if f["import_id"] else f"finding {f['id']}（{f['source_type']}）")
                cursor = conn.execute(
                    "INSERT INTO risks (project_id, risk_dimension, risk_category, "
                    "risk_description, risk_source, created_by) VALUES (?, ?, ?, ?, ?, ?)",
                    (f["project_id"], dimension, f["rule_id"] or f["category"],
                     description, source, user_id),
                )
                risk_id = cursor.lastrowid

                # 整改 D18：finding 对应 CVE 时给出 CVSS → 危害程度赋值建议
                try:
                    nvd_row = conn.execute(
                        "SELECT cvss_score FROM nvd_cves WHERE cve_id = ?",
                        (f["rule_id"] or "",),
                    ).fetchone()
                    if nvd_row and nvd_row["cvss_score"] is not None:
                        from nvd_engine import cvss_to_hazard
                        hint = cvss_to_hazard(nvd_row["cvss_score"])
                        if hint:
                            hazard_hint = hint
                            cvss = nvd_row["cvss_score"]
                except Exception:
                    logger.warning("D18 危害程度建议计算失败：", exc_info=True)

            reviewed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            conn.execute(
                "UPDATE evidence_findings SET status=?, risk_id=?, reviewed_by=?, reviewed_at=? "
                "WHERE id=?", (status, risk_id, user_id, reviewed_at, finding_id))

            if f["import_id"]:
                conn.execute(
                    "UPDATE evidence_imports SET "
                    "confirmed_count = (SELECT COUNT(*) FROM evidence_findings "
                    "                    WHERE import_id=? AND status='confirmed'), "
                    "rejected_count = (SELECT COUNT(*) FROM evidence_findings "
                    "                    WHERE import_id=? AND status='rejected') "
                    "WHERE id=?", (f["import_id"], f["import_id"], f["import_id"]))

        if status == "confirmed":
            message = (f"已确认并生成风险 #{risk_id}（verdict={f['verdict']}）"
                       if risk_id else "已确认：核对无风险，不生成风险项")
        else:
            message = "已驳回，不作为评估依据"
        result = {"status": status, "risk_id": risk_id, "message": message}
        if status == "confirmed" and risk_id and hazard_hint:
            result["hazard_hint"] = hazard_hint
            result["cvss"] = cvss
            message += (f"；CVSS {cvss} → 建议危害程度赋值 "
                        f"{hazard_hint[0]}（{hazard_hint[1]}）")
        result["message"] = message
        return result


    def fill_assets_from_import(self, import_id: int) -> int:
        """将批次资产清单填充数据资产台账（结构化资产表，对齐 Go ImportAssets）

        Returns:
            int: 插入条数
        """
        with self._conn_ctx() as conn:
            row = conn.execute(
                "SELECT project_id, assets_json FROM evidence_imports WHERE id = ?",
                (import_id,),
            ).fetchone()
        if row is None:
            raise ValueError(f"导入批次 {import_id} 不存在")
        if not row["assets_json"]:
            raise ValueError("该批次不含资产清单")
        try:
            assets = json.loads(row["assets_json"])
        except (ValueError, TypeError) as e:
            raise ValueError(f"资产清单解析失败: {e}")
        n = 0
        with self._conn_ctx() as conn:
            for a in assets:
                ip = (a.get("ip") or "").strip()
                if not ip:
                    continue
                services = a.get("services") or []
                desc = "工具箱检测资产"
                if services:
                    desc += "（" + "、".join(
                        f"{s.get('type', '?')}:{s.get('port', '?')}" for s in services
                    ) + "）"
                conn.execute(
                    "INSERT INTO data_asset_structured "
                    "(project_id, app_system, database_name, table_name, field_name, "
                    "field_description, data_volume, data_owner, data_user, data_manager) "
                    "VALUES (?, ?, '', '', '', ?, '', '', '', '')",
                    (row["project_id"], ip, desc),
                )
                n += 1
        return n

    # ------------------------------------------------------------------
    # 层次 B 主动核查（缺失补齐 A1）：白名单 + 任务记录
    # ------------------------------------------------------------------
