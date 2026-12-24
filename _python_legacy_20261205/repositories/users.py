# -*- coding: utf-8 -*-
"""用户与认证仓储（创建/改密/登录失败锁定）

O6 拆分：方法体自 database.py 原样迁入（Mixin 组合，行为不变）。
依赖的连接管理/锁/迁移由 repositories.base.DatabaseCore 提供（运行时经 MRO 解析）。
"""
import logging
import sqlite3
from datetime import datetime
from typing import Tuple


logger = logging.getLogger("dsra.database")


class UsersRepoMixin:


    def create_default_admin(self, username: str = "admin", password: str = "admin123"):
        """创建默认管理员账户

        Args:
            username: 管理员用户名，默认 "admin"
            password: 管理员密码，默认 "admin123"
        """
        from utils import PasswordUtil

        # 使用 bcrypt 进行密码哈希
        password_hash = PasswordUtil.hash_password(password)

        conn = self._get_connection()
        cursor = conn.cursor()

        try:
            cursor.execute('''
                INSERT INTO users (username, password_hash, role, must_change_password)
                VALUES (?, ?, ?, 1)
            ''', (username, password_hash, 'admin'))
            self._close_conn(conn)
            logger.info(f"默认管理员账户 {username} 已创建（首次登录将强制修改密码）")
            return True
        except sqlite3.IntegrityError:
            self._close_conn(conn)
            return False  # 账户已存在（原账户与密码不受影响）


    def change_password(self, user_id: int, old_password: str, new_password: str) -> tuple:
        """修改用户密码（P2 用户管理闭环）

        校验：原密码正确、新密码满足复杂度要求、新旧密码不同；
        成功后同步清除 must_change_password 强制改密标记。

        Args:
            user_id: 用户ID
            old_password: 原密码
            new_password: 新密码

        Returns:
            tuple: (是否成功, 消息)
        """
        from utils import PasswordUtil

        conn = self._get_connection()
        try:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT password_hash FROM users WHERE id = ?", (user_id,)
            )
            row = cursor.fetchone()
            if not row:
                return False, "用户不存在"
            if not PasswordUtil.verify_password(old_password, row['password_hash']):
                return False, "原密码错误"
            if PasswordUtil.verify_password(new_password, row['password_hash']):
                return False, "新密码不能与原密码相同"
            valid, msg = PasswordUtil.validate_password(new_password)
            if not valid:
                return False, msg
            new_hash = PasswordUtil.hash_password(new_password)
            cursor.execute(
                "UPDATE users SET password_hash = ?, must_change_password = 0 WHERE id = ?",
                (new_hash, user_id)
            )
            return True, "密码修改成功"
        finally:
            self._close_conn(conn)


    def is_login_locked(self, username: str) -> Tuple[bool, str]:
        """O11：检查账号是否处于登录失败锁定中（连续 5 次失败锁 5 分钟）

        Returns:
            (是否锁定, 提示消息)
        """
        with self._conn_ctx() as conn:
            row = conn.execute(
                "SELECT failed_attempts, locked_until FROM users WHERE username = ?",
                (username,)).fetchone()
        if row is None or not row["locked_until"]:
            return False, ""
        try:
            locked_until = datetime.strptime(
                str(row["locked_until"])[:19], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return False, ""
        if datetime.now() < locked_until:
            remain = int((locked_until - datetime.now()).total_seconds() // 60) + 1
            return True, (f"账号已锁定（连续失败 {row['failed_attempts']} 次），"
                          f"请约 {remain} 分钟后再试")
        return False, ""  # 锁定已过期；成功登录时会彻底清零


    def register_login_failure(self, username: str, max_attempts: int = 5,
                               lock_minutes: int = 5):
        """O11：登记一次登录失败（达到阈值即锁定账号）"""
        with self._conn_ctx() as conn:
            row = conn.execute(
                "SELECT failed_attempts FROM users WHERE username = ?",
                (username,)).fetchone()
            if row is None:
                return  # 用户不存在不登记（避免用户名探测留痕）
            attempts = int(row["failed_attempts"] or 0) + 1
            if attempts >= max_attempts:
                conn.execute(
                    "UPDATE users SET failed_attempts = ?, "
                    "locked_until = datetime('now', 'localtime', ?) WHERE username = ?",
                    (attempts, f"+{lock_minutes} minutes", username))
            else:
                conn.execute(
                    "UPDATE users SET failed_attempts = ? WHERE username = ?",
                    (attempts, username))


    def clear_login_failures(self, username: str):
        """O11：登录成功后清零失败计数与锁定标记"""
        with self._conn_ctx() as conn:
            conn.execute(
                "UPDATE users SET failed_attempts = 0, locked_until = NULL "
                "WHERE username = ?", (username,))
