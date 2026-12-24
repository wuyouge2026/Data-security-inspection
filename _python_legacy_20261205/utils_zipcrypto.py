# -*- coding: utf-8 -*-
"""交付包加密（N4）：自研传统 PKWARE ZipCrypto 写入器。

仅实现"写"路径（生成口令保护 ZIP，WinRAR/7-Zip/Python zipfile 均可解密读取），
无第三方依赖；口令由评估人员当面/安全渠道告知客户。

ZIP 结构按 PKWARE APPNOTE 手工构造：
    [local header][12B 加密头][加密的压缩数据]... [central directory][EOCD]
"""
import os
import struct
import zipfile
import zlib
from typing import Iterable, List, Tuple


def _crc_table():
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        table.append(c & 0xFFFFFFFF)
    return table


_CRC_TABLE = _crc_table()


def _crc32_byte(crc: int, byte: int) -> int:
    return ((crc >> 8) ^ _CRC_TABLE[(crc ^ byte) & 0xFF]) & 0xFFFFFFFF


class ZipCryptoEncryptor:
    """ZipCrypto 密钥流（加密方向）。"""

    def __init__(self, password: str):
        self.key0 = 0x12345678
        self.key1 = 0x23456789
        self.key2 = 0x34567890
        for ch in password.encode("utf-8"):
            self._update(ch)

    def _update(self, byte: int):
        self.key0 = _crc32_byte(self.key0, byte)
        self.key1 = ((self.key1 + (self.key0 & 0xFF)) * 134775813 + 1) & 0xFFFFFFFF
        self.key2 = _crc32_byte(self.key2, (self.key1 >> 24) & 0xFF)

    def _stream_byte(self) -> int:
        temp = (self.key2 | 2) & 0xFFFF
        return ((temp * (temp ^ 1)) >> 8) & 0xFF

    def encrypt(self, data: bytes) -> bytes:
        out = bytearray(len(data))
        for i, b in enumerate(data):
            ks = self._stream_byte()
            out[i] = b ^ ks
            self._update(b)
        return bytes(out)

    def header(self, check_byte: int) -> bytes:
        """12 字节加密头：11 随机字节 + 1 校验字节（CRC 高字节）。"""
        raw = os.urandom(11) + bytes([check_byte & 0xFF])
        return self.encrypt(raw)


def _dos_datetime(ts: float) -> Tuple[int, int]:
    import time as _time
    t = _time.localtime(ts)
    dos_date = ((max(t.tm_year, 1980) - 1980) << 9) | (t.tm_mon << 5) | t.tm_mday
    dos_time = (t.tm_hour << 11) | (t.tm_min << 5) | (t.tm_sec // 2)
    return dos_time, dos_date


def create_encrypted_zip(source_paths: Iterable, zip_path: str, password: str,
                         arc_prefix: str = "") -> str:
    """生成 ZipCrypto 加密 ZIP（多文件）。

    Args:
        source_paths: 源文件路径列表，元素为 path 或 (path, arcname)
        zip_path: 目标 zip 路径
        password: 口令（非空）
        arc_prefix: 包内前缀目录（如 "DSRA评估包/"）

    Returns:
        str: zip 文件绝对路径
    """
    if not password:
        raise ValueError("口令不能为空")

    entries: List[Tuple[str, str]] = []
    for item in source_paths:
        if isinstance(item, (tuple, list)):
            src, arc = item[0], item[1]
        else:
            src, arc = item, os.path.basename(item)
        if not os.path.isfile(src):
            raise FileNotFoundError(src)
        entries.append((src, arc_prefix + arc))
    if not entries:
        raise ValueError("没有可打包的文件")

    os.makedirs(os.path.dirname(os.path.abspath(zip_path)) or ".", exist_ok=True)
    central = []
    offset = 0
    with open(zip_path, "wb") as out:
        for src, arc in entries:
            with open(src, "rb") as fh:
                raw = fh.read()
            crc = zlib.crc32(raw) & 0xFFFFFFFF
            comp = zlib.compressobj(9, zlib.DEFLATED, -15)
            comp_data = comp.compress(raw) + comp.flush()
            name_bytes = arc.replace("\\", "/").encode("utf-8")
            dos_time, dos_date = _dos_datetime(os.path.getmtime(src))

            crypto = ZipCryptoEncryptor(password)
            enc_head = crypto.header((crc >> 24) & 0xFF)
            enc_data = crypto.encrypt(comp_data)
            payload = enc_head + enc_data

            local = struct.pack(
                "<IHHHHHIIIHH", 0x04034B50, 20, 0x0801, 8,
                dos_time, dos_date, crc, len(payload), len(raw),
                len(name_bytes), 0) + name_bytes
            out.write(local)
            out.write(payload)

            central.append(struct.pack(
                "<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0x0801, 8,
                dos_time, dos_date, crc, len(payload), len(raw),
                len(name_bytes), 0, 0, 0, 0, 0, offset) + name_bytes)
            offset += len(local) + len(payload)

        cd_start = offset
        for entry in central:
            out.write(entry)
            offset += len(entry)
        cd_size = offset - cd_start
        out.write(struct.pack("<IHHHHIIH", 0x06054B50, 0, 0,
                              len(central), len(central), cd_size, cd_start, 0))
    return os.path.abspath(zip_path)


def verify_encrypted_zip(zip_path: str, password: str) -> bool:
    """回读校验（测试/交付前自检用）：口令可解密且内容 CRC 正确。"""
    try:
        with zipfile.ZipFile(zip_path) as zf:
            for info in zf.infolist():
                zf.read(info.filename, pwd=password.encode("utf-8"))
        return True
    except Exception:
        return False
