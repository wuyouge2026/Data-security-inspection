# -*- coding: utf-8 -*-
"""实时抓包能力（P2-1，可选依赖）。

设计：
    - 优先使用 Npcap/wpcap（如系统安装，可经第三方命令行工具 or scapy 不可用则跳过）
    - 回退到 Windows 原始套接字（SIO_RCVALL，需要管理员权限）
    - 能力探测 capability() 永远安全可调用；不可用时给出可操作提示
    - 采集结果写成标准 pcap，交给 pcap_engine 分析（预览分析不重复实现）

注意：本模块不引入强制依赖；抓包需要管理员权限与（Windows 建议）Npcap。
"""
import os
import socket
import struct
import threading
import time
from typing import Any, Dict, Optional

WINDOWS = os.name == "nt"
SIO_RCVALL = getattr(socket, "SIO_RCVALL", 0x98000001)
RCVALL_ON = getattr(socket, "RCVALL_ON", 1)


def capability() -> Dict[str, Any]:
    """探测实时抓包能力（不抛异常）。"""
    info = {"available": False, "detail": "", "backend": ""}
    if not WINDOWS:
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW,
                              socket.htons(0x0003))
            s.close()
            info.update(available=True, backend="AF_PACKET",
                        detail="Linux AF_PACKET 可用（需 root）")
        except Exception as e:
            info["detail"] = f"AF_PACKET 不可用：{e}"
        return info
    # Windows：能力探测不做实际 socket 绑定（需管理员），改为校验 Npcap 安装与权限提示
    npcap = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"),
                         "System32", "Npcap", "wpcap.dll")
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
        s.close()
        raw_ok, raw_note = True, "原始套接字可用"
    except Exception as e:
        raw_ok, raw_note = False, f"原始套接字不可用（需管理员）：{e}"
    info["available"] = raw_ok
    info["backend"] = "winsock-raw"
    parts = [raw_note]
    if os.path.exists(npcap):
        parts.append("已检测到 Npcap（建议用 Wireshark/tcpdump 采集以获得完整链路层）")
    else:
        parts.append("未安装 Npcap（可选）；实时抓包将仅限 IP 层")
    info["detail"] = "；".join(parts)
    return info


def capture(interface_ip: str, out_path: str, seconds: float = 10.0,
            cancel_check=None, max_packets: int = 200000) -> Dict[str, Any]:
    """Windows 原始套接字抓包并写入 pcap（仅 IP 层，链路类型 RAW=101）。

    Args:
        interface_ip: 本机待监听网卡 IP（如 192.168.1.10）
        out_path: 输出 pcap 路径
        seconds: 采集时长（秒）
        cancel_check: 协作式取消回调

    Returns:
        dict: {packets, bytes, path, error}
    """
    if not WINDOWS:
        raise RuntimeError("当前实现仅支持 Windows 实时抓包；Linux 请使用 tcpdump 采集后导入")
    sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    try:
        sock.bind((interface_ip, 0))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
        sock.ioctl(SIO_RCVALL, RCVALL_ON)
    except Exception as e:
        sock.close()
        raise RuntimeError(f"启用混杂模式失败（需管理员权限）：{e}")
    packets = 0
    total_bytes = 0
    end_at = time.time() + max(0.1, float(seconds))
    try:
        with open(out_path, "wb") as fh:
            fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0,
                                 65535, 101))
            sock.settimeout(0.5)
            while time.time() < end_at and packets < max_packets:
                if cancel_check and cancel_check():
                    break
                try:
                    data, _addr = sock.recvfrom(65535)
                except socket.timeout:
                    continue
                ts = time.time()
                fh.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1_000_000),
                                     len(data), len(data)))
                fh.write(data)
                packets += 1
                total_bytes += len(data)
    finally:
        try:
            sock.ioctl(SIO_RCVALL, 0)
        except Exception:
            pass
        sock.close()
    return {"packets": packets, "bytes": total_bytes, "path": out_path,
            "error": ""}
