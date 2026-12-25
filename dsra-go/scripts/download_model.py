# -*- coding: utf-8 -*-
"""download_model.py —— 一键获取 NLP 语义模型（hfl/chinese-roberta-wwm-ext）。

用法（在仓库任意位置执行）：
    python scripts/download_model.py                 # 自动选渠道，下载到默认目录
    python scripts/download_model.py --dest D:\\models\\roberta
    python scripts/download_model.py --source hf-mirror

渠道（按序自动回退）：
    modelscope  魔搭社区（国内直连，推荐）
    hf-mirror   HuggingFace 国内镜像
    hf          HuggingFace 官方（海外网络）

下载后自动校验 SHA-256；仅下载运行所需文件（pytorch 权重 + 分词器），
不下载 flax/tf 冗余权重（约省 818MB）。
仅依赖 Python 标准库。
"""
import argparse
import hashlib
import json
import os
import ssl
import sys
import time
import urllib.request

# 需要下载的文件与预期 SHA-256（与仓库历史中的基线一致）
FILES = {
    "config.json": "61609babfbada201546297d62f7f3a642d8fd2f1cefec5571c6cbd1e2e2132d9",
    "vocab.txt": "45bbac6b341c319adc98a532532882e91a9cefc0329aa57bac9ae761c27b291c",
    "tokenizer_config.json": "61785aeaba176fba6d6489f27dccfd2ddee6aee2af0e590451cab7d8b57e0874",
    "special_tokens_map.json": "303df45a03609e4ead04bc3dc1536d0ab19b5358db685b6f3da123d05ec200e3",
    "added_tokens.json": "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
    "tokenizer.json": "53ff61207898738bbdc000f38abebef01041c8d23b6270c11855fc692d0a3ad6",
    "pytorch_model.bin": "1ded5a5a1c7841dee6e47942f7b5bf2bcf6f73ff19197580f852f7f638f86b35",
}

# 渠道地址模板（{file} 为文件相对路径）
CHANNELS = {
    "modelscope": "https://modelscope.cn/models/dienstag/chinese-roberta-wwm-ext/resolve/master/{file}",
    "hf-mirror": "https://hf-mirror.com/hfl/chinese-roberta-wwm-ext/resolve/main/{file}",
    "hf": "https://huggingface.co/hfl/chinese-roberta-wwm-ext/resolve/main/{file}",
}
CHANNEL_ORDER = ["modelscope", "hf-mirror", "hf"]

UA = {"User-Agent": "DSRA-Go-model-downloader/1.0"}


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def open_url(url, timeout=30):
	"""打开 URL（接受 str 或 Request）；证书异常时降级为不校验（镜像站证书链偶发不全）。"""
	req = url if isinstance(url, urllib.request.Request) else urllib.request.Request(url, headers=UA)
	try:
		return urllib.request.urlopen(req, timeout=timeout)
	except urllib.error.URLError as e:
		if isinstance(getattr(e, "reason", None), ssl.SSLError) or "CERTIFICATE" in str(e.reason).upper():
			print("    (警告: 证书校验失败，本次连接降级为不校验)")
			ctx = ssl._create_unverified_context()
			return urllib.request.urlopen(req, timeout=timeout, context=ctx)
		raise


def channel_ok(name):
    """探测渠道：config.json 前 64 字节可读即视为可用。"""
    try:
        with open_url(CHANNELS[name].format(file="config.json"), timeout=15) as r:
            head = r.read(64)
            return b"architectures" in head or b"{" == head[:1]
    except Exception as e:
        print(f"  渠道 {name} 不可用: {type(e).__name__}")
        return False


def download_file(name, url, dest, expected_hash):
    """流式下载到 .part 临时文件，校验 SHA-256 后改名落位。"""
    part = dest + ".part"
    req = urllib.request.Request(url, headers=UA)
    with open_url(req, timeout=60) as r, open(part, "wb") as f:
        total = int(r.headers.get("Content-Length") or 0)
        done = 0
        last_pct = -1
        while True:
            chunk = r.read(1024 * 256)
            if not chunk:
                break
            f.write(chunk)
            done += len(chunk)
            if total and name == "pytorch_model.bin":
                pct = int(done * 100 / total)
                if pct != last_pct and pct % 5 == 0:
                    print(f"\r    pytorch_model.bin {pct}% ({done >> 20}MB/{total >> 20}MB)", end="", flush=True)
                    last_pct = pct
    if name == "pytorch_model.bin":
        print()
    got = sha256_file(part)
    if got != expected_hash.lower():
        os.remove(part)
        raise ValueError(f"SHA-256 不匹配（期望 {expected_hash[:12]}…，实际 {got[:12]}…）")
    os.replace(part, dest)
    print(f"    {name} 校验通过 ({dest})")


def main():
    ap = argparse.ArgumentParser(description="下载 NLP 语义模型到软件模型目录")
    ap.add_argument("--dest", default=os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "chinese-roberta-wwm-ext")), help="模型输出目录（默认 dsra-go/chinese-roberta-wwm-ext）")
    ap.add_argument("--source", choices=["auto"] + CHANNEL_ORDER, default="auto", help="下载渠道（默认 auto 按序自动回退）")
    ap.add_argument("--files", default="", help="仅下载指定文件（逗号分隔，默认全部必需文件）")
    args = ap.parse_args()

    want = list(FILES.keys())
    if args.files:
        want = [f.strip() for f in args.files.split(",") if f.strip()]

    dest_dir = os.path.abspath(args.dest)
    os.makedirs(dest_dir, exist_ok=True)
    print(f"目标目录: {dest_dir}")

    # 幂等：已存在且哈希一致的文件跳过
    todo = [f for f in want if not (os.path.exists(os.path.join(dest_dir, f)) and sha256_file(os.path.join(dest_dir, f)) == FILES[f])]
    if not todo:
        print("全部文件已就绪且校验通过，无需下载。")
        return 0

    # 选渠道
    if args.source == "auto":
        order = [c for c in CHANNEL_ORDER if channel_ok(c)] or CHANNEL_ORDER
    else:
        order = [args.source]
    print("渠道顺序:", " -> ".join(order))

    last_err = None
    for ch in order:
        print(f"== 尝试渠道 {ch} ==")
        try:
            for f in todo:
                download_file(f, CHANNELS[ch].format(file=f), os.path.join(dest_dir, f), FILES[f])
            print(f"完成：{len(todo)} 个文件已就位（渠道 {ch}）。")
            print("启动软件后在「AI 增强」页确认模型就绪即可启用智能评定/语义降噪。")
            return 0
        except Exception as e:
            print(f"  渠道 {ch} 失败: {e}")
            last_err = e
            # 清理半成品后换下一渠道
            for f in todo:
                part = os.path.join(dest_dir, f + ".part")
                if os.path.exists(part):
                    os.remove(part)
    print(f"全部渠道失败: {last_err}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
