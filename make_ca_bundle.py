#!/usr/bin/env python3
"""生成合并 CA bundle：certifi 根库 + certs/ 目录里补充的中间证书。

support.euserv.com 的 TLS 握手只发叶子证书，不发中间证书 (Let's Encrypt YR2)，
导致 requests 报 "unable to get local issuer certificate"。
浏览器会自动补下载中间证书，Python 的 requests 不会。

设计原则（保证将来不冲突）：
1. 只追加，不替换 —— certifi 根证书全部保留，以后升级 certifi 依然生效。
2. 按 SHA-256 指纹去重 —— certifi 以后收录同一张证书时自动跳过，不产生重复。
3. 不写死叶子证书 —— EUserv 每年换叶子证书（2027-02-03 到期后续期）不受影响。
4. EUserv 修好证书链后无副作用 —— 服务器正常发送中间证书时验证同一条链，
   多出来的候选证书不影响结果。
"""

from __future__ import annotations

import base64
import hashlib
import os
import sys

try:
    import certifi
except ImportError:
    print("[ca] certifi 未安装，跳过", file=sys.stderr)
    sys.exit(1)

CERTS_DIR = os.environ.get("CERTS_DIR", "./certs")
OUT = os.environ.get("CA_BUNDLE_OUT", "./ca-bundle.crt")
SUFFIXES = (".crt", ".cer", ".pem")


def pem_to_der(pem: str) -> bytes:
    body = "".join(line for line in pem.splitlines() if "-----" not in line)
    return base64.b64decode(body)


def fingerprint(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def split_pem_certs(text: str) -> list[str]:
    certs: list[str] = []
    cur: list[str] = []
    inside = False
    for line in text.splitlines():
        if line.strip() == "-----BEGIN CERTIFICATE-----":
            inside, cur = True, [line]
        elif line.strip() == "-----END CERTIFICATE-----" and inside:
            cur.append(line)
            certs.append("\n".join(cur) + "\n")
            inside, cur = False, []
        elif inside:
            cur.append(line)
    return certs


def main() -> int:
    try:
        with open(certifi.where(), encoding="utf-8") as fh:
            base_text = fh.read()
    except OSError as exc:
        print(f"[ca] 读取 certifi 失败: {exc}", file=sys.stderr)
        return 1

    base_certs = split_pem_certs(base_text)
    seen = set()
    for pem in base_certs:
        try:
            seen.add(fingerprint(pem_to_der(pem)))
        except Exception:
            continue
    print(f"[ca] certifi {getattr(certifi, '__version__', '?')}: {len(seen)} 张根证书")

    extra: list[str] = []
    if os.path.isdir(CERTS_DIR):
        for name in sorted(os.listdir(CERTS_DIR)):
            if not name.lower().endswith(SUFFIXES):
                continue
            path = os.path.join(CERTS_DIR, name)
            try:
                with open(path, encoding="utf-8") as fh:
                    text = fh.read()
                certs = split_pem_certs(text)
                if not certs:
                    print(f"[ca] {name}: 不含证书，跳过")
                    continue
                pem = certs[0]
                der = pem_to_der(pem)
            except Exception as exc:
                print(f"[ca] {name}: 解析失败 {exc}，跳过", file=sys.stderr)
                continue

            fp = fingerprint(der)
            if fp in seen:
                print(f"[ca] {name}: certifi 已有同指纹证书，跳过（不重复追加）")
                continue
            seen.add(fp)
            extra.append(pem)
            print(f"[ca] {name}: 追加 (sha256 {fp[:16]}...)")
    else:
        print(f"[ca] 目录 {CERTS_DIR} 不存在，仅使用 certifi")

    merged = base_text.rstrip("\n") + "\n" + "".join(extra)
    os.makedirs(os.path.dirname(os.path.abspath(OUT)), exist_ok=True)
    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(merged)
    os.replace(tmp, OUT)

    total = merged.count("BEGIN CERTIFICATE")
    print(f"[ca] 写出 {OUT}: {total} 张证书（certifi {len(base_certs)} + 补充 {len(extra)}）")
    return 0


if __name__ == "__main__":
    sys.exit(main())
