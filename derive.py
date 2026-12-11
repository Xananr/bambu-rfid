#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""从拓竹（Bambu Lab）料盘卡的 UID 推导 16 组 MIFARE Classic 密钥。

只用标准库，不需要任何依赖。

    python3 derive.py 0AD351B2
    python3 derive.py 0AD351B2 --json
    python3 derive.py 0AD351B2 --keyb-only

参数来源：https://github.com/faraztp/bambu-nfc 的 bambu_keys.py
  MASTER = 9A759CF2C4F7CAFF222CB9769B41BC96
  KeyA[i] = HKDF-SHA256(ikm=UID, salt=MASTER, info="RFID-A\\0")[i*6 : i*6+6]
  KeyB[i] = HKDF-SHA256(ikm=UID, salt=MASTER, info="RFID-B\\0")[i*6 : i*6+6]
"""
import argparse
import hashlib
import hmac
import json
import sys

MASTER = bytes.fromhex("9A759CF2C4F7CAFF222CB9769B41BC96")
SECTORS = 16


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    """RFC 5869 的 HKDF-SHA256（extract + expand）。"""
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()   # salt 当 HMAC 的密钥
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]


def derive(uid_hex: str):
    """返回 (key_a[16], key_b[16])，每把是 12 位大写十六进制字符串。"""
    clean = uid_hex.replace(":", "").replace(" ", "").replace("-", "")
    try:
        uid = bytes.fromhex(clean)
    except ValueError:
        raise ValueError(f"UID 含非十六进制字符：{uid_hex}")
    if len(uid) != 4:
        raise ValueError(f"UID 应为 4 字节（8 位十六进制），实际 {len(uid)} 字节")
    out = {}
    for label in ("RFID-A", "RFID-B"):
        info = label.encode() + b"\x00"                   # 7 字节，结尾必须带 0x00
        okm = hkdf_sha256(uid, MASTER, info, SECTORS * 6)  # 96 字节 = 16 × 6
        out[label] = [okm[i * 6:(i + 1) * 6].hex().upper() for i in range(SECTORS)]
    return out["RFID-A"], out["RFID-B"]


def main() -> int:
    ap = argparse.ArgumentParser(description="拓竹料盘卡 UID → MIFARE 密钥")
    ap.add_argument("uid", help="卡面 UID，8 位十六进制，如 0AD351B2")
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    ap.add_argument("--keyb-only", action="store_true", help="只要 KeyB（解锁尾块用）")
    args = ap.parse_args()

    try:
        key_a, key_b = derive(args.uid)
    except ValueError as e:
        print(f"错误：{e}", file=sys.stderr)
        return 2

    uid = args.uid.upper().replace(":", "").replace(" ", "")

    if args.json:
        print(json.dumps({"uid": uid, "keyA": key_a, "keyB": key_b},
                         ensure_ascii=False, indent=2))
        return 0

    if args.keyb_only:
        for i, k in enumerate(key_b):
            print(k)
        return 0

    print(f"UID {uid}\n")
    print("扇区  KeyA          KeyB")
    print("-" * 34)
    for i in range(SECTORS):
        print(f"{i:<6}{key_a[i]:<14}{key_b[i]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
