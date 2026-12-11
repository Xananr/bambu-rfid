# 拓竹（Bambu Lab）耗材盘 RFID 卡破解全流程

一份可复现的记录：**卡面 UID → 推导密钥 → 逐扇区认证 → 读出 64 块 → 解开只读保护**。

所有参数都取自公开仓库的源码，所有结论都在真机上跑通过，文档里的每个十六进制值都能用本仓库的
`derive.py` 复算出来。

> **范围**：只讲「破解」。擦除成空白卡、写 NDEF、备份/恢复不在本文。
>
> **一句话结论**：拓竹料盘卡是 MIFARE Classic 1K（64 块 / 16 扇区，SAK `0x08`）。
> 密钥不用猜、不用嗅探、不用 Proxmark——16 个扇区的 KeyA 和 KeyB 都能由卡面 UID 经
> HKDF-SHA256 推导出来。真正的难点不在拿密钥，而在**解开只读保护**（见第 4 节）。

---

## 目录

| 节 | 内容 |
|---|---|
| [0](#0-结论) | 结论与四步流程 |
| [1](#1-密钥推导核心) | 密钥推导（KDF 参数 + 可跑代码 + 实测验证） |
| [2](#2-认证与读取) | 认证与读取，以及三个实测坑 |
| [3](#3-权限模型实测) | `87878769` 下的读写权限模型 |
| [4](#4-尾块写入的硬约束唯一的坑) | 尾块写入的硬约束（唯一的坑） |
| [5](#5-读出来的数据怎么解析) | 块布局与字段偏移 |
| [6](#6-签名能读不等于能用) | 签名：能读 ≠ 能用 |
| [7](#7-走不通的路别重复踩) | 走不通的路 |
| [8](#8-复现) | 复现步骤 |

---

## 0. 结论

拓竹料盘卡是 **MIFARE Classic 1K**（64 块 / 16 扇区，SAK `0x08`）。

**密钥不是猜出来的，是算出来的**——自 2024-11-19 起，16 个扇区的 KeyA 和 KeyB 都能由卡面 UID 经 HKDF-SHA256 推导。不需要嗅探，不需要 Proxmark，不需要跑字典。

破解分四步：

1. 读 UID（明文，未加密）
2. 由 UID 推导 16 组 KeyA / KeyB
3. 逐扇区认证，读出 64 块
4. 要写的话，先解开只读保护（见第 5 节，这是唯一的坑）

---

## 1. 密钥推导（核心）

参数取自 [`faraztp/bambu-nfc`](https://github.com/faraztp/bambu-nfc) 的 `bambu_keys.py`，已核对源码：

```
MASTER = 9A759CF2C4F7CAFF222CB9769B41BC96

KeyA[i] = HKDF-SHA256(ikm=UID, salt=MASTER, info="RFID-A\0")[i*6 : i*6+6]   i = 0..15
KeyB[i] = HKDF-SHA256(ikm=UID, salt=MASTER, info="RFID-B\0")[i*6 : i*6+6]   i = 0..15
```

要点：

- `ikm` 是 **UID 原始字节**（4 字节，不是十六进制字符串）
- `salt` 是 MASTER 的 16 字节原始值
- `info` 是 **7 字节**，标签后跟一个 `0x00`
- 输出 **96 字节**，切成 16 段，每段 6 字节 = 一把 MIFARE 密钥
- **KeyA 和 KeyB 都要推**。`Bambu-Research-Group/RFID-Tag-Guide` 里的 `deriveKeys.py` 只推导 KeyA，KeyB 得自己补（旧版卡 KeyB 全 0，新版卡 KeyB 也走 KDF）

### 可直接跑的代码

```python
import hashlib, hmac

MASTER = bytes.fromhex("9A759CF2C4F7CAFF222CB9769B41BC96")

def hkdf_sha256(ikm, salt, info, length):
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()      # RFC 5869：salt 当 HMAC 密钥
    okm, t, i = b"", b"", 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t
        i += 1
    return okm[:length]

def derive(uid_hex):
    """返回 (KeyA[16], KeyB[16])，每把是 12 位大写十六进制"""
    uid = bytes.fromhex(uid_hex)
    res = {}
    for label in ("RFID-A", "RFID-B"):
        info = label.encode() + b"\x00"                     # 7 字节，含结尾 0x00
        okm = hkdf_sha256(uid, MASTER, info, 96)
        res[label] = [okm[i*6:(i+1)*6].hex().upper() for i in range(16)]
    return res["RFID-A"], res["RFID-B"]

keyA, keyB = derive("0AD351B2")
print(keyA[0])   # 2DD0E43B7666
print(keyB[0])   # 27B630D9EBD0
```

### 实测验证

上面这段代码跑出来的值，与真机 `AUTH` 成功的结果逐个吻合：

| 卡 UID | 推导 KeyA[0] | 推导 KeyB[0] | 真机结果 |
|---|---|---|---|
| `0AD351B2` | `2DD0E43B7666` | `27B630D9EBD0` | 16/16 扇区可开 |
| `5AFF93B1` | `E6D61E9F1C63` | `723DE68EE348` | 16/16 扇区可开 |
| `5A2F96B2` | `8895A3D6CC25` | `3D1BC8A4E1F8` | 16/16 扇区可开 |

独立交叉验证：卡 `5A2F96B2` 逐扇区试探 KeyA，扇区 1/2/3 得到 `7C8E3BA08AD3` / `09D8793C2E24` / `1AFD2F230854`，与推导值完全一致。

---

## 2. 认证与读取

拿到 16 组密钥后，逐扇区认证即可。**KeyA 和 KeyB 都能开原厂卡**，用哪把都行。

```
对每个扇区 s = 0..15：
    尾块号 = s*4 + 3
    AUTH <尾块号> A <KeyA[s]>    →  AUTH OK
    READM <s*4> 4                →  4 行 DATA
```

用 RC522 + MFRC522 库（[`miguelbalboa/rfid`](https://github.com/miguelbalboa/rfid)）的话，就是 `PICC_AuthenticateKeyA` / `PICC_AuthenticateKeyB` + `MIFARE_Read`。

### 几个实测细节

- **重选卡必须用 WUPA**：`PICC_HaltA()` 把卡置 HALT 后，`PICC_IsNewCardPresent()`（REQA）叫不醒它。只用 HaltA+WUPA 作首次寻卡又会 NOCARD，所以要「先 REQA、再 HaltA+WUPA 兜底」
- **认证失败后不要接着 READ**：被 NAK 拒绝的操作不会落盘，但 NAK 之后紧跟的 READ 会 `Timeout in communication.`，卡卡死直到下一次 AUTH 重新寻卡才恢复
- 读尾块时 **KeyA 恒读出 `00 00 00 00 00 00`**，KeyB 和访问位原样可读——这是 MIFARE 规范行为，不是卡有问题

---

## 3. 权限模型（实测）

原厂访问位 `87878769` 下：

| 对象 | 读 | 写 |
|---|---|---|
| 数据块 | KeyA / KeyB 都可读 | **KeyA / KeyB 都 NAK**（多次实测，确认不落盘） |
| 尾块 | 访问位与 KeyB 可读；KeyA 读出恒 0 | **只有 KeyB 能写**（KeyA → NAK） |

所以：**只读，不是加密**。数据全部读得到，只是写不进去。

`FF078069`（transport 访问位）下，数据块和尾块 A/B 全部可写——这就是解锁的目标状态。

---

## 4. 尾块写入的硬约束（唯一的坑）

要写卡就得先解开 `87878769`。但这里有个反直觉的行为：

**访问位为 `87878769` 时，尾块写入改不动密钥字节**——固件返回 `WRITE OK`，整条写入却完全不生效，旧密钥继续有效、数据块依旧只读。

实测规律表：

| 前状态 | 写入内容 | 结果 |
|---|---|---|
| 推导 + `87878769` | 默认 + `FF078069`（同时改） | ✗ 静默失效 |
| 推导 + `87878769` | 默认 + `87878769`（只改密钥） | ✗ 不生效 |
| 推导 + `87878769` | 推导 + `FF078069`（只改访问位） | ✓ 生效，数据块可写 |
| 推导 + `FF078069` | 默认 + `FF078069`（只改密钥） | ✓ 生效 |
| 默认 + `FF078069` | 推导 + `87878769` | ✓ 生效 |

### 结论：改尾块必须方向感知

```
当前访问位 == FF078069（全开放）
    → 单次写入 newKeyA + newAccess + newKeyB 即可

当前访问位 != FF078069（密钥字节被写保护）
    → 第 1 步：保持当前密钥，只改访问位
    → 第 2 步：访问位放开后，再改密钥
    → 若目标访问位仍写保护密钥字节，密钥物理上改不了，直接报失败
```

### 解锁一个扇区的完整动作

1. 用推导 KeyB 认证尾块
2. **只改访问位**：`推导KeyA + FF078069 + 原KeyB`（密钥字节一个不动）
3. 回读校验访问位确实变成 `FF078069`
4. 改密钥：`FFFFFFFFFFFF + FF078069 + FFFFFFFFFFFF`
5. 之后就能用默认 KeyA 自由读写该扇区

**每一步都要重新认证 + 回读校验，不要信任写入应答**（`WRITE OK` 可能是假的）。

**写完尾块必须 `HALT` + 约 150ms** 让卡回到 IDLE，否则紧接着的认证必然 `Timeout in communication.`；命令间留 ~120ms 间隔则正常。

---

## 5. 读出来的数据怎么解析

字段偏移全部取自 [`Bambu-Research-Group/RFID-Tag-Guide`](https://github.com/Bambu-Research-Group/RFID-Tag-Guide) 的 `BambuLabRfid.md` 与参考实现 `parse.py`，未做任何推测。

| 字段 | 位置 | 类型 |
|---|---|---|
| 变体 ID（如 `A00-A0`） | 块 1[0..<8] | ASCII |
| 材料 ID（如 `GFA00`） | 块 1[8..<16] | ASCII |
| 耗材类型（如 `PLA`） | 块 2 | ASCII |
| 详细类型（如 `PLA Basic`） | 块 4 | ASCII |
| 颜色 `#RRGGBBAA` | 块 5[0..<4] | RGBA |
| 料盘重量 | 块 5[4..<6] | uint16 |
| 线径 | 块 5[8..<12] | float |
| 烘干温度 / 时长 | 块 6[0..<2] / [2..<4] | uint16 |
| 热床类型（**含义未公开**） | 块 6[4..<6] | uint16 |
| 热床温度 | 块 6[6..<8] | uint16 |
| 热端上限 / 下限 | 块 6[8..<10] / [10..<12] | uint16 |
| X Cam 信息 | 块 8[0..<12] | 12 字节 |
| 喷嘴直径 | 块 8[12..<16] | float |
| 托盘 UID | 块 9 | 16 字节 |
| 料盘宽度 | 块 10[4..<6] | uint16 / 100 |
| 生产日期 | 块 12 | `<年>_<月>_<日>_<时>_<分>` |
| 线长 | 块 14[4..<6] | uint16 |
| 第二色 | 块 16[4..<8] | **ABGR，需反转成 RGBA** |

块 0 是厂商块（UID + BCC + SAK + ATQA），**不要写**——改了 UID 会让签名失效。

**验证方式**：拿仓库自带的真实拓竹卡 `examples/exampleDump.bin`，逐字段对照 `parse.py` 输出，24 项全部一致。

---

## 6. 签名：能读不等于能用

`RFID-Tag-Guide/README.md` 原文要点：

- RSA-2048 签名存在**扇区 10~15**，涵盖整卡全部数据
- **改一个字节，签名即失效**，打印机校验不过就拒认
- 克隆可行，条件是「同一 UID + 数据块完全一致 + 签名完全一致」
- RSA 私钥只有拓竹有，所以**无法自制一张能骗过打印机的料盘卡**

也就是说：破解能让你**读懂**这张卡、能**解锁**它、能**擦除**它，但**不能伪造**它。

---

## 7. 走不通的路（别重复踩）

- 默认密钥 `FFFFFFFFFFFF` 对原厂卡认证失败
- FM11RF08(S) 后门密钥对原厂卡认证失败
- 字典 / 暴力枚举：没必要，密钥能算出来
- Proxmark3 嗅探：2024-11-19 之后已被 KDF 取代
- 尾块单次写入同时改密钥和访问位（从锁定态出发）→ 静默失效
- 原厂状态下用 KeyA 或 KeyB 写数据块 → NAK
- `PICC_HaltA()` + REQA 作为重选 → 读卡后立即调用必失败
- Gen 1「魔法卡」不兼容（AMS 会用 `0x40` 命令检查卡是否可解锁）；Gen 2 可用

---

## 8. 复现

硬件：RC522 + Arduino UNO（或任何能读 MIFARE Classic 的读卡器），SPI 接法。
固件依赖 [`miguelbalboa/rfid`](https://github.com/miguelbalboa/rfid)（MFRC522）。

```bash
# 只推导密钥，不碰硬件
python3 derive.py 0AD351B2

# 带格式的完整表格 / 只要 KeyB / 输出 JSON
python3 derive.py 0AD351B2 --json
python3 derive.py 0AD351B2 --keyb-only
```

拿到 16 组 KeyA / KeyB 之后，按第 2 节逐扇区 `AUTH` + `READM` 读卡，按第 4 节的方向感知
流程解尾块。读卡这半段取决于你手上是什么读卡器，本仓库只提供密钥这一半——它也是整件事里唯一
「必须算对」的一半。

### 建议的验证顺序

按这个顺序做，出错时一眼能定位是硬件还是逻辑：

| 步 | 动作 | 失败意味着 |
|---|---|---|
| 1 | 读 UID（明文，不需密钥） | 接线 / 供电 / SPI 接错 |
| 2 | `derive.py` 推 16 组密钥 | 纯计算，不会失败；对不上就是 UID 填错 |
| 3 | `AUTH` 扇区 0 | 密钥不对，或天线耦合距离太远 |
| 4 | 读 64 块 | 个别扇区 AUTH 失败 → 该扇区密钥与推导值不符 |
| 5 | 只改尾块访问位，回读确认 `87878769` → `FF078069` | 写保护策略理解错了，回看第 4 节 |

第 1~4 步全是**只读**的，不动卡上任何数据，可以放心反复跑。

---

## 9. 参考资料

| 用途 | 来源 |
|---|---|
| 密钥 KDF 参数 | <https://github.com/faraztp/bambu-nfc>（`bambu_keys.py`） |
| 块布局 / 字段偏移 | <https://github.com/Bambu-Research-Group/RFID-Tag-Guide>（`BambuLabRfid.md`、`parse.py`） |
| 签名 / 克隆 / 兼容卡代际 | 同上 `README.md` |
| 真实拓竹卡 dump（可直接拿来验证解析） | 同上 `examples/exampleDump.bin` |
| RC522 驱动 | <https://github.com/miguelbalboa/rfid>（MFRC522） |

---

## 声明

本文用于处理**自己合法持有**的耗材盘卡片（读取参数、恢复备份、把用过的料盘重置成空白卡）。

- 拓竹的 RSA-2048 签名私钥只在厂商手里，本文不涉及、也无法伪造一顿打印机认可的卡片；
- 卡片签名区（扇区 10~15）覆盖全卡数据，改动任意字节都会让签名失效，打印机直接拒认；
- 破解能让你**读懂 / 解锁 / 擦除**一张卡，但**不能伪造**一张卡。

如果这些内容帮到了你，问题欢迎开 issue。
