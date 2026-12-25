#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
把单个本机 .mflac 文件解密为临时 FLAC，再用指定的 FFmpeg 转为独立 MP3。

特点：
  * 只用 Python 标准库；QMC 解密核心内嵌在本文件中，不联网、不读取账号凭据。
  * 自动读取 PC V1（经典 .mflac）或 QTag 尾部内嵌的 ekey，也支持手动提供 ekey。
  * 同一时间只处理一个输入文件；默认在同目录生成同名 .mp3，原 .mflac 不变。
  * 失败时在 stderr 和日志中记录文件名与原因；不留下半成品 MP3。

解密核心参考并改写自以下开源项目：
  * mzj3920/qqmusic-decrypt (qmc_decrypt.py)
  * dylan121322/qqmusic-decrypt (qmc_decrypt 的 ekey 解析思路，AGPL-3.0-or-later)
  * Sophomoresty/qmdec，以及 unlock-music 的 QMC 解密算法说明
其中 QMC2/TC-TEA 相关算法的实现也可见于 unlock-music 及其社区移植。
本文件以 AGPL-3.0-or-later 发布；仅用于你本人有权处理的本地文件。
"""

from __future__ import annotations

import argparse
import base64
import binascii
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path


# 用户指定的本机 FFmpeg。不要在转码时改用 PATH 中的 ffmpeg。
FFMPEG_PATH = Path(r"D:\1\edge_download\ffmpeg-8.1-full_build\bin\ffmpeg.exe")
DEFAULT_BITRATE = "320k"
CHUNK_SIZE = 4 * 1024 * 1024
LOG_NAME = "mflac_to_mp3.log"
EKEY_ENV = "MFLAC_EKEY"


class UsageError(Exception):
    """输入、输出或参数问题（不是解密算法错误）。"""


class DecryptError(Exception):
    """文件校验、ekey 处理或 QMC 解密失败。"""


class TranscodeError(Exception):
    """FFmpeg 转码失败。"""


class FooterError(Exception):
    """无法解析 QMC 文件尾部。"""


# ---------------------------------------------------------------------------
# TC-TEA / ekey  ->  最终 QMC2 主密钥
# ---------------------------------------------------------------------------

TEA_DELTA = 0x9E3779B9
TEA_ROUNDS = 16

# 对应 make_simple_key::<8>() 的严格 f32 结果。
SIMPLE_KEY = bytes((0x69, 0x56, 0x46, 0x38, 0x2B, 0x20, 0x15, 0x0B))

# base64("QQMusic EncV2,Key:") 解码后的明文前缀。
ENCV2_PREFIX = b"QQMusic EncV2,Key:"
ENCV2_STAGE1_KEY = b"386ZJY!@#*$%^&)("
ENCV2_STAGE2_KEY = b"**#!(#$%&^a1cZ,T"


def _tea_ecb_decrypt(block: int, key_words: tuple[int, int, int, int]) -> int:
    """TC-TEA 解密一个 64 位块；key_words 为 4 个大端 u32。"""
    k0, k1, k2, k3 = key_words
    y = (block >> 32) & 0xFFFFFFFF
    z = block & 0xFFFFFFFF
    total = (TEA_DELTA * TEA_ROUNDS) & 0xFFFFFFFF
    for _ in range(TEA_ROUNDS):
        left = ((y << 4) & 0xFFFFFFFF) + k2
        right = (y >> 5) + k3
        z = (z - (left ^ ((total + y) & 0xFFFFFFFF) ^ right)) & 0xFFFFFFFF
        left = ((z << 4) & 0xFFFFFFFF) + k0
        right = (z >> 5) + k1
        y = (y - (left ^ ((total + z) & 0xFFFFFFFF) ^ right)) & 0xFFFFFFFF
        total = (total - TEA_DELTA) & 0xFFFFFFFF
    return (y << 32) | z


def tea_cbc_decrypt(ciphertext: bytes, key16: bytes) -> bytes:
    """TC-TEA 的变体 CBC 解密；去掉头部填充/盐和尾部 7 字节零校验区。"""
    if len(ciphertext) < 10 or len(ciphertext) % 8 != 0:
        raise ValueError("TC-TEA 密文长度非法")
    key_words = struct.unpack(">IIII", key16)
    iv1 = 0
    iv2 = 0
    plain = bytearray()
    for off in range(0, len(ciphertext), 8):
        block = int.from_bytes(ciphertext[off:off + 8], "big")
        decrypted = _tea_ecb_decrypt(block ^ iv2, key_words)
        plain += ((decrypted ^ iv1) & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")
        iv1 = block
        iv2 = decrypted
    pad_size = plain[0] & 0b111
    start = 1 + pad_size + 2
    end = len(ciphertext) - 7
    if start > end or any(plain[end:]):
        raise ValueError("TC-TEA 零校验失败")
    return bytes(plain[start:end])


def _decode_base64_text(text: bytes | str) -> bytes:
    try:
        if isinstance(text, str):
            encoded = text.encode("ascii")
        else:
            encoded = bytes(text)
        raw = base64.b64decode(encoded, validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError("不是有效的 Base64 文本") from exc
    if not raw:
        raise ValueError("Base64 内容为空")
    return raw


def _decrypt_encv1(decoded: bytes) -> bytes:
    """EncV1：解码后前 8 字节为 header，其余是 TC-TEA 密文。"""
    if len(decoded) < 8:
        raise ValueError("EncV1 数据不足 8 字节")
    header, ciphertext = decoded[:8], decoded[8:]
    # TEA key = simple_key[i], header[i] 交错拼成的 16 字节。
    tea_key = bytes(b for pair in zip(SIMPLE_KEY, header) for b in pair)
    plain = tea_cbc_decrypt(ciphertext, tea_key)
    return header + plain


def ekey_to_master_key(ekey: str) -> bytes:
    """把 ekey（Base64 文本，可能是 EncV2 双包装）转成 QMC2 主密钥。"""
    if "\x00" in ekey:
        ekey = ekey.split("\x00", 1)[0]
    ekey = ekey.strip()
    if not ekey:
        raise ValueError("ekey 为空")
    try:
        raw = _decode_base64_text(ekey)
        if raw.startswith(ENCV2_PREFIX):
            blob = raw[len(ENCV2_PREFIX):]
            stage1 = tea_cbc_decrypt(blob, ENCV2_STAGE1_KEY)
            stage2 = tea_cbc_decrypt(stage1, ENCV2_STAGE2_KEY)
            inner_text = stage2.split(b"\x00", 1)[0].strip()
            if not inner_text:
                raise ValueError("EncV2 解包后为空")
            try:
                inner = _decode_base64_text(inner_text)
                master = _decrypt_encv1(inner)
            except ValueError as exc:
                raise ValueError("EncV2 内层的 EncV1 解密失败") from exc
        else:
            master = _decrypt_encv1(raw)
    except ValueError as exc:
        raise ValueError(f"ekey 解包失败（{exc}）") from exc
    if not master:
        raise ValueError("ekey 得到的主密钥为空")
    return master


# ---------------------------------------------------------------------------
# QMC2：Map（短密钥）与修改版 RC4（长密钥）；均支持按绝对偏移分块
# ---------------------------------------------------------------------------


def _xor_stream(chunk: bytes, key_stream: bytes) -> bytes:
    a = int.from_bytes(chunk, "little")
    b = int.from_bytes(key_stream, "little")
    return (a ^ b).to_bytes(len(chunk), "little")


def _qmc1_transform(data: bytes, offset_start: int, key: bytes) -> bytes:
    """按 QMC1/V2 Map 的 128 字节表做异或；offset_start 是数据在整曲中的偏移。"""
    out = bytearray(data)
    pos = offset_start
    i = 0
    total = len(out)
    boundary = 0x7FFF
    while i < total:
        if pos <= boundary:
            take = min(0x8000 - pos, total - i)
            phase = pos % 128
        else:
            r = pos % boundary
            take = min(boundary - r, total - i)
            phase = r % 128
        base = key if phase == 0 else key[phase:] + key[:phase]
        key_stream = (base * ((take + 127) // 128))[:take]
        out[i:i + take] = _xor_stream(bytes(out[i:i + take]), key_stream)
        i += take
        pos += take
    return bytes(out)


def _compress_map_key(long_key: bytes) -> bytes:
    n = len(long_key)
    if n == 0:
        raise ValueError("Map 主密钥为空")
    out = bytearray()
    for i in range(128):
        idx = (i * i + 71214) % n
        key = long_key[idx]
        shift = (idx + 4) % 8
        out.append(((key << shift) | (key >> shift)) & 0xFF)
    return bytes(out)


class QMC2Map:
    def __init__(self, key: bytes):
        self.key = _compress_map_key(key)

    def decrypt(self, data: bytes, offset: int = 0) -> bytes:
        return _qmc1_transform(data, offset, self.key)


def _qmc2_hash(key: bytes) -> float:
    h = 1
    for v in key:
        if v == 0:
            continue
        nxt = (h * v) & 0xFFFFFFFF
        if nxt == 0 or nxt <= h:
            break
        h = nxt
    return float(h)


def _get_segment_key(segment_id: int, seed: int, hash_value: float) -> int:
    if seed == 0:
        return 0
    denominator = ((segment_id + 1) * seed) & 0xFFFFFFFFFFFFFFFF
    return int(hash_value / float(denominator) * 100.0)


class _ModifiedRC4:
    """状态长度等于密钥长度（不是 256）的修改版 RC4。"""

    def __init__(self, key: bytes):
        n = len(key)
        state = [i & 0xFF for i in range(n)]
        j = 0
        for i in range(n):
            j = (j + state[i] + key[i % n]) % n
            state[i], state[j] = state[j], state[i]
        self.state = state
        self.i = 0
        self.j = 0
        self.n = n

    def generate(self) -> int:
        n = self.n
        self.i = (self.i + 1) % n
        self.j = (self.j + self.state[self.i]) % n
        self.state[self.i], self.state[self.j] = self.state[self.j], self.state[self.i]
        return self.state[(self.state[self.i] + self.state[self.j]) % n]


class QMC2RC4:
    FIRST_SEGMENT = 0x0080
    OTHER_SEGMENT = 0x1400
    STREAM_CACHE = OTHER_SEGMENT + 512

    def __init__(self, key: bytes):
        key = bytes(key)
        rc4 = _ModifiedRC4(key)
        self.hash = _qmc2_hash(key)
        self.key = key
        self.key_stream = bytes(rc4.generate() for _ in range(self.STREAM_CACHE))

    def _first_segment(self, buf: bytearray, start: int, length: int, offset: int) -> None:
        n = len(self.key)
        for j in range(length):
            o = offset + j
            idx = _get_segment_key(o, self.key[o % n], self.hash) % n
            buf[start + j] ^= self.key[idx]

    def _other_segment(self, buf: bytearray, start: int, length: int, offset: int) -> None:
        n = len(self.key)
        seg_id = offset // self.OTHER_SEGMENT
        block_off = offset % self.OTHER_SEGMENT
        seed = self.key[seg_id % n]
        skip = _get_segment_key(seg_id, seed, self.hash) & 0x1FF
        stream = self.key_stream[skip + block_off:skip + block_off + length]
        buf[start:start + length] = _xor_stream(bytes(buf[start:start + length]), stream)

    def decrypt(self, data: bytes, offset: int = 0) -> bytes:
        out = bytearray(data)
        n = len(out)
        pos = offset
        start = 0
        if pos < self.FIRST_SEGMENT:
            take = min(self.FIRST_SEGMENT - pos, n - start)
            self._first_segment(out, start, take, pos)
            start += take
            pos += take
        if start < n and pos % self.OTHER_SEGMENT != 0:
            take = min(self.OTHER_SEGMENT - (pos % self.OTHER_SEGMENT), n - start)
            self._other_segment(out, start, take, pos)
            start += take
            pos += take
        while start < n:
            take = min(self.OTHER_SEGMENT, n - start)
            self._other_segment(out, start, take, pos)
            start += take
            pos += take
        return bytes(out)


def make_qmc2_cipher(master_key: bytes) -> QMC2Map | QMC2RC4:
    if not master_key:
        raise ValueError("QMC2 主密钥为空")
    if len(master_key) <= 300:
        return QMC2Map(master_key)
    return QMC2RC4(master_key)


# ---------------------------------------------------------------------------
# 文件尾部识别（只读本地文件）
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class QmcLayout:
    kind: str
    footer_size: int
    embedded_ekey: str | None


def _is_base64_text(data: bytes) -> bool:
    alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
    return bool(data) and all(c in alphabet for c in data)


def parse_qmc_footer(tail: bytes, total_size: int) -> QmcLayout | None:
    """从文件最后至多 4096 字节识别 QMC 尾部；不读取账号或网络。"""
    if len(tail) < 8 or total_size < len(tail):
        return None

    # Android STag：仅元数据，不含 ekey。
    if tail.endswith(b"STag"):
        footer = tail[:-4]
        payload, size_bytes = footer[:-4], footer[-4:]
        payload_len = int.from_bytes(size_bytes, "big")
        if payload_len <= 0 or payload_len > len(payload):
            raise FooterError("STag 尾部长度不一致")
        parts = payload[-payload_len:].decode("utf-8", "replace").split(",")
        if len(parts) != 3 or parts[1] != "2":
            raise FooterError("STag 尾部格式不支持")
        return QmcLayout("STag（无内嵌 ekey）", payload_len + 8, None)

    # Android QTag：CSV 的第一项是内嵌 ekey。
    if tail.endswith(b"QTag"):
        footer = tail[:-4]
        payload, size_bytes = footer[:-4], footer[-4:]
        payload_len = int.from_bytes(size_bytes, "big")
        if payload_len <= 0 or payload_len > len(payload):
            raise FooterError("QTag 尾部长度不一致")
        parts = payload[-payload_len:].decode("utf-8", "replace").split(",")
        if len(parts) != 3 or parts[2] != "2" or not parts[1].isdigit():
            raise FooterError("QTag 尾部格式不支持")
        ekey = parts[0]
        if not _is_base64_text(ekey.encode("latin-1", "replace")):
            raise FooterError("QTag 的 ekey 不是有效的 Base64 文本")
        return QmcLayout("QTag", payload_len + 8, ekey)

    # PC MusicEx：新版客户端只写元数据，不写 ekey。
    if tail.endswith(b"musicex\x00"):
        footer = tail[:-8]
        if len(footer) < 8:
            raise FooterError("PC MusicEx 尾部过短")
        data, version_bytes = footer[:-4], footer[-4:]
        version = int.from_bytes(version_bytes, "little")
        if version != 1:
            raise FooterError(f"PC MusicEx 版本不支持：{version}")
        payload2, length_bytes = data[:-4], data[-4:]
        footer_size = int.from_bytes(length_bytes, "little")
        if footer_size != 0xC0 or footer_size > len(footer):
            raise FooterError("PC MusicEx 尾部长度非法")
        return QmcLayout("PC MusicEx（无内嵌 ekey）", footer_size, None)

    # PC V1 Legacy：末尾 4 字节小端 = ekey 块长度；eKey 是 Base64 文本 + 可选 NUL。
    payload_len = int.from_bytes(tail[-4:], "little")
    if not (1 <= payload_len <= 0x500) or payload_len + 4 > len(tail):
        return None
    block = tail[-4 - payload_len:-4]
    ekey_bytes = block.split(b"\x00", 1)[0]
    if len(ekey_bytes) < 16 or not _is_base64_text(ekey_bytes):
        raise FooterError("PC V1 尾部的 ekey 不是有效的 Base64 文本")
    return QmcLayout("PC V1 Legacy", payload_len + 4, ekey_bytes.decode("ascii"))


def _looks_like_flac(head: bytes) -> bool:
    if head.startswith(b"fLaC"):
        return True
    # 个别 FLAC 可能带 ID3v2 标签；跳过标签后再看同步标记。
    if head.startswith(b"ID3") and len(head) >= 10:
        raw_size = head[6:10]
        if all(b < 0x80 for b in raw_size):
            size = (raw_size[0] << 21) | (raw_size[1] << 14) | (raw_size[2] << 7) | raw_size[3]
            return head[10 + size:14 + size] == b"fLaC"
    return False


def decrypt_to_flac(input_path: Path, flac_path: Path, supplied_ekey: str | None) -> tuple[int, str]:
    """解密 input_path 的音频区到 flac_path；返回 (FLAC 字节数, 尾部类型)。"""
    total_size = input_path.stat().st_size
    if total_size < 64:
        raise DecryptError("文件过小，不是有效的 QMC .mflac 文件")
    tail_len = min(4096, total_size)
    with input_path.open("rb") as src:
        src.seek(-tail_len, os.SEEK_END)
        tail = src.read(tail_len)
        if len(tail) != tail_len:
            raise DecryptError("无法完整读取文件尾部")
        try:
            layout = parse_qmc_footer(tail, total_size)
        except FooterError as exc:
            raise DecryptError(str(exc)) from exc
        if layout is None:
            raise DecryptError("未找到受支持的 QMC 尾部（可能不是 .mflac 加密文件，或版本/尾部已损坏）")
        audio_size = total_size - layout.footer_size
        if audio_size <= 0:
            raise DecryptError("文件尾部长度异常：没有音频数据")

        effective_ekey = supplied_ekey if supplied_ekey is not None else layout.embedded_ekey
        if effective_ekey is None:
            raise DecryptError(
                f"尾部类型为 {layout.kind}，文件没有内嵌 ekey；"
                f"请用 --ekey、--ekey-file 或环境变量 {EKEY_ENV} 从自有合法来源提供 ekey"
            )
        try:
            master_key = ekey_to_master_key(effective_ekey)
        except ValueError as exc:
            raise DecryptError(str(exc)) from exc
        cipher = make_qmc2_cipher(master_key)

        src.seek(0)
        remaining = audio_size
        offset = 0
        with flac_path.open("wb") as dst:
            while remaining > 0:
                chunk = src.read(min(CHUNK_SIZE, remaining))
                if not chunk:
                    raise DecryptError(
                        f"文件在解密途中提前结束（已解密 {offset} / {audio_size} 字节）"
                    )
                try:
                    plain = cipher.decrypt(chunk, offset)
                except Exception as exc:
                    raise DecryptError(f"QMC2 解密出错：{type(exc).__name__}: {exc}") from exc
                dst.write(plain)
                offset += len(chunk)
                remaining -= len(chunk)

    with flac_path.open("rb") as fh:
        head = fh.read(4096)
    if not _looks_like_flac(head):
        sample = " ".join(f"{b:02x}" for b in head[:8])
        raise DecryptError(
            f"解密结果不是 FLAC（文件头 {sample}）；可能 ekey 不属于这个文件，或文件已损坏"
        )
    return offset, layout.kind


# ---------------------------------------------------------------------------
# FFmpeg（固定绝对路径）
# ---------------------------------------------------------------------------


def transcode_flac_to_mp3(flac_path: Path, mp3_path: Path, bitrate: str) -> None:
    if not FFMPEG_PATH.is_file():
        raise TranscodeError(f"找不到指定的 FFmpeg：{FFMPEG_PATH}")
    # 不加 -xerror：实测这些 QQ 音乐解密出的 FLAC 在最后一个合法音频帧后
    # 带有少量非音频尾字节；FFmpeg 会对此打印 "invalid sync code"，
    # 但仍完整解码且退出码为 0（解码 PCM 的 MD5 与 FLAC STREAMINFO
    # 中记录的 MD5 完全一致）。因此是否失败以 FFmpeg 的退出码、
    # 输出文件大小和 MP3 文件头为准，而不是仅凭 stderr 中有无警告。
    cmd = [
        str(FFMPEG_PATH),
        "-nostdin",
        "-hide_banner",
        "-loglevel", "error",
        "-y",
        "-i", str(flac_path),
        "-map", "0:a:0",
        "-vn",
        "-c:a", "libmp3lame",
        "-b:a", bitrate,
        "-f", "mp3",
        str(mp3_path),
    ]
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
    except OSError as exc:
        raise TranscodeError(f"无法启动 FFmpeg：{exc}") from exc
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip() or "没有错误输出"
        detail = re.sub(r"\s+", " ", detail)
        if len(detail) > 1600:
            detail = detail[-1600:]
        raise TranscodeError(f"FFmpeg 退出码 {proc.returncode}：{detail}")
    if not mp3_path.is_file() or mp3_path.stat().st_size < 128:
        raise TranscodeError("FFmpeg 返回成功，但没有生成有效的 MP3 数据")
    with mp3_path.open("rb") as fh:
        head = fh.read(4)
    is_mp3 = head.startswith(b"ID3") or (
        len(head) >= 2 and head[0] == 0xFF and (head[1] & 0xE0) == 0xE0
    )
    if not is_mp3:
        raise TranscodeError("FFmpeg 输出缺少 MP3 文件头")


# ---------------------------------------------------------------------------
# 私有工作目录 / 临时输出
# ---------------------------------------------------------------------------


def _make_work_dir(parent: Path) -> Path:
    """在输出目录下新建本次运行专用的临时目录。

    这里不用 tempfile.mkdtemp：它给目录设置的 0700 权限在某些 Windows
    环境下会继承到后续读写。随机名称可避免并发运行时互相占用。
    """
    for _ in range(10):
        path = parent / f".mflac_to_mp3_{uuid.uuid4().hex}"
        try:
            path.mkdir()
            return path
        except FileExistsError:
            continue
    raise OSError("无法创建临时工作目录")


def _make_temp_mp3(parent: Path) -> Path:
    """在输出目录创建独占的临时 MP3 文件，返回路径。"""
    for _ in range(10):
        path = parent / f".mflac_to_mp3_{uuid.uuid4().hex}.mp3"
        try:
            with path.open("xb"):
                pass
            return path
        except FileExistsError:
            continue
    raise OSError("无法创建临时 MP3 文件")


# ---------------------------------------------------------------------------
# 命令行与日志
# ---------------------------------------------------------------------------


def _append_log(log_path: Path, status: str, input_name: str, detail: str) -> None:
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    detail = re.sub(r"[\r\n]+", " ", detail).strip()
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as log:
            log.write(f"{stamp}\t{status}\t{input_name}\t{detail}\n")
    except OSError as exc:
        _safe_print(f"[警告] 无法写入日志 {log_path}：{exc}", file=sys.stderr)


def _safe_print(message: str, *, file=None) -> None:
    stream = file if file is not None else sys.stdout
    try:
        print(message, file=stream, flush=True)
    except UnicodeEncodeError:
        encoding = getattr(stream, "encoding", None) or "utf-8"
        safe = message.encode(encoding, "replace").decode(encoding, "replace")
        print(safe, file=stream, flush=True)


def _read_supplied_ekey(args: argparse.Namespace) -> str | None:
    if args.ekey is not None:
        if not args.ekey.strip():
            raise UsageError("--ekey 不能为空")
        return args.ekey
    if args.ekey_file is not None:
        try:
            ekey = args.ekey_file.read_text(encoding="utf-8-sig").strip()
        except OSError as exc:
            raise UsageError(f"无法读取 ekey 文件 {args.ekey_file}：{exc}") from exc
        except UnicodeError as exc:
            raise UsageError(f"ekey 文件不是 UTF-8 文本：{exc}") from exc
        if not ekey:
            raise UsageError("ekey 文件为空")
        return ekey
    env_ekey = os.environ.get(EKEY_ENV, "").strip()
    return env_ekey or None


def _parse_bitrate(value: str) -> str:
    match = re.fullmatch(r"([1-9][0-9]{1,2})k", value.strip().lower())
    if not match or not (32 <= int(match.group(1)) <= 320):
        raise argparse.ArgumentTypeError("码率应为 32k 到 320k，例如 320k 或 192k")
    return f"{int(match.group(1))}k"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="把一个本地 .mflac 解密为 FLAC，再用固定路径 FFmpeg 转为独立 MP3。",
        epilog=(
            "ekey 优先级：--ekey > --ekey-file > 环境变量 MFLAC_EKEY > 文件尾部内嵌的 ekey。"
            " 脚本不联网、不读取 QQ 音乐账号凭据。"
        ),
    )
    parser.add_argument("input", type=Path, help="要处理的单个 .mflac 文件（不接受文件夹）")
    key_group = parser.add_mutually_exclusive_group()
    key_group.add_argument("--ekey", default=None, help="手动指定 Base64 ekey 文本（可被进程列表看到）")
    key_group.add_argument("--ekey-file", type=Path, default=None, help="从 UTF-8 文本文件读取 ekey（推荐）")
    parser.add_argument(
        "-o", "--output", type=Path, default=None,
        help="MP3 输出路径（默认：输入文件同目录、同名的 .mp3）",
    )
    parser.add_argument("--bitrate", type=_parse_bitrate, default=DEFAULT_BITRATE, help=f"MP3 码率，默认 {DEFAULT_BITRATE}")
    parser.add_argument("--force", action="store_true", help="覆盖已存在的输出 MP3")
    parser.add_argument("--log", type=Path, default=None, help=f"日志文件位置（默认：输入文件同目录的 {LOG_NAME}）")
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    args = build_parser().parse_args(argv)
    input_path: Path = args.input
    log_path: Path = args.log if args.log is not None else input_path.parent / LOG_NAME
    stage = "解密失败"
    display_name = input_path.name

    try:
        if not input_path.exists():
            raise UsageError(f"找不到输入文件：{input_path}")
        if not input_path.is_file():
            raise UsageError("仅支持单个 .mflac 文件，不能传入文件夹")
        if input_path.suffix.lower() != ".mflac":
            raise UsageError("输入文件扩展名必须是 .mflac")
        output_path: Path = args.output if args.output is not None else input_path.with_suffix(".mp3")
        if output_path.suffix.lower() != ".mp3":
            raise UsageError("输出文件扩展名必须是 .mp3")
        if output_path.resolve() == input_path.resolve():
            raise UsageError("输出文件不能覆盖输入文件")
        if output_path.exists() and not args.force:
            raise UsageError(f"输出文件已存在：{output_path}（如需覆盖，请加 --force）")
        if not FFMPEG_PATH.is_file():
            stage = "转码失败"
            raise TranscodeError(f"找不到指定的 FFmpeg：{FFMPEG_PATH}")

        supplied_ekey = _read_supplied_ekey(args)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        # 中间 FLAC 放在输出目录旁的私有临时目录，既便于清理，也确保
        # 该目录与最终 MP3 在同一可写位置（不依赖系统 TEMP 的权限）。
        work_dir = _make_work_dir(output_path.parent)
        try:
            temp_flac = work_dir / "decoded.flac"
            stage = "解密失败"
            _safe_print(f"[1/2] 解密：{display_name}")
            flac_bytes, footer_kind = decrypt_to_flac(input_path, temp_flac, supplied_ekey)
            _safe_print(
                f"      FLAC 解密成功：{flac_bytes} 字节（{footer_kind}，"
                f"{'使用手动 ekey' if supplied_ekey is not None else '使用尾部内嵌 ekey'}）"
            )

            # 输出先写同目录的临时 MP3，成功后再原子替换；
            # 转码只使用上面的 FFMPEG_PATH 绝对路径。
            temp_mp3 = _make_temp_mp3(output_path.parent)
            try:
                stage = "转码失败"
                _safe_print(f"[2/2] 转码：{args.bitrate} MP3 -> {output_path}")
                transcode_flac_to_mp3(temp_flac, temp_mp3, args.bitrate)
                os.replace(temp_mp3, output_path)
            finally:
                try:
                    temp_mp3.unlink(missing_ok=True)
                except OSError:
                    pass
        finally:
            # 临时 FLAC 用后即删；即使解密或转码失败也不会留下它。
            shutil.rmtree(work_dir, ignore_errors=True)
        mp3_bytes = output_path.stat().st_size
        _safe_print(f"[完成] {output_path}（{mp3_bytes} 字节）")
        _append_log(log_path, "成功", display_name, f"-> {output_path.name}；MP3 {mp3_bytes} 字节")
        return 0

    except DecryptError as exc:
        status, reason = "解密失败", str(exc)
    except TranscodeError as exc:
        status, reason = "转码失败", str(exc)
    except UsageError as exc:
        status, reason = "未转换", str(exc)
    except OSError as exc:
        status, reason = stage, f"文件系统错误：{type(exc).__name__}: {exc}"
    except Exception as exc:  # 单文件脚本的兜底：仍记录文件名和原因，不留下半成品。
        status, reason = stage, f"未预期错误：{type(exc).__name__}: {exc}"

    _safe_print(f"[{status}] {display_name}：{reason}", file=sys.stderr)
    _append_log(log_path, status, display_name, reason)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
