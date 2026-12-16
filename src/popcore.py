#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""popcore.py — 对客户端 native 库 popcore.dll 的薄封装（仅取 HMAC 能力）。

popcore.dll 导出的相关函数：
    intptr_t popcore_h1(const uint8_t *data, size_t len, size_t *out_len);   // HMAC-SHA256
    void     popcore_free(intptr_t ptr, size_t len);

h1 的密钥内嵌在库里（构建级常量），返回 32 字节 HMAC。
这个模块只用于生成 X-Request-Signature，不涉及其他导出（验签/加解密）。
"""
from __future__ import annotations

import ctypes
import os

DEFAULT_PATHS = [
    r"C:\Program Files\PopVPN\popcore.dll",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "popcore.dll"),
]


class PopCore:
    """popcore_h1 的 Python 封装。"""

    def __init__(self, path: str | None = None):
        self.path = path or self._find()
        self.dll = ctypes.CDLL(self.path)
        self.dll.popcore_h1.argtypes = [ctypes.c_char_p, ctypes.c_size_t,
                                        ctypes.POINTER(ctypes.c_size_t)]
        self.dll.popcore_h1.restype = ctypes.c_void_p
        self.dll.popcore_free.argtypes = [ctypes.c_void_p, ctypes.c_size_t]

    @staticmethod
    def _find() -> str:
        for p in DEFAULT_PATHS:
            if os.path.exists(p):
                return p
        raise FileNotFoundError(
            "找不到 popcore.dll：请先安装 PopVPN 客户端，或用 --popcore 指定路径")

    def hmac_bytes(self, canonical: str) -> bytes:
        data = canonical.encode("utf-8")
        out_len = ctypes.c_size_t(0)
        ptr = self.dll.popcore_h1(data, len(data), ctypes.byref(out_len))
        if not ptr:
            raise RuntimeError("popcore_h1 返回空：签名不可用（native 未初始化或路径错误）")
        try:
            return ctypes.string_at(ptr, out_len.value)
        finally:
            self.dll.popcore_free(ptr, out_len.value)

    def hmac_hex(self, canonical: str) -> str:
        return self.hmac_bytes(canonical).hex()
