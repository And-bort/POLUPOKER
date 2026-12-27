# -*- coding: utf-8 -*-
"""
signature_engine.py — сигнатурный анализатор (п. 3.6, 3.20.2).
HASH: SHA-256 содержимого, точное совпадение. PATTERN: маска (0 — байт исключается,
1 — требует совпадения), ограничение размером и смещением. Чтение блоками с
перекрытием «максимальный шаблон − 1 байт» для совпадений на границе блоков.
Известный признак завершает проверку; результат содержит id и версию сигнатуры.
"""
import hashlib, os, threading
from dataclasses import dataclass, field
from typing import List, Optional
from signature_db import Signature, Snapshot

class ScanCancelled(Exception):
    """Кооперативная отмена задания (п. 3.20.1)."""

@dataclass
class SignatureMatch:
    sig_id: str; kind: str; version: int; name: str = ''; offset: int = -1

@dataclass
class SignatureScanResult:
    matches: List[SignatureMatch] = field(default_factory=list)
    error: Optional[str] = None
    @property
    def found(self): return bool(self.matches)

class SignatureEngine:
    def __init__(self, block_size: int = 64 * 1024): self.block_size = block_size

    @staticmethod
    def _hash_eq(sig: Signature, digest: bytes) -> bool:
        if len(sig.value) == 32: return sig.value == digest
        if len(sig.value) == 64:
            try: return bytes.fromhex(sig.value.decode('ascii')) == digest
            except (ValueError, UnicodeDecodeError): return False
        return False

    @staticmethod
    def _masked_eq(buf, pos, value, mask) -> bool:
        if mask is None: return buf[pos:pos + len(value)] == value
        for i, m in enumerate(mask):
            if m and buf[pos + i] != value[i]: return False
        return True

    def _find_masked(self, buf, value, mask):
        """Поиск шаблона; для масок — якорный значимый байт для ускорения."""
        L = len(value)
        if len(buf) < L: return None
        if mask is None or all(mask):
            i = buf.find(value); return i if i >= 0 else None
        anchor = next((i for i, m in enumerate(mask) if m), None)
        if anchor is None: return 0
        limit = len(buf) - L; ab = bytes([value[anchor]])
        p = buf.find(ab, anchor, limit + anchor + 1)
        while p != -1:
            pos = p - anchor
            if pos >= 0 and self._masked_eq(buf, pos, value, mask): return pos
            p = buf.find(ab, p + 1, limit + anchor + 1)
        return None

    def scan(self, path, snapshot: Optional[Snapshot], cancel=None) -> SignatureScanResult:
        res = SignatureScanResult()
        if snapshot is None:
            res.error = 'база сигнатур недоступна'; return res
        sigs = [s for s in snapshot.signatures if s.enabled]
        hash_s = [s for s in sigs if s.kind == 'HASH']
        fixed = [s for s in sigs if s.kind == 'PATTERN' and s.offset is not None]
        search = [s for s in sigs if s.kind == 'PATTERN' and s.offset is None]
        try: size = os.path.getsize(path)
        except OSError as e: res.error = str(e); return res
        # Проход 1: SHA-256 и HASH-сигнатуры
        h = hashlib.sha256()
        try:
            with open(path, 'rb') as f:
                while True:
                    if cancel is not None and cancel.is_set(): raise ScanCancelled()
                    blk = f.read(self.block_size)
                    if not blk: break
                    h.update(blk)
        except OSError as e: res.error = str(e); return res
        digest = h.digest()
        for s in hash_s:
            if s.size_ok(size) and self._hash_eq(s, digest):
                res.matches.append(SignatureMatch(s.id, 'HASH', s.version, s.name)); return res
        # Проход 2: PATTERN с фиксированным смещением
        try:
            with open(path, 'rb') as f:
                for s in fixed:
                    if cancel is not None and cancel.is_set(): raise ScanCancelled()
                    if not s.size_ok(size) or s.offset + len(s.value) > size: continue
                    f.seek(s.offset); data = f.read(len(s.value))
                    if self._masked_eq(data, 0, s.value, s.mask):
                        res.matches.append(SignatureMatch(s.id, 'PATTERN', s.version, s.name, s.offset))
                        return res
        except OSError as e: res.error = str(e); return res
        # Проход 3: поиск по содержимому с перекрытием блоков (п. 3.6)
        pending = [s for s in search if s.size_ok(size)]
        if not pending: return res
        overlap = max(len(s.value) for s in pending) - 1
        tail, base = b'', 0
        try:
            with open(path, 'rb') as f:
                while True:
                    if cancel is not None and cancel.is_set(): raise ScanCancelled()
                    blk = f.read(self.block_size)
                    if not blk: break
                    buf = tail + blk; buf_start = base - len(tail)
                    for s in list(pending):
                        off = self._find_masked(buf, s.value, s.mask)
                        if off is not None:
                            res.matches.append(SignatureMatch(s.id, 'PATTERN', s.version, s.name, buf_start + off))
                            pending.remove(s)
                    if res.matches: return res
                    tail = buf[-overlap:] if overlap > 0 else b''
                    base += len(blk)
        except OSError as e: res.error = str(e)
        return res
