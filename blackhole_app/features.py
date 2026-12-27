# -*- coding: utf-8 -*-
"""
features.py — статические признаки без запуска кода (п. 3.7): формат/структура/
содержимое. Ошибка извлечения обязательного признака даёт частичный результат;
невозможность чтения файла — фатальна (not_checked).
"""
import collections, math, os, re, struct
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

EXT_EXPECTED = {'.exe': {'pe'}, '.dll': {'pe'}, '.sys': {'pe'}, '.elf': {'elf'},
    '.pdf': {'pdf'}, '.zip': {'zip'}, '.docx': {'zip'}, '.xlsx': {'zip'},
    '.py': {'script'}, '.sh': {'script'}, '.bat': {'script'}, '.ps1': {'script'},
    '.txt': {'unknown', 'script'}, '.md': {'unknown', 'script'}}
SUS_SECTIONS = {'.upx0', '.upx1', '.packed', '.themida', '.aspack', '.vmp0', '.enigma'}
SUS_STRINGS = [b'CreateRemoteThread', b'WriteProcessMemory', b'VirtualAllocEx', b'WinExec',
    b'URLDownloadToFile', b'powershell -enc', b'cmd.exe /c', b'eval(base64',
    b'RegSetValueEx', b'curl ', b'wget ']

@dataclass
class FeatureSet:
    values: Dict[str, object]; file_type: str
    errors: List[str] = field(default_factory=list); fatal: bool = False

def _detect_format(d: bytes) -> str:
    if d[:2] == b'MZ': return 'pe'
    if d[:4] == b'\x7fELF': return 'elf'
    if d[:4] == b'%PDF': return 'pdf'
    if d[:2] == b'PK': return 'zip'
    if d[:2] == b'#!': return 'script'
    return 'unknown'

def _entropy(data: bytes) -> float:
    if not data: return 0.0
    c = collections.Counter(data); n = len(data)
    return -sum((v / n) * math.log2(v / n) for v in c.values())

def _parse_pe(data, errors) -> Tuple[List[Tuple[str, int]], bool]:
    """Секции PE (имя, характеристики) и флаг аномалии заголовка."""
    if len(data) < 0x40: errors.append('PE: файл короче DOS-заголовка'); return [], True
    e = struct.unpack_from('<I', data, 0x3C)[0]
    if e + 24 > len(data) or data[e:e + 4] != b'PE\x00\x00':
        errors.append('PE: некорректный e_lfanew или нет сигнатуры PE'); return [], True
    _m, nsec, _t, _ps, _ns, opt, _ch = struct.unpack_from('<HHIIIHH', data, e + 4)
    off = e + 24 + opt
    if off + 40 * nsec > len(data):
        errors.append('PE: таблица секций вне файла'); return [], True
    return [(data[b:b + 8].decode('latin-1'), struct.unpack_from('<I', data, b + 36)[0])
            for b in (off + 40 * i for i in range(nsec))], False

def _obfuscation(data: bytes) -> bool:
    for line in data.split(b'\n')[:2000]:
        s = line.strip()
        if len(s) > 800 and re.fullmatch(rb'[A-Za-z0-9+/=]+', s): return True
        if b'eval(' in s.lower() and b'base64' in s.lower(): return True
    return False

def extract_features(path: str, max_read: int = 8 * 1024 * 1024) -> FeatureSet:
    try:
        with open(path, 'rb') as f: data = f.read(max_read)
    except OSError as e:
        return FeatureSet({}, 'unknown', [f'ошибка чтения: {e}'], fatal=True)
    errors = []; ftype = _detect_format(data); ext = os.path.splitext(path)[1].lower()
    v = {}
    exp = EXT_EXPECTED.get(ext)
    v['ext_format_mismatch'] = bool(exp is not None and ftype != 'unknown' and ftype not in exp)
    v['pe_rw_section'] = v['pe_suspicious_section'] = v['anomalous_header'] = False
    if ftype == 'pe':
        secs, anomaly = _parse_pe(data, errors); v['anomalous_header'] = anomaly
        v['pe_rw_section'] = any((c & 0x80000000) and (c & 0x20000000) for _, c in secs)
        v['pe_suspicious_section'] = any(n.lower().strip('\x00 ') in SUS_SECTIONS for n, _ in secs)
    elif ftype == 'elf':
        v['anomalous_header'] = len(data) < 52 or data[4] not in (1, 2) or data[5] not in (1, 2)
    v['high_entropy'] = _entropy(data) >= 7.2
    low = data.lower(); cnt = sum(1 for m in SUS_STRINGS if m.lower() in low)
    v['suspicious_strings_count'] = cnt; v['suspicious_strings'] = cnt >= 1
    v['imports_combo'] = (all(s in low for s in (b'createremotethread', b'writeprocessmemory', b'virtualallocex'))
                          or all(s in low for s in (b'urldownloadtofile', b'winexec')))
    v['script_obfuscation'] = _obfuscation(data)
    v['double_extension'] = bool(re.search(r'\.(pdf|docx?|xlsx?|txt|jpg|png|zip|rar)\.(exe|com|scr|bat|cmd|ps1|vbs)$',
                                           os.path.basename(path), re.I))
    return FeatureSet(v, ftype, errors, False)
