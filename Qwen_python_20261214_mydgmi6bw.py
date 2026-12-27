#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
СБОРЩИК ПРОЕКТА АС «Black Hole» (лабораторные работы 3–6, единый комплекс).
Запуск:  python blackhole_bundle.py
Результат: каталог blackhole_app/ со всеми модулями; входная точка — main.py
(графический интерфейс). Состав соответствует ПЗ: п. 3.2–3.20, приложение.
Каждый модуль ниже снабжён комментариями по своему назначению.
"""
import os

FILES = {}

# ============================================================ ХРАНИЛИЩА И БАЗЫ
FILES['signature_db.py'] = r'''# -*- coding: utf-8 -*-
"""
signature_db.py — база сигнатур signatures.db (п. 3.6, табл. 2 приложения).
Запись сигнатуры: id, name, kind(HASH/PATTERN), algorithm, value, mask, offset,
min_size/max_size, version, enabled. Активация новой базы — только после проверки
схемы, полей, идентификаторов и контрольной суммы во временном файле; каждое
задание удерживает неизменяемый снимок (Snapshot) до завершения.
"""
import hashlib, os, shutil, sqlite3, tempfile
from dataclasses import dataclass
from typing import List, Optional, Tuple

SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE signatures (
    id TEXT PRIMARY KEY, name TEXT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('HASH','PATTERN')),
    algorithm TEXT, value BLOB NOT NULL, mask BLOB, offset INTEGER,
    min_size INTEGER NOT NULL DEFAULT 0,
    max_size INTEGER NOT NULL DEFAULT 9223372036854775807,
    version INTEGER NOT NULL DEFAULT 1, enabled INTEGER NOT NULL DEFAULT 1);
"""

class SignatureDBError(Exception):
    """Ошибка схемы, содержимого или контрольной суммы базы."""

@dataclass(frozen=True)
class Signature:
    id: str; name: str; kind: str; algorithm: Optional[str]; value: bytes
    mask: Optional[bytes]; offset: Optional[int]
    min_size: int; max_size: int; version: int; enabled: bool
    def size_ok(self, size: int) -> bool:
        """Ограничение области поиска размером файла (п. 3.6)."""
        return self.min_size <= size <= self.max_size

@dataclass(frozen=True)
class Snapshot:
    """Снимок базы: задания удерживают его до завершения (п. 3.6)."""
    signatures: Tuple[Signature, ...]; version: int; checksum: str

def _row_checksum(rows) -> str:
    """Контрольная сумма содержимого: каноническая сериализация строк."""
    h = hashlib.sha256()
    for r in sorted(rows, key=lambda x: x['id']):
        h.update(r['id'].encode()); h.update(r['kind'].encode())
        h.update(bytes(r['value'])); h.update(bytes(r['mask'] or b''))
        for k in ('offset', 'min_size', 'max_size', 'version'):
            h.update(str(r[k]).encode())
        h.update(str(int(bool(r['enabled']))).encode()); h.update(b'\x00')
    return h.hexdigest()

def build_signature_db(path: str, signatures: List[Signature], version: int = 1):
    """Создание базы и запись метаданных (версия, checksum)."""
    if os.path.exists(path): os.remove(path)
    con = sqlite3.connect(path); con.executescript(SCHEMA); rows = []
    for s in signatures:
        con.execute("INSERT INTO signatures (id,name,kind,algorithm,value,mask,offset,"
                    "min_size,max_size,version,enabled) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                    (s.id, s.name, s.kind, s.algorithm, sqlite3.Binary(s.value),
                     sqlite3.Binary(s.mask) if s.mask is not None else None, s.offset,
                     s.min_size, s.max_size, s.version, int(s.enabled)))
        rows.append({'id': s.id, 'kind': s.kind, 'value': s.value, 'mask': s.mask,
                     'offset': s.offset, 'min_size': s.min_size, 'max_size': s.max_size,
                     'version': s.version, 'enabled': int(s.enabled)})
    con.execute("INSERT INTO meta(key,value) VALUES('version',?)", (str(version),))
    con.execute("INSERT INTO meta(key,value) VALUES('checksum',?)", (_row_checksum(rows),))
    con.commit(); con.close()

def _load_and_validate(path: str) -> Snapshot:
    """Полная проверка базы до активации (п. 3.6)."""
    if not os.path.isfile(path): raise SignatureDBError('файл базы не существует')
    try: con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    except sqlite3.Error as e: raise SignatureDBError(f'база не открывается: {e}')
    try:
        con.row_factory = sqlite3.Row
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {'meta', 'signatures'} <= tables: raise SignatureDBError('нарушена схема: таблицы')
        cols = {r[1] for r in con.execute('PRAGMA table_info(signatures)')}
        if not {'id','name','kind','value','mask','offset','min_size','max_size','version','enabled'} <= cols:
            raise SignatureDBError('нарушена схема: поля')
        rows = [dict(r) for r in con.execute('SELECT * FROM signatures')]
        meta = {r['key']: r['value'] for r in con.execute('SELECT key,value FROM meta')}
    except sqlite3.Error as e: raise SignatureDBError(f'ошибка чтения: {e}')
    finally: con.close()
    sigs, seen = [], set()
    for r in rows:
        if not r['id'] or r['id'] in seen: raise SignatureDBError(f"id: {r['id']!r}")
        seen.add(r['id'])
        if r['kind'] not in ('HASH', 'PATTERN'): raise SignatureDBError(f"kind у {r['id']}")
        value = bytes(r['value'])
        if not value: raise SignatureDBError(f"пустое value у {r['id']}")
        mask = bytes(r['mask']) if r['mask'] is not None else None
        if mask is not None and len(mask) != len(value): raise SignatureDBError(f"mask у {r['id']}")
        if r['min_size'] > r['max_size']: raise SignatureDBError(f"размеры у {r['id']}")
        sigs.append(Signature(r['id'], r['name'], r['kind'], r['algorithm'], value, mask,
                              r['offset'], r['min_size'], r['max_size'], r['version'], bool(r['enabled'])))
    checksum = _row_checksum(rows)
    if meta.get('checksum') != checksum: raise SignatureDBError('несовпадение контрольной суммы')
    return Snapshot(tuple(sigs), int(meta.get('version', '1')), checksum)

class SignatureStore:
    """Управление активной базой: проверка копии во временном файле, атомарная активация."""
    def __init__(self, path: str):
        self.path = path; self._snapshot = None; self.refresh()
    @property
    def snapshot(self): return self._snapshot
    def refresh(self): self._snapshot = _load_and_validate(self.path); return self._snapshot
    def activate(self, new_path: str) -> Snapshot:
        """Новая база проверяется во временном файле; при ошибке рабочая не меняется."""
        fd, tmp = tempfile.mkstemp(suffix='.db', dir=os.path.dirname(os.path.abspath(self.path)))
        os.close(fd)
        try:
            shutil.copyfile(new_path, tmp)
            snap = _load_and_validate(tmp)
            os.replace(tmp, self.path); self._snapshot = snap; return snap
        finally:
            if os.path.exists(tmp): os.remove(tmp)
'''

FILES['signature_engine.py'] = r'''# -*- coding: utf-8 -*-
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
'''

FILES['fs_scanner.py'] = r'''# -*- coding: utf-8 -*-
"""
fs_scanner.py — файловый конвейер и ручное сканирование (п. 3.5, 3.20.1).
FileScanRequest общий для ручного задания и монитора; проверка типа, доступности
и идентичности объекта до и после анализа; политика ссылок против циклов и выхода
за область; ScanResult разделяет итог и полноту (full/partial/not_checked);
отмена учитывается между объектами и внутри длительных операций.
"""
import os, queue, stat, threading
from dataclasses import dataclass, field
from typing import Callable, List, Optional
from signature_db import SignatureStore
from signature_engine import ScanCancelled, SignatureEngine

@dataclass
class FileScanRequest:
    path: str; source: str = 'manual'

@dataclass
class ScanResult:
    path: str; source: str; detected: bool; completeness: str
    reasons: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    size: int = 0; mtime_ns: int = 0

@dataclass
class JobReport:
    results: List[ScanResult]; completed: int; total: int; cancelled: bool

class AnalysisPipeline:
    """Сначала сигнатуры, при отсутствии совпадения — эвристика (extra_analyzer);
    при отказе сигнатурного механизма эвристика работает самостоятельно (п. 3.5)."""
    def __init__(self, signature_store=None, signature_engine=None, extra_analyzer=None):
        self.signature_store = signature_store
        self.signature_engine = signature_engine or SignatureEngine()
        self.extra_analyzer = extra_analyzer

    def analyze(self, req: FileScanRequest, cancel=None) -> ScanResult:
        errors, reasons, detected = [], [], False
        try: st = os.stat(req.path)
        except OSError as e:
            return ScanResult(req.path, req.source, False, 'not_checked', errors=[f'объект недоступен: {e}'])
        if not stat.S_ISREG(st.st_mode):
            return ScanResult(req.path, req.source, False, 'not_checked', errors=['объект не является обычным файлом'])
        identity = (st.st_ino, st.st_dev, st.st_size, st.st_mtime_ns)
        sig_res, sig_failed = None, False
        if self.signature_store is not None:
            try:
                sig_res = self.signature_engine.scan(req.path, self.signature_store.snapshot, cancel)
                if sig_res.error: sig_failed = True; errors.append(f'сигнатурный анализ: {sig_res.error}')
                elif sig_res.found:
                    detected = True
                    reasons += [f'сигнатура {m.sig_id} (версия {m.version})' for m in sig_res.matches]
            except ScanCancelled: raise
            except Exception as e: sig_failed = True; errors.append(f'сигнатурный анализ: {e}')
        heur_out, heur_failed = None, False
        if not detected and self.extra_analyzer is not None:
            try:
                heur_out = self.extra_analyzer(req.path)
                detected = detected or bool(heur_out.detected)
                reasons += list(heur_out.reasons); errors += list(heur_out.errors)
            except Exception as e: heur_failed = True; errors.append(f'эвристика: {e}')
        try:
            st2 = os.stat(req.path)
            identity_ok = (st2.st_ino, st2.st_dev, st2.st_size, st2.st_mtime_ns) == identity
        except OSError: identity_ok = False
        if not identity_ok: errors.append('объект изменился во время проверки')
        # Полнота проверки (п. 3.5): full / partial / not_checked
        if not identity_ok: completeness = 'not_checked'
        elif self.signature_store is None and self.extra_analyzer is None:
            completeness = 'not_checked'; errors.append('механизмы анализа недоступны')
        elif sig_failed and heur_out is None and not detected: completeness = 'not_checked'
        elif (sig_failed and heur_out is not None) or (heur_failed and sig_res is not None and not sig_failed):
            completeness = 'partial'
        elif heur_out is not None and getattr(heur_out, 'errors', None): completeness = 'partial'
        else: completeness = 'full'
        return ScanResult(req.path, req.source, detected, completeness, reasons, errors, st.st_size, st.st_mtime_ns)

class ManualScanController:
    """Очередь объектов, рабочие потоки, прогресс, кооперативная отмена (п. 3.20.1)."""
    def __init__(self, pipeline: AnalysisPipeline, workers: int = 2):
        self.pipeline = pipeline; self.workers = max(1, workers)

    @staticmethod
    def _inside(real, root):
        if real == root: return True
        try: return os.path.commonpath((root, real)) == root
        except ValueError: return False

    def _iter_files(self, root, recursive, cancel):
        """Ссылки на каталоги игнорируются (циклы), выход за область запрещён (п. 3.5)."""
        root_real = os.path.realpath(root); visited = {root_real}; stack = [root_real]
        while stack and not cancel.is_set():
            cur = stack.pop()
            try: entries = list(os.scandir(cur))
            except OSError: continue
            for e in entries:
                if cancel.is_set(): break
                try:
                    if e.is_dir(follow_symlinks=False):
                        real = os.path.realpath(e.path)
                        if recursive and real not in visited and self._inside(real, root_real):
                            visited.add(real); stack.append(real)
                    elif e.is_file(follow_symlinks=False): yield e.path
                    elif e.is_symlink():
                        real = os.path.realpath(e.path)
                        if os.path.isfile(real) and self._inside(real, root_real): yield e.path
                except OSError: continue

    def scan(self, root, recursive=True, progress=None, cancel=None) -> JobReport:
        cancel = cancel or threading.Event()
        if not os.path.isdir(root): return JobReport([], 0, 0, False)
        files = list(self._iter_files(root, recursive, cancel))
        total, done = len(files), 0
        lock = threading.Lock(); results = []; q = queue.Queue()
        for p in files: q.put(p)
        def worker():
            nonlocal done
            while not cancel.is_set():
                try: path = q.get_nowait()
                except queue.Empty: return
                try: r = self.pipeline.analyze(FileScanRequest(path, 'manual'), cancel)
                except ScanCancelled:
                    r = ScanResult(path, 'manual', False, 'not_checked', errors=['отменено пользователем'])
                with lock:
                    results.append(r); done += 1
                    if progress: progress(done, total)
        ts = [threading.Thread(target=worker, daemon=True) for _ in range(min(self.workers, max(1, total)))]
        for t in ts: t.start()
        for t in ts: t.join()
        return JobReport(results, done, total, cancel.is_set())
'''

FILES['detection.py'] = r'''# -*- coding: utf-8 -*-
"""
detection.py — унифицированное обнаружение и реагирование (п. 3.11, 3.14).
Detection един для всех источников; ResponseManager хранит журнал и список
непросмотренных уведомлений (GUI запрашивает их после подключения).
"""
import threading, time
from dataclasses import dataclass, field
from typing import Dict, List

@dataclass
class Detection:
    kind: str; object_ref: str; reason: str
    details: Dict = field(default_factory=dict)
    time: float = field(default_factory=time.time)

class ResponseManager:
    def __init__(self, verbose: bool = True):
        self._lock = threading.Lock(); self.journal: List[Detection] = []
        self.unseen: List[Detection] = []; self.verbose = verbose
    def raise_detection(self, d: Detection):
        with self._lock: self.journal.append(d); self.unseen.append(d)
        if self.verbose: print(f'  [УВЕДОМЛЕНИЕ] {d.kind}: {d.object_ref}: {d.reason}')
    def take_unseen(self) -> List[Detection]:
        with self._lock: out, self.unseen = self.unseen, []; return out
'''

FILES['features.py'] = r'''# -*- coding: utf-8 -*-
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
'''

FILES['heuristic_engine.py'] = r'''# -*- coding: utf-8 -*-
"""
heuristic_engine.py — статическая эвристика (п. 3.7, табл. 3 приложения).
JSON-правила: id, applies_to, condition (all/any/not), severity/weight/critical,
description, enabled/version; порог T на уровне набора. Схема условий проверяется
ДО активации. Оценка S = Σ wᵢ·Iᵢ; обнаружение при S ≥ T или критическом правиле.
"""
import json
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

OPS = {'true', 'eq', 'ne', 'gt', 'ge', 'lt', 'le', 'contains'}

class RuleSetError(Exception):
    """Нарушение схемы набора: новый набор не активируется (п. 3.16)."""

@dataclass(frozen=True)
class FiredRule:
    id: str; weight: float; critical: bool; description: str

@dataclass
class HeuristicResult:
    detected: bool; score: float; threshold: float
    fired: List[FiredRule] = field(default_factory=list)
    version: int = 1; errors: List[str] = field(default_factory=list)

@dataclass(frozen=True)
class HeuristicRule:
    id: str; applies_to: Tuple[str, ...]; condition: dict; severity: str
    weight: float; critical: bool; description: str; version: int; enabled: bool

def _validate_condition(node, depth=0):
    """Проверка схемы условия all/any/not/лист до активации (п. 3.7)."""
    if depth > 16 or not isinstance(node, dict) or not node: raise RuleSetError('условие: узел')
    if 'all' in node or 'any' in node:
        k = 'all' if 'all' in node else 'any'; ch = node[k]
        if len(node) != 1 or not isinstance(ch, list) or not ch: raise RuleSetError(f'условие: {k}')
        for c in ch: _validate_condition(c, depth + 1)
    elif 'not' in node:
        if len(node) != 1: raise RuleSetError('условие: not')
        _validate_condition(node['not'], depth + 1)
    elif 'feature' in node:
        if not isinstance(node['feature'], str) or not node['feature']: raise RuleSetError('условие: признак')
        op = node.get('op', 'true')
        if op not in OPS: raise RuleSetError(f'условие: операция {op}')
        if op != 'true' and 'value' not in node: raise RuleSetError('условие: value')
    else: raise RuleSetError('условие: тип узла')

def _eval_cond(node: dict, vals: Dict[str, object]) -> bool:
    if 'all' in node: return all(_eval_cond(c, vals) for c in node['all'])
    if 'any' in node: return any(_eval_cond(c, vals) for c in node['any'])
    if 'not' in node: return not _eval_cond(node['not'], vals)
    v = vals.get(node['feature']); op = node.get('op', 'true')
    if op == 'true': return bool(v)
    val = node['value']
    try:
        if op == 'eq': return v == val
        if op == 'ne': return v != val
        if op == 'gt': return v is not None and v > val
        if op == 'ge': return v is not None and v >= val
        if op == 'lt': return v is not None and v < val
        if op == 'le': return v is not None and v <= val
        if op == 'contains': return v is not None and val in v
    except TypeError: return False
    return False

class RuleSet:
    def __init__(self, rules, threshold: float, version: int):
        self.rules = tuple(rules); self.threshold = threshold; self.version = version
    @classmethod
    def load(cls, path: str) -> 'RuleSet':
        with open(path, 'r', encoding='utf-8') as f: doc = json.load(f)
        if not isinstance(doc, dict) or not {'version', 'threshold', 'rules'} <= doc.keys():
            raise RuleSetError('набор: version/threshold/rules')
        rules = []
        for r in doc['rules']:
            for k in ('id', 'applies_to', 'condition', 'weight', 'critical', 'severity',
                      'description', 'enabled', 'version'):
                if k not in r: raise RuleSetError(f'правило: поле {k}')
            if not isinstance(r['applies_to'], list) or not r['applies_to']:
                raise RuleSetError(f"правило {r['id']}: applies_to")
            if not isinstance(r['weight'], (int, float)) or r['weight'] < 0:
                raise RuleSetError(f"правило {r['id']}: вес")
            _validate_condition(r['condition'])
            rules.append(HeuristicRule(r['id'], tuple(r['applies_to']), r['condition'], r['severity'],
                                       float(r['weight']), bool(r['critical']), r['description'],
                                       int(r['version']), bool(r['enabled'])))
        return cls(rules, float(doc['threshold']), int(doc['version']))
    def evaluate(self, fs) -> HeuristicResult:
        fired, score = [], 0.0
        for r in self.rules:
            if not r.enabled: continue
            if 'any' not in r.applies_to and fs.file_type not in r.applies_to: continue
            if _eval_cond(r.condition, fs.values):
                fired.append(FiredRule(r.id, r.weight, r.critical, r.description)); score += r.weight
        return HeuristicResult(score >= self.threshold or any(f.critical for f in fired),
                               round(score, 6), self.threshold, fired, self.version, list(fs.errors))
'''

FILES['behavior_engine.py'] = r'''# -*- coding: utf-8 -*-
"""
behavior_engine.py — поведенческий анализ процессов (п. 3.9, 3.20.5).
Состояние связано с парой «PID, время старта»; сценарий задаёт порядок действий и
интервалы (монотонное время); перед добавлением события очищаются устаревшие записи
окна W и ключи подавления; ключ «процесс+правило+основания» сохраняется после
успешной регистрации и подавляет повторы в пределах W; переполнение окна = потеря полноты.
"""
import json, time
from collections import deque
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Dict, List, Optional, Tuple
from detection import Detection

@dataclass(frozen=True)
class BehaviorStep:
    action: str; image_glob: Optional[str] = None
    target_glob: Optional[str] = None; max_interval: Optional[float] = None

@dataclass(frozen=True)
class BehaviorScenario:
    id: str; description: str; severity: str; version: int; enabled: bool
    steps: Tuple[BehaviorStep, ...]

class ScenarioError(Exception):
    """Нарушение схемы сценария: набор не активируется."""

def load_scenarios(path: str) -> List[BehaviorScenario]:
    with open(path, 'r', encoding='utf-8') as f: doc = json.load(f)
    out = []
    for s in doc.get('scenarios', []):
        for k in ('id', 'description', 'severity', 'version', 'enabled', 'steps'):
            if k not in s: raise ScenarioError(f'сценарий: поле {k}')
        steps = []
        for st in s['steps']:
            if not isinstance(st.get('action'), str) or not st['action']:
                raise ScenarioError(f"сценарий {s['id']}: действие")
            mi = st.get('max_interval')
            if mi is not None and (not isinstance(mi, (int, float)) or mi <= 0):
                raise ScenarioError(f"сценарий {s['id']}: max_interval")
            steps.append(BehaviorStep(st['action'], st.get('image_glob'), st.get('target_glob'), mi))
        if not steps: raise ScenarioError(f"сценарий {s['id']}: пуст")
        out.append(BehaviorScenario(s['id'], s['description'], s['severity'], int(s['version']),
                                    bool(s['enabled']), tuple(steps)))
    return out

@dataclass
class _Partial:
    rule_id: str; index: int; last_time: float; evidence: List[int] = field(default_factory=list)

class BehaviorEngine:
    def __init__(self, scenarios, window_w: float = 300.0, max_timeline: int = 512):
        self.scenarios = [s for s in scenarios if s.enabled]
        self.W = window_w; self.max_timeline = max_timeline
        self._partial: Dict[Tuple, List[_Partial]] = {}
        self._timeline: Dict[Tuple, deque] = {}
        self._suppress: Dict[Tuple, float] = {}
        self.suppressed_count = 0; self.completeness_loss = 0

    @staticmethod
    def _step_match(step: BehaviorStep, ev) -> bool:
        if ev.action != step.action: return False
        if step.image_glob and not fnmatchcase(ev.image.lower(), step.image_glob.lower()): return False
        if step.target_glob and not fnmatchcase((ev.target or '').lower(), step.target_glob.lower()): return False
        return True

    def handle_event(self, ev) -> List[Detection]:
        now = ev.time; key = (ev.pid, ev.start_time)
        # Очистка окна W: устаревшие частичные совпадения и ключи подавления (п. 3.9)
        for k in list(self._partial):
            self._partial[k] = [p for p in self._partial[k] if now - p.last_time <= self.W]
            if not self._partial[k]: del self._partial[k]
        for sk in list(self._suppress):
            if now - self._suppress[sk] > self.W: del self._suppress[sk]
        tl = self._timeline.setdefault(key, deque()); tl.append((now, ev.eid))
        if len(tl) > self.max_timeline:
            tl.popleft(); self.completeness_loss += 1
        detections = []
        for sc in self.scenarios:
            parts = self._partial.setdefault(key, []); completed = []
            for p in list(parts):
                if p.rule_id != sc.id: continue
                step = sc.steps[p.index]
                if step.max_interval is not None and (now - p.last_time) > step.max_interval: continue
                if self._step_match(step, ev):
                    p.index += 1; p.last_time = now; p.evidence.append(ev.eid)
                    if p.index >= len(sc.steps): completed.append(p); parts.remove(p)
            if self._step_match(sc.steps[0], ev):
                p = _Partial(sc.id, 1, now, [ev.eid])
                if len(sc.steps) == 1: completed.append(p)
                else: parts.append(p)
            for p in completed:
                sup = (key, sc.id, tuple(p.evidence))
                if sup in self._suppress: self.suppressed_count += 1; continue
                self._suppress[sup] = now   # ключ сохранён после успешной регистрации
                detections.append(Detection('behavior', f'pid={ev.pid} image={ev.image}',
                    sc.description, {'scenario': sc.id, 'severity': sc.severity,
                                     'evidence_eids': list(p.evidence), 'version': sc.version}))
        return detections
'''

FILES['process_monitor.py'] = r'''# -*- coding: utf-8 -*-
"""
process_monitor.py — адаптеры наблюдения за процессами (п. 3.9, 3.18).
ProcessEvent: PID, время старта, родительский PID, образ, действие, цель, время.
Linux — опрос procfs (старт/завершение; история действий без аудита не восстанавливается);
имитатор событий действий заменяет ETW/аудит в стенде.
"""
import itertools, os, platform, threading, time
from dataclasses import dataclass
from typing import Callable, Optional

_eid = itertools.count(1)

@dataclass
class ProcessEvent:
    pid: int; start_time: float; ppid: int; image: str
    action: str; target: Optional[str]; time: float; eid: int

def make_event(pid, start_time, ppid, image, action, target=None) -> ProcessEvent:
    return ProcessEvent(pid, start_time, ppid, image, action, target, time.monotonic(), next(_eid))

class IProcessMonitor:
    def __init__(self, callback: Callable[[ProcessEvent], None]):
        self.callback = callback; self._stop = threading.Event(); self._thread = None
    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True); self._thread.start()
    def stop(self):
        self._stop.set()
        if self._thread: self._thread.join(timeout=2.0)
    def _run(self): raise NotImplementedError

class LinuxProcfsMonitor(IProcessMonitor):
    """procfs: /proc/<pid>/stat → comm, ppid (поле 4), starttime (поле 22)."""
    def __init__(self, callback, interval: float = 0.5):
        super().__init__(callback); self.interval = interval
    @staticmethod
    def _read(pid):
        try:
            with open(f'/proc/{pid}/stat', 'rb') as f: raw = f.read()
        except OSError: return None
        l = raw.rfind(b')')
        if l < 0: return None
        comm = raw[raw.find(b'(') + 1:l].decode('latin-1'); rest = raw[l + 2:].split()
        try: return comm, int(rest[1]), float(int(rest[19]))
        except (IndexError, ValueError): return None
    def _run(self):
        known = {}
        while not self._stop.is_set():
            cur = {}
            for name in os.listdir('/proc'):
                if name.isdigit():
                    info = self._read(int(name))
                    if info: cur[int(name)] = info
            for pid, (comm, ppid, st) in cur.items():
                if pid not in known: self.callback(make_event(pid, st, ppid, comm, 'start'))
            for pid, (comm, ppid, st) in known.items():
                if pid not in cur: self.callback(make_event(pid, st, ppid, comm, 'exit'))
            known = cur; self._stop.wait(self.interval)

class SimulatedProcessMonitor(IProcessMonitor):
    """Имитатор событий действий (аналог ETW/аудита в лабораторном стенде)."""
    def _run(self): self._stop.wait()
    def emit(self, ev: ProcessEvent): self.callback(ev)

def create_process_monitor(callback):
    if platform.system() == 'Linux' and os.path.isdir('/proc'): return LinuxProcfsMonitor(callback)
    return None
'''

FILES['file_monitor.py'] = r'''# -*- coding: utf-8 -*-
"""
file_monitor.py — контроль создания и изменения файлов (п. 3.8, 3.20.3).
FileEvent: путь, операция, время, источник, pid при доступности. Дедупликация в
коротком окне; служебные каталоги исключены; ограниченная очередь (переполнение =
потеря полноты); рабочий поток открывает файл с 3 попытками через 500 мс, после
исчерпания — not_checked.
"""
import itertools, os, queue, threading, time
from dataclasses import dataclass
from typing import Callable, Dict, Iterable, Optional, Tuple

_eid = itertools.count(100000)

@dataclass
class FileEvent:
    path: str; operation: str; time: float; eid: int
    source: str = 'monitor'; pid: Optional[int] = None

class PollingFileMonitor:
    def __init__(self, root: str, callback: Callable[[FileEvent], None],
                 error_callback: Optional[Callable[[FileEvent], None]] = None,
                 exclude: Iterable[str] = (), poll_interval: float = 0.4,
                 dedupe_window: float = 0.3, queue_size: int = 1000,
                 retries: int = 3, retry_delay: float = 0.5):
        self.root = os.path.realpath(root); self.callback = callback
        self.error_callback = error_callback
        self.exclude = [os.path.realpath(p) for p in exclude]   # служебные каталоги (п. 3.8)
        self.poll_interval = poll_interval; self.dedupe_window = dedupe_window
        self.retries = retries; self.retry_delay = retry_delay
        self._q: 'queue.Queue[FileEvent]' = queue.Queue(maxsize=queue_size)
        self._stop = threading.Event(); self._last: Dict[Tuple[str, str], float] = {}
        self.overflow = 0; self.retry_exhausted = 0; self._threads = []

    def _excluded(self, path: str) -> bool:
        real = os.path.realpath(path)
        return any(real == e or real.startswith(e + os.sep) for e in self.exclude)

    def _snapshot(self):
        snap = {}
        for dp, dn, fn in os.walk(self.root):
            dn[:] = [d for d in dn if not self._excluded(os.path.join(dp, d))]
            for name in fn:
                p = os.path.join(dp, name)
                if self._excluded(p): continue
                try:
                    st = os.stat(p); snap[p] = (st.st_mtime_ns, st.st_size)
                except OSError: continue
        return snap

    def _emit(self, path, op):
        now = time.monotonic(); key = (path, op)
        if now - self._last.get(key, -1e9) < self.dedupe_window: return   # дедупликация
        self._last[key] = now
        try: self._q.put_nowait(FileEvent(path, op, now, next(_eid)))
        except queue.Full:
            self.overflow += 1    # переполнение очереди = потеря полноты наблюдения

    def _poll_loop(self):
        prev = {}
        while not self._stop.is_set():
            cur = self._snapshot()
            for path, attrs in cur.items():
                old = prev.get(path)
                if old is None: self._emit(path, 'create')
                elif old != attrs: self._emit(path, 'modify')
            for path in prev.keys() - cur.keys(): self._emit(path, 'delete')
            prev = cur; self._stop.wait(self.poll_interval)

    def _worker_loop(self):
        """Рабочий поток: открытие с повторными попытками, затем анализ (п. 3.20.3)."""
        while not self._stop.is_set():
            try: ev = self._q.get(timeout=0.2)
            except queue.Empty: continue
            if ev.operation in ('create', 'modify'):
                fh = None
                for attempt in range(self.retries):
                    try: fh = open(ev.path, 'rb'); break
                    except OSError:
                        if attempt + 1 < self.retries: time.sleep(self.retry_delay)
                if fh is None:
                    self.retry_exhausted += 1
                    if self.error_callback: self.error_callback(ev)
                    continue
                fh.close()
            self.callback(ev)

    def start(self):
        for t in (self._poll_loop, self._worker_loop):
            th = threading.Thread(target=t, daemon=True); th.start(); self._threads.append(th)

    def stop(self):
        self._stop.set()
        for t in self._threads: t.join(timeout=2.0)
'''

FILES['net_capture.py'] = r'''# -*- coding: utf-8 -*-
"""
net_capture.py — адаптеры перехвата трафика (п. 3.10, 3.18): файл .pcap (формат
libpcap), AF_PACKET (Linux, требует root), raw-socket SIO_RCVALL (Windows, требует
администратора). Недоступный источник не запускается, причина в состоянии (табл. 4).
Разбор Ethernet/IPv4/IPv6/TCP/UDP/DNS с проверкой длины и границ полей.
"""
import itertools, socket, struct, threading, time
from dataclasses import dataclass
from typing import Callable, Optional

_eid = itertools.count(1)

@dataclass
class Packet:
    ts: float; family: Optional[str]; proto: Optional[str]
    src_ip: Optional[str]; dst_ip: Optional[str]
    src_port: Optional[int]; dst_port: Optional[int]
    dns_name: Optional[str]; fragment: bool; length: int; eid: int

def _dns_name(dns: bytes) -> Optional[str]:
    i, labels = 12, []
    while i < len(dns):
        ln = dns[i]
        if ln == 0: break
        if ln & 0xC0: break
        i += 1
        if i + ln > len(dns): return None
        labels.append(dns[i:i + ln].decode('latin-1')); i += ln
    return '.'.join(labels) if labels else None

def _transport(p: Packet, proto_n: int, tp: bytes):
    if proto_n == 6: p.proto = 'tcp'
    elif proto_n == 17: p.proto = 'udp'
    else: p.proto = f'ip:{proto_n}'; return
    if len(tp) < 4: return
    p.src_port, p.dst_port = struct.unpack_from('!HH', tp, 0)
    if p.proto == 'udp' and (p.dst_port == 53 or p.src_port == 53) and len(tp) > 20:
        p.dns_name = _dns_name(tp[8:])     # доступные метаданные DNS (п. 3.10)

def parse_packet(data: bytes, ts: float) -> Packet:
    p = Packet(ts, None, None, None, None, None, None, None, False, len(data), next(_eid))
    if len(data) < 14: return p
    etype = struct.unpack_from('!H', data, 12)[0]; off = 14
    if etype == 0x8100:
        if len(data) < off + 4: return p
        etype = struct.unpack_from('!H', data, off + 2)[0]; off += 4
    if etype == 0x0800:
        if len(data) < off + 20: return p
        ihl = (data[off] & 0x0F) * 4
        ff = struct.unpack_from('!H', data, off + 6)[0]
        p.family = 'ipv4'
        p.src_ip = socket.inet_ntop(socket.AF_INET, data[off + 12:off + 16])
        p.dst_ip = socket.inet_ntop(socket.AF_INET, data[off + 16:off + 20])
        p.fragment = (ff & 0x1FFF) > 0 or bool(ff & 0x2000)
        if (ff & 0x1FFF) > 0: return p     # фрагмент без транспортного заголовка
        if ihl < 20 or len(data) < off + ihl: return p
        _transport(p, data[off + 9], data[off + ihl:]); return p
    if etype == 0x86dd:
        if len(data) < off + 40: return p
        p.family = 'ipv6'
        p.src_ip = socket.inet_ntop(socket.AF_INET6, data[off + 8:off + 24])
        p.dst_ip = socket.inet_ntop(socket.AF_INET6, data[off + 24:off + 40])
        if data[off + 6] == 44: p.fragment = True; return p
        _transport(p, data[off + 6], data[off + 40:]); return p
    return p

class IPacketCapture:
    def __init__(self, callback: Callable[[bytes, float], None]):
        self.callback = callback; self.state = 'starting'; self.state_reason = ''
        self._stop = threading.Event(); self._thread = None
    def start(self):
        self._thread = threading.Thread(target=self._run, daemon=True); self._thread.start()
    def stop(self):
        self._stop.set()
        if self._thread: self._thread.join(timeout=2.0)
    def _run(self): raise NotImplementedError

class PcapFileCapture(IPacketCapture):
    """Файловый адаптер .pcap (глобальный заголовок + заголовки пакетов libpcap)."""
    def __init__(self, path, callback, speed: float = 0.0):
        super().__init__(callback); self.path = path; self.speed = speed
    def _run(self):
        try:
            with open(self.path, 'rb') as f:
                gh = f.read(24)
                if len(gh) < 24: self.state, self.state_reason = 'unavailable', 'файл усечён'; return
                magic = struct.unpack_from('<I', gh, 0)[0]
                if magic == 0xa1b2c3d4: endian = '<'
                elif magic == 0xd4c3b2a1: endian = '>'
                else: self.state, self.state_reason = 'unavailable', 'это не pcap'; return
                self.state = 'available'
                while not self._stop.is_set():
                    ph = f.read(16)
                    if len(ph) < 16: break
                    sec, usec, incl, _o = struct.unpack_from(endian + 'IIII', ph, 0)
                    data = f.read(incl)
                    if len(data) < incl: break
                    self.callback(data, sec + usec / 1e6)
                    if self.speed: time.sleep(self.speed)
        except OSError as e: self.state, self.state_reason = 'unavailable', str(e)

class LiveLinuxCapture(IPacketCapture):
    """AF_PACKET: требует root/CAP_NET_RAW; при отказе — состояние unavailable."""
    def __init__(self, callback, iface=None):
        super().__init__(callback); self.iface = iface
    def _run(self):
        try:
            s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
            if self.iface: s.bind((self.iface, 0))
        except (OSError, AttributeError) as e:
            self.state, self.state_reason = 'unavailable', f'нужен root/CAP_NET_RAW: {e}'; return
        self.state = 'available'
        with s:
            s.settimeout(0.5)
            while not self._stop.is_set():
                try: data = s.recv(65535)
                except socket.timeout: continue
                except OSError: break
                if data: self.callback(data, time.time())

class LiveWindowsCapture(IPacketCapture):
    """raw-socket + SIO_RCVALL: требует администратора; кадр без Ethernet."""
    def __init__(self, callback, host=None):
        super().__init__(callback); self.host = host
    def _run(self):
        if not hasattr(socket, 'SIO_RCVALL'):
            self.state, self.state_reason = 'unavailable', 'платформа без SIO_RCVALL'; return
        try:
            host = self.host or socket.gethostbyname(socket.gethostname())
            s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
            s.bind((host, 0)); s.setsockopt(socket.IPPROTO_IP, socket.SIO_RCVALL, 1)
        except OSError as e:
            self.state, self.state_reason = 'unavailable', f'нужен администратор: {e}'; return
        self.state = 'available'
        with s:
            s.settimeout(0.5)
            while not self._stop.is_set():
                try: data = s.recv(65535)
                except socket.timeout: continue
                except OSError: break
                if not data: continue
                v = data[0] >> 4
                et = b'\x08\x00' if v == 4 else (b'\x86\xdd' if v == 6 else b'\x00\x00')
                self.callback(b'\x00' * 12 + et + data, time.time())

def create_live_capture(callback):
    import platform
    s = platform.system()
    if s == 'Linux': return LiveLinuxCapture(callback)
    if s == 'Windows': return LiveWindowsCapture(callback)
    return None
'''

FILES['net_engine.py'] = r'''# -*- coding: utf-8 -*-
"""
net_engine.py — анализатор сетевого трафика (п. 3.10, 3.20.6).
Поток: ключ = (семейство, протокол, лексикографически упорядоченная пара конечных
точек); направление отдельно. Фрагменты без транспортного заголовка — без потока.
Таблица потоков ограничена размером и временем; удаления учитываются в полноте.
Правила: пакет / поток / источник. Подавление: ключ «правило+объект» хранится после
регистрации и удаляется после окна подавления.
"""
import json, time
from dataclasses import dataclass, field
from typing import Dict, List, Tuple
from detection import Detection
from heuristic_engine import _eval_cond, _validate_condition

@dataclass(frozen=True)
class FlowKey:
    family: str; proto: str; ep_a: Tuple[str, int]; ep_b: Tuple[str, int]
    def __str__(self):
        return f'{self.family}/{self.proto} {self.ep_a[0]}:{self.ep_a[1]} <-> {self.ep_b[0]}:{self.ep_b[1]}'

@dataclass
class NetworkFlow:
    key: FlowKey; packets: int = 0; bytes: int = 0
    first_ts: float = 0.0; last_ts: float = 0.0
    dir_counts: Dict[str, int] = field(default_factory=dict)
    dns_names: set = field(default_factory=set)

@dataclass(frozen=True)
class NetworkRule:
    id: str; kind: str; condition: dict; severity: str
    description: str; version: int; enabled: bool

class NetRuleSetError(Exception):
    """Нарушение схемы набора сетевых правил (п. 3.16)."""

class NetRuleSet:
    def __init__(self, rules, version, suppress_window, flow_timeout, flows_max):
        self.rules = tuple(rules); self.version = version
        self.suppress_window = suppress_window; self.flow_timeout = flow_timeout
        self.flows_max = flows_max
    @classmethod
    def load(cls, path: str) -> 'NetRuleSet':
        with open(path, 'r', encoding='utf-8') as f: doc = json.load(f)
        for k in ('version', 'rules', 'suppress_window', 'flow_timeout', 'flows_max'):
            if k not in doc: raise NetRuleSetError(f'набор: поле {k}')
        rules = []
        for r in doc['rules']:
            for k in ('id', 'kind', 'condition', 'severity', 'description', 'enabled', 'version'):
                if k not in r: raise NetRuleSetError(f'правило: поле {k}')
            if r['kind'] not in ('packet', 'flow', 'source'): raise NetRuleSetError(f"вид {r['kind']}")
            _validate_condition(r['condition'])
            rules.append(NetworkRule(r['id'], r['kind'], r['condition'], r['severity'],
                                     r['description'], int(r['version']), bool(r['enabled'])))
        return cls(rules, int(doc['version']), float(doc['suppress_window']),
                   float(doc['flow_timeout']), int(doc['flows_max']))

def _pvals(p):
    return {'family': p.family, 'proto': p.proto, 'src_ip': p.src_ip, 'dst_ip': p.dst_ip,
            'src_port': p.src_port, 'dst_port': p.dst_port, 'dns_name': p.dns_name,
            'fragment': p.fragment}

class NetworkEngine:
    def __init__(self, ruleset: NetRuleSet, responder=None):
        self.ruleset = ruleset; self.responder = responder
        self.flows: Dict[FlowKey, NetworkFlow] = {}
        self.src_stats: Dict[str, dict] = {}
        self._suppress: Dict[Tuple, float] = {}
        self.packets = 0; self.fragments = 0; self.flows_evicted = 0
        self.suppressed = 0; self.detections = 0

    def _key(self, p):
        eps = sorted(((p.src_ip, p.src_port), (p.dst_ip, p.dst_port)))
        return FlowKey(p.family, p.proto, eps[0], eps[1])

    def _evict(self):
        if len(self.flows) >= self.ruleset.flows_max:
            old = min(self.flows, key=lambda k: self.flows[k].last_ts)
            del self.flows[old]; self.flows_evicted += 1

    def _cleanup(self, ts):
        for k in list(self.flows):
            if ts - self.flows[k].last_ts > self.ruleset.flow_timeout:
                del self.flows[k]; self.flows_evicted += 1
        now = time.monotonic()
        for k in list(self._suppress):
            if now > self._suppress[k]: del self._suppress[k]

    def _register(self, rule, object_ref, evidence, extra) -> List[Detection]:
        key = (rule.id, object_ref)
        if key in self._suppress: self.suppressed += 1; return []
        self._suppress[key] = time.monotonic() + self.ruleset.suppress_window
        det = Detection('network', object_ref, rule.description,
                        {'rule': rule.id, 'severity': rule.severity, 'version': rule.version,
                         'evidence': list(evidence), **extra})
        self.detections += 1
        if self.responder is not None: self.responder.raise_detection(det)
        return [det]

    def handle_packet(self, p) -> List[Detection]:
        self.packets += 1; dets = []
        vals = _pvals(p)
        for r in self.ruleset.rules:
            if r.enabled and r.kind == 'packet' and _eval_cond(r.condition, vals):
                dets += self._register(r, f'пакет #{p.eid} {p.src_ip}:{p.src_port} -> '
                                          f'{p.dst_ip}:{p.dst_port}', (p.eid,),
                                       {'proto': p.proto, 'dns': p.dns_name})
        if p.fragment or p.proto is None or p.src_ip is None or p.proto.startswith('ip:'):
            if p.fragment: self.fragments += 1   # фрагмент: поток не создаётся
            return dets
        key = self._key(p); flow = self.flows.get(key)
        if flow is None:
            self._evict(); flow = NetworkFlow(key=key, first_ts=p.ts, last_ts=p.ts)
            self.flows[key] = flow
        flow.packets += 1; flow.bytes += p.length; flow.last_ts = p.ts
        d = 'direct' if (p.src_ip, p.src_port) == key.ep_a else 'reverse'
        flow.dir_counts[d] = flow.dir_counts.get(d, 0) + 1
        if p.dns_name: flow.dns_names.add(p.dns_name)
        fvals = {'packets': flow.packets, 'bytes': flow.bytes,
                 'duration': flow.last_ts - flow.first_ts, 'dns_count': len(flow.dns_names)}
        for r in self.ruleset.rules:
            if r.enabled and r.kind == 'flow' and _eval_cond(r.condition, fvals):
                dets += self._register(r, str(key), (p.eid,),
                                       {'packets': flow.packets, 'bytes': flow.bytes})
        ss = self.src_stats.get(p.src_ip)
        if ss is None or p.ts - ss['ts'] > self.ruleset.suppress_window:
            ss = {'ts': p.ts, 'ports': set()}; self.src_stats[p.src_ip] = ss
        if p.dst_port is not None: ss['ports'].add((p.dst_ip, p.dst_port))
        svals = {'distinct_dst_ports': len(ss['ports'])}
        for r in self.ruleset.rules:
            if r.enabled and r.kind == 'source' and _eval_cond(r.condition, svals):
                dets += self._register(r, f'источник {p.src_ip}', (p.eid,),
                                       {'distinct_dst_ports': len(ss['ports'])})
        self._cleanup(p.ts)
        return dets

    def stats_line(self) -> str:
        return (f'пакетов={self.packets}, фрагментов без трансп.={self.fragments}, '
                f'потоков={len(self.flows)} (удалено={self.flows_evicted}), '
                f'подавлено={self.suppressed}, обнаружений={self.detections}')
'''

FILES['event_log.py'] = r'''# -*- coding: utf-8 -*-
"""
event_log.py — структурированный журнал EventLogger (п. 3.13, табл. 4 приложения):
id, timestamp с часовым поясом, event_type, source, object_type/object_ref, result,
severity, details (JSON), request_id, user_action. Короткие транзакции SQLite;
при отказе основного журнала — резервный файл (аналог журнала ОС, п. 3.16).
Содержимое файлов и полные пакеты не сохраняются (п. 3.13, 3.17).
"""
import json, sqlite3
from datetime import datetime, timezone

SCHEMA = """
CREATE TABLE IF NOT EXISTS event_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL,
    event_type TEXT NOT NULL, source TEXT NOT NULL, object_type TEXT,
    object_ref TEXT, result TEXT, severity TEXT NOT NULL DEFAULT 'info',
    details TEXT, request_id TEXT, user_action TEXT);
"""

class EventLogger:
    def __init__(self, db_path: str):
        self.db_path = db_path; self.fallback_path = db_path + '.fallback.log'
        self.available = False
        try:
            con = sqlite3.connect(db_path); con.executescript(SCHEMA); con.commit(); con.close()
            self.available = True
        except sqlite3.Error: self.available = False

    def log(self, event_type, source, object_type='', object_ref='', result='',
            severity='info', details=None, request_id=None, user_action=None) -> bool:
        ts = datetime.now(timezone.utc).isoformat()
        if self.available:
            try:
                con = sqlite3.connect(self.db_path)
                con.execute("INSERT INTO event_log (timestamp,event_type,source,object_type,"
                            "object_ref,result,severity,details,request_id,user_action) "
                            "VALUES (?,?,?,?,?,?,?,?,?,?)",
                            (ts, event_type, source, object_type, object_ref, result, severity,
                             json.dumps(details or {}, ensure_ascii=False), request_id, user_action))
                con.commit(); con.close(); return True
            except sqlite3.Error: self.available = False
        try:
            with open(self.fallback_path, 'a', encoding='utf-8') as f:
                f.write(json.dumps({'timestamp': ts, 'event_type': event_type, 'source': source,
                                    'object_ref': object_ref, 'result': result,
                                    'severity': severity}, ensure_ascii=False) + '\n')
            return True
        except OSError: return False    # оба журнала недоступны (п. 3.16)

    def query(self, limit: int = 200):
        if not self.available: return []
        try:
            con = sqlite3.connect(self.db_path); con.row_factory = sqlite3.Row
            rows = [dict(r) for r in con.execute(
                "SELECT * FROM event_log ORDER BY id DESC LIMIT ?", (limit,))]
            con.close(); return rows
        except sqlite3.Error: return []
'''

FILES['quarantine.py'] = r'''# -*- coding: utf-8 -*-
"""
quarantine.py — менеджер карантина (п. 3.12, 3.20.4). Защищённый каталог (0o700),
метаданные QuarantineEntry в SQLite; случайное имя копии без расширения и прав
исполнения; состояния prepared → isolated | source_retained; SHA-256 копии и
повторная проверка идентичности исходника перед удалением (изменённый объект не
удаляется); восстановление с проверкой хеша и обработкой занятого пути; удаление
окончательно; сверка незавершённых состояний и копий без метаданных при запуске.
"""
import hashlib, os, shutil, sqlite3, uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Tuple

SCHEMA = """
CREATE TABLE IF NOT EXISTS quarantine_entries (
    id INTEGER PRIMARY KEY AUTOINCREMENT, original_path TEXT NOT NULL,
    safe_name TEXT NOT NULL, size INTEGER NOT NULL, sha256 TEXT NOT NULL,
    reason TEXT, detection_kind TEXT, state TEXT NOT NULL, created TEXT NOT NULL);
"""

@dataclass
class QuarantineEntry:
    id: int; original_path: str; safe_name: str; size: int; sha256: str
    reason: str; detection_kind: str; state: str; created: str

class QuarantineManager:
    def __init__(self, qdir: str, db_path: str, logger=None):
        self.qdir = qdir; self.logger = logger
        os.makedirs(qdir, exist_ok=True); os.chmod(qdir, 0o700)
        self.db = db_path
        con = sqlite3.connect(db_path); con.executescript(SCHEMA); con.commit(); con.close()

    @staticmethod
    def _sha(path: str) -> str:
        h = hashlib.sha256()
        with open(path, 'rb') as f:
            for blk in iter(lambda: f.read(65536), b''): h.update(blk)
        return h.hexdigest()

    def _log(self, result, ref, severity='info', user_action=None):
        if self.logger:
            self.logger.log('quarantine', 'QuarantineManager', 'file', ref, result,
                            severity, user_action=user_action)

    def _rows(self, where='', args=()) -> List[QuarantineEntry]:
        con = sqlite3.connect(self.db); con.row_factory = sqlite3.Row
        rows = [dict(r) for r in con.execute(f"SELECT * FROM quarantine_entries {where} ORDER BY id", args)]
        con.close()
        return [QuarantineEntry(**r) for r in rows]

    def list_entries(self): return self._rows()

    def isolate(self, path: str, reason: str = '', kind: str = 'manual') -> Tuple[bool, object]:
        if not os.path.isfile(path): return False, 'объект не существует или недоступен'
        st = os.stat(path); size, sha = st.st_size, self._sha(path)
        safe = uuid.uuid4().hex; dest = os.path.join(self.qdir, safe)
        try:
            shutil.copyfile(path, dest); os.chmod(dest, 0o600)
        except OSError as e: return False, f'копия не создана: {e}'
        if self._sha(dest) != sha:
            os.remove(dest); self._log('ошибка КС копии', path, 'error')
            return False, 'несовпадение контрольной суммы копии — отмена'
        con = sqlite3.connect(self.db)
        cur = con.execute("INSERT INTO quarantine_entries (original_path,safe_name,size,"
                          "sha256,reason,detection_kind,state,created) VALUES (?,?,?,?,?,?,?,?)",
                          (path, safe, size, sha, reason, kind, 'prepared',
                           datetime.now(timezone.utc).isoformat()))
        eid = cur.lastrowid; con.commit(); con.close()
        self._log('prepared', path)
        changed = True
        try:
            st2 = os.stat(path); changed = st2.st_size != size or self._sha(path) != sha
        except OSError: changed = True
        if changed: state = 'source_retained'      # частичный результат, нужна сверка
        else:
            try: os.remove(path); state = 'isolated'
            except OSError: state = 'source_retained'
        con = sqlite3.connect(self.db)
        con.execute("UPDATE quarantine_entries SET state=? WHERE id=?", (state, eid))
        con.commit(); con.close()
        self._log(state, path, 'info' if state == 'isolated' else 'warning')
        return True, self._rows('WHERE id=?', (eid,))[0]

    def restore(self, entry_id: int, target_path: str, replace: bool = False) -> Tuple[bool, str]:
        es = self._rows('WHERE id=?', (entry_id,))
        if not es: return False, 'запись не найдена'
        e = es[0]; copy = os.path.join(self.qdir, e.safe_name)
        if not os.path.isfile(copy): return False, 'копия отсутствует'
        if self._sha(copy) != e.sha256:
            self._log('restore: ошибка КС', e.original_path, 'error')
            return False, 'контрольная сумма копии не совпадает'
        final = target_path
        if os.path.exists(final):
            if replace: os.remove(final)
            else:
                base, ext = os.path.splitext(final); n = 1
                while os.path.exists(final): final = f'{base}.{n}{ext}'; n += 1
        shutil.copyfile(copy, final)
        self._log('restored', final, 'info', user_action='restore')
        return True, final

    def delete(self, entry_id: int) -> Tuple[bool, str]:
        es = self._rows('WHERE id=?', (entry_id,))
        if not es: return False, 'запись не найдена'
        e = es[0]; copy = os.path.join(self.qdir, e.safe_name)
        if os.path.isfile(copy): os.remove(copy)
        con = sqlite3.connect(self.db)
        con.execute("DELETE FROM quarantine_entries WHERE id=?", (entry_id,))
        con.commit(); con.close()
        self._log('deleted', e.original_path, 'info', user_action='delete')
        return True, 'объект карантина удалён'

    def reconcile_on_start(self):
        """Самодиагностика запуска (п. 3.20.7): сверка состояний и копий (п. 3.12)."""
        for e in self._rows("WHERE state='prepared'"):
            copy = os.path.join(self.qdir, e.safe_name)
            if not os.path.isfile(copy):
                self._log('сверка: копия потеряна', e.original_path, 'error'); continue
            if not os.path.exists(e.original_path) and self._sha(copy) == e.sha256:
                con = sqlite3.connect(self.db)
                con.execute("UPDATE quarantine_entries SET state='isolated' WHERE id=?", (e.id,))
                con.commit(); con.close()
                self._log('сверка: prepared → isolated', e.original_path, 'warning')
            else:
                self._log('сверка: требуется участие пользователя', e.original_path, 'warning')
        known = {e.safe_name for e in self._rows()}
        for name in os.listdir(self.qdir):
            if name not in known: self._log(f'сверка: копия без метаданных: {name}', self.qdir, 'warning')
'''

FILES['pipeline.py'] = r'''# -*- coding: utf-8 -*-
"""
pipeline.py — эвристический маршрут общего конвейера (п. 3.5, 3.7).
HeuristicAdapter реализует extra_analyzer модуля fs_scanner: ручное сканирование и
проверка по событиям монитора используют один конвейер (п. 3.3).
"""
from dataclasses import dataclass, field
from typing import List
from detection import Detection
from features import extract_features

@dataclass
class Outcome:
    detected: bool
    reasons: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

class HeuristicAdapter:
    def __init__(self, ruleset, responder):
        self.ruleset = ruleset; self.responder = responder
    def outcome(self, path: str) -> Outcome:
        fs = extract_features(path)
        if fs.fatal: return Outcome(False, [], fs.errors)
        hr = self.ruleset.evaluate(fs)
        if hr.detected:
            self.responder.raise_detection(Detection('heuristic', path,
                '; '.join(f.description for f in hr.fired) or 'превышен порог набора',
                {'score': hr.score, 'threshold': hr.threshold,
                 'rules': [f.id for f in hr.fired],
                 'critical': any(f.critical for f in hr.fired),
                 'set_version': hr.version, 'file_type': fs.file_type}))
        reasons = [f'правило {f.id} (w={f.weight})' for f in hr.fired]
        if reasons: reasons.append(f'S={hr.score} / T={hr.threshold}')
        return Outcome(hr.detected, reasons, hr.errors)
'''

FILES['demo_data.py'] = r'''# -*- coding: utf-8 -*-
"""
demo_data.py — демонстрационные объекты и наборы (п. 3.14): тестовые тела файлов
(включая совпадение шаблона на границе блоков), signatures.db, rules.json,
scenarios.json, network_rules.json и генератор demo.pcap (формат libpcap).
Наборы версионируются отдельно от программы.
"""
import hashlib, json, os, socket, struct

BLOCK = 64 * 1024
VIRUS_BODY = b'EICAR-LAB-TEST-FILE-' + bytes(range(256)) * 4
BOUNDARY_BODY = b'\x00' * (BLOCK - 2) + b'\xDE\x41\xAD\x42' + b'\x00' * 64   # граница блоков
CLEAN_TXT = b'hello blackhole\n'

def _mz() -> bytes:
    dos = bytearray(0x80); dos[0:4] = b'MZ\x90\x00'
    struct.pack_into('<I', dos, 0x3C, 0x80); return bytes(dos)

APP_EXE = _mz() + b'PAD' * 100

def build_fake_pe(body: bytes, section_name: bytes, chars: int) -> bytes:
    hdr = b'PE\x00\x00' + struct.pack('<HHIIIHH', 0x14C, 1, 0, 0, 0, 0, 0x0102)
    off = 0x80 + len(hdr) + 40
    sec = struct.pack('<8sIIIIIIHHI', section_name, 0x1000, 0x1000, len(body), off,
                      0, 0, 0, 0, chars)
    return _mz() + hdr + sec + body

PACKED_PDF = build_fake_pe(os.urandom(4096), b'.upx0\x00\x00\x00', 0xE0000000)
INJECTOR_EXE = build_fake_pe((b'loader: CreateRemoteThread + WriteProcessMemory + '
    b'VirtualAllocEx; fallback URLDownloadToFile + WinExec; cmd.exe /c whoami; ') * 4,
    b'.text\x00\x00\x00', 0x60000020)
_br = bytearray(0x80); _br[0:2] = b'MZ'; struct.pack_into('<I', _br, 0x3C, 0x00FFFFF0)
BROKEN_EXE = bytes(_br)

def build_signatures():
    from signature_db import Signature
    return [
        Signature('SIG-HASH-001', 'Тестовый вирус (SHA-256)', 'HASH', 'SHA-256',
                  hashlib.sha256(VIRUS_BODY).digest(), None, None, 0, 2 ** 62, 1, True),
        Signature('SIG-PAT-001', 'Маркер DE?AD? (маска, поиск)', 'PATTERN', None,
                  b'\xDE\x00\xAD\x00', bytes([1, 0, 1, 0]), None, BLOCK, 2 ** 62, 1, True),
        Signature('SIG-PAT-002', 'Заголовок MZ (маска, offset 0)', 'PATTERN', None,
                  b'\x4d\x5a\x90\x00', bytes([1, 1, 0, 1]), 0, 64, 2 ** 62, 1, True)]

RULES_DOC = {'version': 1, 'threshold': 1.0, 'rules': [
    {'id': 'HEUR-PACK-1', 'applies_to': ['pe'], 'severity': 'high', 'weight': 0.6,
     'critical': False, 'enabled': True, 'version': 1,
     'description': 'Упаковка: высокая энтропия и нетипичные секции',
     'condition': {'all': [{'feature': 'high_entropy'},
                           {'any': [{'feature': 'pe_suspicious_section'},
                                    {'feature': 'pe_rw_section'}]}]}},
    {'id': 'HEUR-EXT-1', 'applies_to': ['any'], 'severity': 'medium', 'weight': 0.4,
     'critical': False, 'enabled': True, 'version': 1,
     'description': 'Несоответствие расширения и формата',
     'condition': {'feature': 'ext_format_mismatch'}},
    {'id': 'HEUR-INJ-1', 'applies_to': ['any'], 'severity': 'critical', 'weight': 1.0,
     'critical': True, 'enabled': True, 'version': 1,
     'description': 'Триада инъекции кода (критическое правило)',
     'condition': {'feature': 'imports_combo'}},
    {'id': 'HEUR-STR-1', 'applies_to': ['any'], 'severity': 'medium', 'weight': 0.5,
     'critical': False, 'enabled': True, 'version': 1,
     'description': 'Набор опасных API/команд',
     'condition': {'feature': 'suspicious_strings_count', 'op': 'gt', 'value': 2}},
    {'id': 'HEUR-HDR-1', 'applies_to': ['pe', 'elf'], 'severity': 'low', 'weight': 0.5,
     'critical': False, 'enabled': True, 'version': 1,
     'description': 'Аномальный заголовок исполняемого файла',
     'condition': {'feature': 'anomalous_header'}}]}

SCENARIOS_DOC = {'version': 1, 'scenarios': [{
    'id': 'BEH-PERSIST-1', 'enabled': True, 'version': 1, 'severity': 'high',
    'description': 'Автозагрузка → сетевое соединение → запуск интерпретатора',
    'steps': [{'action': 'file_write', 'target_glob': '*startup*'},
              {'action': 'net_connect', 'max_interval': 60},
              {'action': 'exec_child', 'target_glob': 'powershell*', 'max_interval': 60}]}]}

NETWORK_RULES_DOC = {'version': 1, 'suppress_window': 30.0, 'flow_timeout': 60.0,
    'flows_max': 500, 'rules': [
    {'id': 'NET-C2-PORT', 'kind': 'packet', 'severity': 'high', 'enabled': True, 'version': 1,
     'description': 'Обращение к известному порту C2',
     'condition': {'all': [{'field': 'dst_port', 'op': 'eq', 'value': 4444},
                           {'field': 'proto', 'op': 'eq', 'value': 'tcp'}]}},
    {'id': 'NET-BEACON', 'kind': 'flow', 'severity': 'high', 'enabled': True, 'version': 1,
     'description': 'Маяк: число пакетов потока выше порога',
     'condition': {'all': [{'field': 'packets', 'op': 'ge', 'value': 5}]}},
    {'id': 'NET-DNS-MAL', 'kind': 'packet', 'severity': 'critical', 'enabled': True, 'version': 1,
     'description': 'DNS-запрос к вредоносному домену',
     'condition': {'all': [{'field': 'dns_name', 'op': 'contains', 'value': 'evil-domain'}]}},
    {'id': 'NET-SCAN', 'kind': 'source', 'severity': 'medium', 'enabled': True, 'version': 1,
     'description': 'Сканирование портов с одного источника',
     'condition': {'all': [{'field': 'distinct_dst_ports', 'op': 'ge', 'value': 6}]}}]}

def ensure_datasets(data_dir: str, force: bool = False) -> dict:
    from signature_db import build_signature_db
    os.makedirs(data_dir, exist_ok=True)
    p = {'db': os.path.join(data_dir, 'signatures.db'),
         'rules': os.path.join(data_dir, 'rules.json'),
         'scenarios': os.path.join(data_dir, 'scenarios.json'),
         'net': os.path.join(data_dir, 'network_rules.json')}
    if force or not os.path.isfile(p['db']): build_signature_db(p['db'], build_signatures(), 1)
    for key, doc in (('rules', RULES_DOC), ('scenarios', SCENARIOS_DOC), ('net', NETWORK_RULES_DOC)):
        if force or not os.path.isfile(p[key]):
            with open(p[key], 'w', encoding='utf-8') as f: json.dump(doc, f, ensure_ascii=False)
    return p

def write_demo_files(directory: str):
    """Тестовые объекты + служебный каталог + ссылка-цикл (п. 3.5, 3.8)."""
    os.makedirs(os.path.join(directory, 'sub'), exist_ok=True)
    os.makedirs(os.path.join(directory, '_service'), exist_ok=True)
    items = {'virus.bin': VIRUS_BODY, 'boundary.bin': BOUNDARY_BODY, 'app.exe': APP_EXE,
             'clean.txt': CLEAN_TXT, os.path.join('sub', 'notes.md'): CLEAN_TXT,
             'report.pdf': PACKED_PDF, 'update.exe': INJECTOR_EXE, 'broken.exe': BROKEN_EXE,
             os.path.join('_service', 'state.dat'): b'internal service data'}
    for rel, data in items.items():
        with open(os.path.join(directory, rel), 'wb') as f: f.write(data)
    try:
        link = os.path.join(directory, 'sub', 'loop_link')
        if not os.path.islink(link): os.symlink(directory, link)
    except OSError: pass
    return sorted(items.keys())

# ------------------------------------------------------------- генератор demo.pcap
def _eth(payload, etype=0x0800): return b'\x00' * 12 + struct.pack('!H', etype) + payload
def _ipv4(proto, src, dst, payload, frag_off=0):
    return struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20 + len(payload), 0x1234,
                       frag_off & 0x1FFF, 64, proto, 0,
                       socket.inet_pton(socket.AF_INET, src),
                       socket.inet_pton(socket.AF_INET, dst)) + payload
def _ipv6(proto, src, dst, payload):
    return struct.pack('!IHBB16s16s', 0x60000000, len(payload), proto, 64,
                       socket.inet_pton(socket.AF_INET6, src),
                       socket.inet_pton(socket.AF_INET6, dst)) + payload
def _tcp(sp, dp, flags=0x18): return struct.pack('!HHIIBBHHH', sp, dp, 1, 0, 0x50, flags, 8192, 0, 0)
def _udp(sp, dp, payload): return struct.pack('!HHHH', sp, dp, 8 + len(payload), 0) + payload
def _dns_q(name):
    q = b''
    for lab in name.split('.'):
        b = lab.encode('ascii'); q += bytes([len(b)]) + b
    return struct.pack('!HHHHHH', 0x1234, 0x0100, 1, 0, 0, 0) + q + b'\x00' + struct.pack('!HH', 1, 1)

def build_demo_pcap(path: str) -> int:
    """C2-маяк, вредоносный DNS, сканирование портов, фрагмент, IPv6, чистый поток."""
    recs, ts = [], 1700000000.0
    def add(frame):
        nonlocal ts; recs.append((ts, frame)); ts += 1.0
    for i in range(6): add(_eth(_ipv4(6, '192.168.1.20', '203.0.113.66', _tcp(50000 + i, 4444))))
    add(_eth(_ipv4(17, '192.168.1.20', '8.8.8.8', _udp(5353, 53, _dns_q('c2.evil-domain.test')))))
    for port in (21, 22, 23, 25, 80, 443, 3389):
        add(_eth(_ipv4(6, '198.51.100.7', '192.168.1.10', _tcp(40000, port, 0x02))))
    add(_eth(_ipv4(6, '198.51.100.7', '192.168.1.10', b'\x00' * 8, frag_off=1)))
    add(_eth(_ipv6(6, '2001:db8::1', '2001:db8::2', _tcp(1234, 80)), etype=0x86dd))
    add(_eth(_ipv4(6, '192.168.1.20', '93.184.216.34', _tcp(53000, 443))))
    add(_eth(_ipv4(6, '93.184.216.34', '192.168.1.20', _tcp(443, 53000))))
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for t, frame in recs:
            f.write(struct.pack('<IIII', int(t), int((t - int(t)) * 1e6), len(frame), len(frame)))
            f.write(frame)
    return len(recs)
'''

FILES['selftest.py'] = r'''# -*- coding: utf-8 -*-
"""
selftest.py — функциональное тестирование и оценка эффективности (ЛАБ. 6, тема 4.1):
12 изолированных тестов всех подсистем + метрики на тестовом корпусе
(полнота TP/(TP+FN), ложные срабатывания FP/(FP+TN)).
"""
import hashlib, os, shutil, tempfile, time
from dataclasses import dataclass, field
from typing import Callable, Dict, List
import demo_data
from behavior_engine import BehaviorEngine, load_scenarios
from detection import ResponseManager
from event_log import EventLogger
from features import extract_features
from file_monitor import PollingFileMonitor
from fs_scanner import AnalysisPipeline, FileScanRequest
from heuristic_engine import RuleSet
from net_capture import PcapFileCapture, parse_packet
from net_engine import NetworkEngine, NetRuleSet
from pipeline import HeuristicAdapter
from process_monitor import make_event
from quarantine import QuarantineManager
from signature_db import SignatureDBError, SignatureStore
from signature_engine import SignatureEngine

@dataclass
class TestResult:
    name: str; passed: bool; comment: str

@dataclass
class TestReport:
    results: List[TestResult] = field(default_factory=list)
    metrics: Dict = field(default_factory=dict)
    @property
    def passed_count(self): return sum(1 for r in self.results if r.passed)

class TestRunner:
    def __init__(self, progress: Callable[[str, bool, str], None] = None):
        self.progress = progress or (lambda n, ok, c: None); self.metrics = {}

    def run(self) -> TestReport:
        work = tempfile.mkdtemp(prefix='bh_selftest_'); rep = TestReport()
        def check(name, fn):
            try: ok, comment = fn()
            except Exception as e: ok, comment = False, f'исключение: {type(e).__name__}: {e}'
            rep.results.append(TestResult(name, ok, comment)); self.progress(name, ok, comment)
        try:
            paths = demo_data.ensure_datasets(os.path.join(work, 'ds'), force=True)
            store = SignatureStore(paths['db']); engine = SignatureEngine()
            ruleset = RuleSet.load(paths['rules']); scenarios = load_scenarios(paths['scenarios'])
            responder = ResponseManager(verbose=False)
            pipeline = AnalysisPipeline(store, engine,
                                        extra_analyzer=HeuristicAdapter(ruleset, responder).outcome)
            corpus = os.path.join(work, 'corpus'); os.makedirs(corpus)
            bodies = {'virus.bin': demo_data.VIRUS_BODY, 'boundary.bin': demo_data.BOUNDARY_BODY,
                      'app.exe': demo_data.APP_EXE, 'clean.txt': demo_data.CLEAN_TXT,
                      'report.pdf': demo_data.PACKED_PDF, 'update.exe': demo_data.INJECTOR_EXE,
                      'broken.exe': demo_data.BROKEN_EXE}
            files = {}
            for n, b in bodies.items():
                files[n] = os.path.join(corpus, n)
                with open(files[n], 'wb') as f: f.write(b)

            def t_hash():
                r = engine.scan(files['virus.bin'], store.snapshot)
                return (r.found and r.matches[0].sig_id == 'SIG-HASH-001'), 'SIG-HASH-001' if r.found else 'нет'
            def t_boundary():
                r = engine.scan(files['boundary.bin'], store.snapshot)
                return (r.found and r.matches[0].sig_id == 'SIG-PAT-001'), 'на границе блоков' if r.found else 'нет'
            def t_db():
                bad = os.path.join(work, 'bad.db'); shutil.copyfile(paths['db'], bad)
                with open(bad, 'r+b') as f: f.write(b'X')
                probe = SignatureStore(paths['db'])
                try:
                    probe.activate(bad); return False, 'повреждённая база активирована'
                except SignatureDBError: return True, 'повреждённая база отклонена'
            def t_pack():
                hr = ruleset.evaluate(extract_features(files['report.pdf']))
                return hr.detected and hr.score >= hr.threshold, f'S={hr.score} T={hr.threshold}'
            def t_crit():
                hr = ruleset.evaluate(extract_features(files['update.exe']))
                return hr.detected and any(f.critical for f in hr.fired), str([f.id for f in hr.fired])
            def t_part():
                fs = extract_features(files['broken.exe']); return bool(fs.errors), str(fs.errors)
            def t_beh():
                beh = BehaviorEngine(scenarios)
                chain = [make_event(4242, 1000.0, 1200, 'update.exe', 'file_write', r'C:\Startup\u.lnk'),
                         make_event(4242, 1000.0, 1200, 'update.exe', 'net_connect', '203.0.113.9:443'),
                         make_event(4242, 1000.0, 1200, 'update.exe', 'exec_child', 'powershell.exe')]
                d1 = [d for ev in chain for d in beh.handle_event(ev)]
                d2 = [d for ev in chain for d in beh.handle_event(ev)]
                return (len(d1) == 1 and not d2 and beh.suppressed_count >= 1), \
                    f'первично={len(d1)} повтор={len(d2)} подавлено={beh.suppressed_count}'
            def t_mon():
                mdir = os.path.join(work, 'mon'); os.makedirs(mdir); events = []
                mon = PollingFileMonitor(mdir, callback=events.append, poll_interval=0.2); mon.start()
                time.sleep(0.5)
                with open(os.path.join(mdir, 'f.txt'), 'wb') as f: f.write(b'x')
                dl = time.time() + 3.0
                while time.time() < dl and not events: time.sleep(0.1)
                mon.stop(); return bool(events), f'событий={len(events)}'
            def t_net():
                pcap = os.path.join(work, 'd.pcap'); n = demo_data.build_demo_pcap(pcap)
                ne = NetworkEngine(NetRuleSet.load(paths['net'])); parsed, d1 = [], []
                def cb(data, ts):
                    p = parse_packet(data, ts); parsed.append(p); d1 += ne.handle_packet(p)
                cap = PcapFileCapture(pcap, cb); cap.start()
                dl = time.time() + 5.0
                while cap._thread.is_alive() and time.time() < dl: time.sleep(0.05)
                cap.stop()
                ids = {d.details['rule'] for d in d1}
                d2 = [d for p in parsed for d in ne.handle_packet(p)]
                ok = (ne.packets >= n and ne.fragments >= 1 and not d2 and ne.suppressed > 0
                      and {'NET-C2-PORT', 'NET-BEACON', 'NET-DNS-MAL', 'NET-SCAN'} <= ids)
                return ok, f'пакетов={ne.packets} фрагм={ne.fragments} правил={sorted(ids)} подавлено={ne.suppressed}'
            def t_quar():
                db = os.path.join(work, 'q.db'); lg = EventLogger(db)
                qm = QuarantineManager(os.path.join(work, 'q'), db, lg)
                src = os.path.join(work, 't.bin')
                with open(src, 'wb') as f: f.write(b'payload')
                h0 = hashlib.sha256(b'payload').hexdigest()
                ok, e = qm.isolate(src, 'тест')
                if not ok: return False, str(e)
                ok2, p2 = qm.restore(e.id, os.path.join(work, 'r.bin'))
                ok3 = os.path.isfile(p2) and qm._sha(p2) == h0
                ok4, _ = qm.delete(e.id); gone = not qm.list_entries()
                return (e.state == 'isolated' and not os.path.exists(src) and ok2 and ok3 and ok4 and gone), \
                    f'state={e.state} restore={ok2} delete={ok4}'
            def t_log():
                lg = EventLogger(os.path.join(work, 'l.db'))
                lg.log('test', 'SelfTest', 'file', 'x', 'ok', 'info', {'k': 1})
                rows = lg.query(10); return bool(rows) and rows[0]['event_type'] == 'test', f'записей={len(rows)}'
            def t_eff():
                mal = ['virus.bin', 'boundary.bin', 'app.exe', 'report.pdf', 'update.exe']
                TP = FN = FP = TN = 0
                for n in mal + ['clean.txt']:
                    r = pipeline.analyze(FileScanRequest(files[n], 'test')); exp = n in mal
                    if r.detected and exp: TP += 1
                    elif r.detected: FP += 1
                    elif exp: FN += 1
                    else: TN += 1
                rate = TP / (TP + FN) if TP + FN else 0.0; fpr = FP / (FP + TN) if FP + TN else 0.0
                self.metrics = {'TP': TP, 'FN': FN, 'FP': FP, 'TN': TN,
                                'detection_rate': rate, 'false_positive_rate': fpr}
                return rate == 1.0 and fpr == 0.0, f'TP={TP} FN={FN} FP={FP} TN={TN} полнота={rate:.0%}'
            check('Сигнатуры: HASH SHA-256', t_hash)
            check('Сигнатуры: PATTERN на границе блоков', t_boundary)
            check('Сигнатуры: отказ активации повреждённой БД', t_db)
            check('Эвристика: порог набора (S >= T)', t_pack)
            check('Эвристика: критическое правило', t_crit)
            check('Эвристика: частичный результат', t_part)
            check('Поведение: сценарий и подавление', t_beh)
            check('Монитор файлов: событие создания', t_mon)
            check('Сеть: pcap, правила, фрагменты, подавление', t_net)
            check('Карантин: isolated → restore → delete', t_quar)
            check('Журнал: запись и выборка SQLite', t_log)
            check('Эффективность: полнота и ложные срабатывания', t_eff)
        finally:
            shutil.rmtree(work, ignore_errors=True)
        rep.metrics = self.metrics
        return rep
'''

FILES['service_core.py'] = r'''# -*- coding: utf-8 -*-
"""
service_core.py — привилегированная «служба» единого приложения (п. 3.2–3.4, 3.15):
задания, мониторы, анализаторы, реагирование, журнал, карантин, сеть, тесты.
GUI обращается только через очередь сообщений (лабораторный аналог LocalChannel).
"""
import os, queue, threading, time
from typing import Optional
import demo_data
from behavior_engine import BehaviorEngine, load_scenarios
from detection import ResponseManager
from event_log import EventLogger
from file_monitor import PollingFileMonitor
from fs_scanner import AnalysisPipeline, FileScanRequest, ManualScanController
from heuristic_engine import RuleSet
from net_capture import PcapFileCapture, create_live_capture, parse_packet
from net_engine import NetworkEngine, NetRuleSet
from pipeline import HeuristicAdapter
from process_monitor import create_process_monitor, make_event
from quarantine import QuarantineManager
from selftest import TestRunner
from signature_db import SignatureStore
from signature_engine import SignatureEngine

class GuiResponseManager(ResponseManager):
    """Реагирование (п. 3.11): журнал SQLite + событие GUI; анализ не блокируется."""
    def __init__(self, sink, logger=None):
        super().__init__(verbose=False); self.sink = sink; self.logger = logger
    def raise_detection(self, d):
        super().raise_detection(d)
        if self.logger:
            self.logger.log('detection', d.kind, 'detection', d.object_ref, d.reason,
                            'warning', details=d.details)
        self.sink(d)

class ServiceCore:
    def __init__(self, ui: queue.Queue, data_dir: str):
        self.ui = ui; self.data_dir = data_dir
        paths = demo_data.ensure_datasets(data_dir)
        self.main_db = os.path.join(data_dir, 'resheto.db')
        self.logger = EventLogger(self.main_db)
        self.responder = GuiResponseManager(self._on_detection, self.logger)
        self.store = SignatureStore(paths['db']); self.engine = SignatureEngine()
        self.ruleset = RuleSet.load(paths['rules'])
        self.scenarios = load_scenarios(paths['scenarios'])
        self.behavior = BehaviorEngine(self.scenarios, window_w=300.0)
        self.fs_pipeline = AnalysisPipeline(self.store, self.engine,
            extra_analyzer=HeuristicAdapter(self.ruleset, self.responder).outcome)
        self.controller = ManualScanController(self.fs_pipeline, workers=2)
        self.quarantine = QuarantineManager(os.path.join(data_dir, 'quarantine'),
                                            self.main_db, self.logger)
        self.quarantine.reconcile_on_start()          # самодиагностика (п. 3.20.7)
        self.net_ruleset = NetRuleSet.load(paths['net'])
        self.net_engine = NetworkEngine(self.net_ruleset, responder=self.responder)
        self.net_capture = None; self.monitor = None; self.proc_monitor = None
        self._scan_cancel = None; self._chain = None
        self.default_watch = os.path.join(data_dir, 'watch')
        os.makedirs(self.default_watch, exist_ok=True)
        self.logger.log('startup', 'ServiceCore', 'component', 'service', 'start', 'info')
        self.log(f'служба запущена: БД v{self.store.snapshot.version}, '
                 f'правила v{self.ruleset.version}, журнал='
                 f'{"SQLite" if self.logger.available else "РЕЗЕРВ"}')

    def emit(self, tag, *args): self.ui.put((tag,) + args)
    def log(self, msg):
        self.emit('log', msg)
        self.logger.log('state', 'ServiceCore', 'component', 'service', msg, 'info')
    def _on_detection(self, d):
        self.emit('detection', d)
        if d.kind == 'network': self.emit('net_event', f'{d.object_ref}: {d.reason}')

    # --- ручное сканирование (п. 3.20.1)
    def start_scan(self, path, recursive):
        self._scan_cancel = threading.Event(); self.emit('scan_begin')
        threading.Thread(target=self._run_scan, args=(path, recursive), daemon=True).start()
    def _run_scan(self, path, recursive):
        rep = self.controller.scan(path, recursive=recursive,
            progress=lambda d, t: self.emit('progress', d, t), cancel=self._scan_cancel)
        self.emit('scan_done', rep)
    def cancel_scan(self):
        if self._scan_cancel is not None: self._scan_cancel.set()

    # --- контроль файлов (п. 3.8, 3.20.3)
    def start_watch(self, root):
        self.stop_watch()
        self.monitor = PollingFileMonitor(root, callback=self._on_file_event,
            error_callback=self._on_file_error, exclude=[os.path.join(root, '_service')],
            poll_interval=0.3)
        self.monitor.start(); self.log(f'монитор файлов запущен: {root}')
    def stop_watch(self):
        if self.monitor is not None:
            self.monitor.stop()
            self.log(f'монитор остановлен: переполнений={self.monitor.overflow}, '
                     f'попыток исчерпано={self.monitor.retry_exhausted}')
            self.monitor = None
    def _on_file_event(self, ev):
        self.emit('file_event', ev)
        if ev.operation in ('create', 'modify'):
            try: self.emit('monitor_result', self.fs_pipeline.analyze(FileScanRequest(ev.path, 'monitor')))
            except Exception as e: self.log(f'ошибка анализа по событию: {e}')
    def _on_file_error(self, ev):
        self.log(f'{ev.path}: not_checked (файл не открыт после 3 попыток)')

    # --- поведение процессов (п. 3.9)
    def _feed_chain(self):
        if self._chain is None:
            self._chain = [make_event(4242, 1000.0, 1200, 'update.exe', 'file_write',
                                      r'C:\Users\lab\...\Startup\upd.lnk'),
                           make_event(4242, 1000.0, 1200, 'update.exe', 'net_connect', '203.0.113.9:443'),
                           make_event(4242, 1000.0, 1200, 'update.exe', 'exec_child', 'powershell.exe')]
        for ev in self._chain:
            self.emit('behavior_event', ev)
            for d in self.behavior.handle_event(ev): self.responder.raise_detection(d)
        self.emit('behavior_stats', self.behavior.suppressed_count, self.behavior.completeness_loss)
    simulate_chain = repeat_chain = _feed_chain
    def start_proc_monitor(self):
        if self.proc_monitor is not None: return
        pm = create_process_monitor(self._on_proc_event)
        if pm is None: self.log('адаптер процессов недоступен на этой ОС: используйте имитатор'); return
        pm.start(); self.proc_monitor = pm; self.log('адаптер процессов запущен (procfs)')
    def stop_proc_monitor(self):
        if self.proc_monitor is not None:
            self.proc_monitor.stop(); self.proc_monitor = None; self.log('адаптер процессов остановлен')
    def _on_proc_event(self, ev):
        self.emit('proc_event', ev)
        for d in self.behavior.handle_event(ev): self.responder.raise_detection(d)

    # --- сеть (п. 3.10)
    def _on_raw_frame(self, data, ts):
        pkt = parse_packet(data, ts)
        if pkt is not None: self.net_engine.handle_packet(pkt)
    def start_net_file(self, path):
        self.stop_net(); cap = PcapFileCapture(path, self._on_raw_frame); cap.start()
        self.net_capture = cap; self.log(f'сетевой захват (файл): {path}')
    def start_net_live(self):
        self.stop_net(); cap = create_live_capture(self._on_raw_frame)
        if cap is None: self.log('живой захват не поддерживается платформой'); return
        cap.start(); self.net_capture = cap; time.sleep(0.3)
        if cap.state == 'unavailable': self.log(f'живой захват не запущен: {cap.state_reason}')
        else: self.log('живой захват запущен')
    def stop_net(self):
        if self.net_capture is not None:
            self.net_capture.stop(); self.log(f'захват остановлен; {self.net_engine.stats_line()}')
            self.net_capture = None
    def net_stats_line(self):
        st = self.net_capture.state if self.net_capture else 'выкл'
        return f'захват={st} | {self.net_engine.stats_line()}'

    # --- карантин (п. 3.12)
    def q_list(self): return self.quarantine.list_entries()
    def q_isolate(self, path, reason):
        ok, res = self.quarantine.isolate(path, reason, kind='gui'); self.emit('quarantine_changed')
        if not ok: self.log(f'ошибка карантина: {res}')
        return ok, res
    def q_restore(self, eid, target, replace):
        ok, res = self.quarantine.restore(eid, target, replace); self.emit('quarantine_changed')
        if not ok: self.log(f'ошибка восстановления: {res}')
        return ok, res
    def q_delete(self, eid):
        ok, res = self.quarantine.delete(eid); self.emit('quarantine_changed'); return ok, res

    # --- тестирование (ЛАБ. 6)
    def run_selftest(self):
        self.emit('test_begin'); threading.Thread(target=self._run_selftest, daemon=True).start()
    def _run_selftest(self):
        rep = TestRunner(progress=lambda n, ok, c: self.emit('test_progress', n, ok, c)).run()
        self.emit('test_done', rep)
        self.logger.log('test', 'SelfTest', 'component', 'suite',
                        f'{rep.passed_count}/{len(rep.results)}', 'info', details=rep.metrics)

    def reload_datasets(self):
        paths = demo_data.ensure_datasets(self.data_dir, force=True)
        self.store.refresh(); self.ruleset = RuleSet.load(paths['rules'])
        self.scenarios = load_scenarios(paths['scenarios'])
        self.behavior = BehaviorEngine(self.scenarios, window_w=300.0)
        self.net_ruleset = NetRuleSet.load(paths['net'])
        self.net_engine = NetworkEngine(self.net_ruleset, responder=self.responder)
        self._chain = None; self.log('наборы пересозданы и активированы после проверки')

    def status_line(self):
        s = self.store.snapshot
        return (f'БД сигнатур: v{s.version} ({len(s.signatures)}) | правила: v{self.ruleset.version} | '
                f'монитор файлов: {"вкл" if self.monitor else "выкл"} | журнал: '
                f'{"SQLite" if self.logger.available else "РЕЗЕРВ"} | карантин: {len(self.q_list())}')

    def shutdown(self):
        if self._scan_cancel is not None: self._scan_cancel.set()
        self.stop_watch(); self.stop_proc_monitor(); self.stop_net()
        self.logger.log('shutdown', 'ServiceCore', 'component', 'service', 'stop', 'info')
'''

FILES['gui.py'] = r'''# -*- coding: utf-8 -*-
"""
gui.py — графический интерфейс единого приложения (tkinter, stdlib; п. 3.2–3.4, 3.11).
GUI читает очередь сообщений службы (аналог событий IPC); виджеты изменяются только
из главного потока. Вкладки: сканирование (ЛАБ.3), контроль файлов и поведение
(ЛАБ.4), сеть (ЛАБ.5), карантин и тестирование (ЛАБ.6), журнал SQLite.
"""
import os, queue, time, tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
import demo_data

def _ts(): return time.strftime('%H:%M:%S')

class App(tk.Tk):
    def __init__(self, service):
        super().__init__()
        self.service = service
        self.title('АС «Black Hole» — лабораторный стенд (ЛАБ. 3–6)')
        self.geometry('1080x700')
        self.protocol('WM_DELETE_WINDOW', self._on_close)
        self._dc = 0
        m = tk.Menu(self); fm = tk.Menu(m, tearoff=0)
        fm.add_command(label='Пересоздать наборы', command=service.reload_datasets)
        fm.add_separator(); fm.add_command(label='Выход', command=self._on_close)
        m.add_cascade(label='Файл', menu=fm)
        hm = tk.Menu(m, tearoff=0); hm.add_command(label='О программе', command=self._about)
        m.add_cascade(label='Справка', menu=hm); self.config(menu=m)
        nb = ttk.Notebook(self); nb.pack(fill='both', expand=True, padx=6, pady=6)
        self._tab_scan(nb); self._tab_mon(nb); self._tab_beh(nb)
        self._tab_net(nb); self._tab_q(nb); self._tab_test(nb); self._tab_log(nb)
        self.status_var = tk.StringVar(value=service.status_line())
        ttk.Label(self, textvariable=self.status_var, relief='sunken', anchor='w',
                  padding=(6, 2)).pack(side='bottom', fill='x')
        self.after(100, self._poll)

    # ---- вкладки
    def _tab_scan(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Сканирование (ЛАБ. 3) ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        ttk.Label(top, text='Путь:').pack(side='left')
        self.scan_var = tk.StringVar()
        ttk.Entry(top, textvariable=self.scan_var, width=50).pack(side='left', padx=4)
        ttk.Button(top, text='Файл...', command=lambda: self.scan_var.set(
            filedialog.askopenfilename() or self.scan_var.get())).pack(side='left')
        ttk.Button(top, text='Каталог...', command=lambda: self.scan_var.set(
            filedialog.askdirectory() or self.scan_var.get())).pack(side='left', padx=2)
        self.rec_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(top, text='рекурсивно', variable=self.rec_var).pack(side='left', padx=6)
        mid = ttk.Frame(fr); mid.pack(fill='x', padx=6)
        self.btn_scan = ttk.Button(mid, text='Сканировать', command=self._start_scan); self.btn_scan.pack(side='left')
        self.btn_cancel = ttk.Button(mid, text='Отмена', command=self.service.cancel_scan, state='disabled')
        self.btn_cancel.pack(side='left', padx=4)
        ttk.Button(mid, text='Тестовые файлы', command=self._demo_scan).pack(side='left', padx=8)
        self.prog = ttk.Progressbar(mid, length=200); self.prog.pack(side='left', padx=8)
        self.prog_lbl = ttk.Label(mid, text='0/0'); self.prog_lbl.pack(side='left')
        w = ttk.Frame(fr); w.pack(fill='both', expand=True, padx=6, pady=4)
        self.tree = ttk.Treeview(w, columns=('f', 'd', 'c', 'r', 'e'), show='headings', height=13)
        for c, t, wd in (('f', 'Файл', 300), ('d', 'Обнаружено', 80), ('c', 'Полнота', 100),
                         ('r', 'Основания', 260), ('e', 'Ошибки', 220)):
            self.tree.heading(c, text=t); self.tree.column(c, width=wd, anchor='w')
        sb = ttk.Scrollbar(w, orient='vertical', command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side='left', fill='both', expand=True); sb.pack(side='right', fill='y')

    def _tab_mon(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Контроль файлов (ЛАБ. 4) ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        self.watch_var = tk.StringVar(value=self.service.default_watch)
        ttk.Entry(top, textvariable=self.watch_var, width=44).pack(side='left')
        self.bms = ttk.Button(top, text='Наблюдение', command=self._mon_on); self.bms.pack(side='left', padx=6)
        self.bmx = ttk.Button(top, text='Стоп', command=self._mon_off, state='disabled'); self.bmx.pack(side='left')
        ttk.Button(top, text='Тестовые файлы', command=lambda: (
            os.makedirs(self.watch_var.get(), exist_ok=True),
            demo_data.write_demo_files(self.watch_var.get()),
            self.service.log('тестовые файлы записаны в наблюдаемый каталог'))).pack(side='left', padx=8)
        self.mon_list = tk.Listbox(fr, height=18); self.mon_list.pack(fill='both', expand=True, padx=6, pady=4)

    def _tab_beh(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Поведение (ЛАБ. 4) ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        ttk.Button(top, text='Цепочка сценария', command=self.service.simulate_chain).pack(side='left')
        ttk.Button(top, text='Повтор (подавление)', command=self.service.repeat_chain).pack(side='left', padx=4)
        ttk.Button(top, text='Процессы: старт', command=self.service.start_proc_monitor).pack(side='left', padx=12)
        ttk.Button(top, text='Процессы: стоп', command=self.service.stop_proc_monitor).pack(side='left')
        self.beh_var = tk.StringVar(value='подавленных повторов: 0; переполнений окна: 0')
        ttk.Label(fr, textvariable=self.beh_var).pack(anchor='w', padx=8)
        self.beh_list = tk.Listbox(fr, height=15); self.beh_list.pack(fill='both', expand=True, padx=6, pady=4)

    def _tab_net(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Сеть (ЛАБ. 5) ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        ttk.Button(top, text='Создать demo.pcap', command=lambda: self.service.log(
            f'pcap: пакетов={demo_data.build_demo_pcap(os.path.join(self.service.data_dir, "demo.pcap"))}')).pack(side='left')
        ttk.Button(top, text='Анализ pcap...', command=self._pcap).pack(side='left', padx=4)
        ttk.Button(top, text='Живой захват: старт', command=self.service.start_net_live).pack(side='left', padx=12)
        ttk.Button(top, text='Живой захват: стоп', command=self.service.stop_net).pack(side='left')
        self.net_var = tk.StringVar(value=self.service.net_stats_line())
        ttk.Label(fr, textvariable=self.net_var, wraplength=1000, justify='left').pack(anchor='w', padx=8)
        self.net_list = tk.Listbox(fr, height=13); self.net_list.pack(fill='both', expand=True, padx=6, pady=4)

    def _tab_q(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Карантин (ЛАБ. 6) ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        ttk.Button(top, text='Изолировать...', command=self._q_iso).pack(side='left')
        ttk.Button(top, text='Восстановить...', command=self._q_res).pack(side='left', padx=4)
        ttk.Button(top, text='Удалить', command=self._q_del).pack(side='left')
        ttk.Button(top, text='Обновить', command=self._q_ref).pack(side='left', padx=8)
        w = ttk.Frame(fr); w.pack(fill='both', expand=True, padx=6, pady=4)
        self.qtree = ttk.Treeview(w, columns=('i', 'p', 's', 'z', 'h'), show='headings', height=12)
        for c, t, wd in (('i', 'ID', 40), ('p', 'Исходный путь', 380), ('s', 'Состояние', 110),
                         ('z', 'Размер', 70), ('h', 'SHA-256', 140)):
            self.qtree.heading(c, text=t); self.qtree.column(c, width=wd, anchor='w')
        self.qtree.pack(side='left', fill='both', expand=True); self._q_ref()

    def _tab_test(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Тестирование (ЛАБ. 6) ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        self.btn_test = ttk.Button(top, text='Запустить тесты', command=self._run_tests)
        self.btn_test.pack(side='left')
        self.met_var = tk.StringVar(value='метрики появятся после прогона')
        ttk.Label(fr, textvariable=self.met_var, wraplength=1000, justify='left').pack(anchor='w', padx=8)
        self.test_txt = scrolledtext.ScrolledText(fr, height=17, state='disabled', wrap='word')
        self.test_txt.pack(fill='both', expand=True, padx=6, pady=4)

    def _tab_log(self, nb):
        fr = ttk.Frame(nb); nb.add(fr, text=' Журнал ')
        top = ttk.Frame(fr); top.pack(fill='x', padx=6, pady=4)
        ttk.Button(top, text='Очистить', command=lambda: (self.journal.config(state='normal'),
            self.journal.delete('1.0', 'end'), self.journal.config(state='disabled'))).pack(side='left')
        ttk.Button(top, text='Из SQLite', command=self._load_db).pack(side='left', padx=6)
        self.cnt_var = tk.StringVar(value='обнаружений: 0')
        ttk.Label(top, textvariable=self.cnt_var).pack(side='left', padx=12)
        self.journal = scrolledtext.ScrolledText(fr, height=19, state='disabled', wrap='none')
        self.journal.pack(fill='both', expand=True, padx=6, pady=4)

    # ---- команды
    def _start_scan(self):
        p = self.scan_var.get().strip()
        if not p or not os.path.exists(p):
            messagebox.showwarning('Путь', 'Укажите существующий объект'); return
        self.service.start_scan(p, self.rec_var.get())
    def _demo_scan(self):
        d = self.scan_var.get().strip()
        if not d or not os.path.isdir(d):
            d = filedialog.askdirectory()
            if not d: return
            self.scan_var.set(d)
        demo_data.write_demo_files(d); self.service.log(f'тестовые файлы созданы: {d}')
    def _mon_on(self):
        self.service.start_watch(self.watch_var.get().strip() or self.service.default_watch)
        self.bms.config(state='disabled'); self.bmx.config(state='normal')
    def _mon_off(self):
        self.service.stop_watch(); self.bms.config(state='normal'); self.bmx.config(state='disabled')
    def _pcap(self):
        p = filedialog.askopenfilename(filetypes=[('pcap', '*.pcap *.cap'), ('Все', '*.*')])
        if p: self.service.start_net_file(p)
    def _q_iso(self):
        p = filedialog.askopenfilename()
        if not p: return
        if not messagebox.askyesno('Карантин', f'Изолировать и удалить исходник?\n{p}'): return
        ok, res = self.service.q_isolate(p, 'изолирован из GUI')
        messagebox.showinfo('Карантин', f'{"состояние: " + res.state if ok else "ошибка: " + str(res)}')
    def _q_res(self):
        sel = self.qtree.selection()
        if not sel: return
        eid = int(self.qtree.item(sel[0])['values'][0])
        t = filedialog.asksaveasfilename(initialfile='restored.bin')
        if not t: return
        rep = os.path.exists(t) and messagebox.askyesno('Путь занят', 'Заменить существующий файл?')
        ok, res = self.service.q_restore(eid, t, rep)
        messagebox.showinfo('Карантин', str(res))
    def _q_del(self):
        sel = self.qtree.selection()
        if not sel: return
        if messagebox.askyesno('Карантин', 'Удаление окончательно. Продолжить?'):
            self.service.q_delete(int(self.qtree.item(sel[0])['values'][0]))
    def _q_ref(self):
        for i in self.qtree.get_children(): self.qtree.delete(i)
        for e in self.service.q_list():
            self.qtree.insert('', 'end', values=(e.id, e.original_path, e.state, e.size, e.sha256[:16] + '…'))
    def _run_tests(self):
        self.btn_test.config(state='disabled')
        self.test_txt.config(state='normal'); self.test_txt.delete('1.0', 'end')
        self.test_txt.config(state='disabled'); self.service.run_selftest()
    def _load_db(self):
        rows = self.service.logger.query(100)
        self.journal.config(state='normal')
        self.journal.insert('end', f'--- записей SQLite: {len(rows)} ---\n')
        for r in rows:
            self.journal.insert('end', f"[{r['timestamp']}] {r['event_type']} {r['source']} "
                                       f"{r['object_ref']} → {r['result']} ({r['severity']})\n")
        self.journal.see('end'); self.journal.config(state='disabled')
    def _about(self):
        messagebox.showinfo('О программе', 'АС «Black Hole», лабораторный стенд ЛАБ. 3–6:\n'
            'сигнатуры, эвристика, поведение, сеть, карантин, журнал SQLite, тесты.')

    # ---- опрос очереди службы (единственная точка изменения виджетов)
    def _poll(self):
        try:
            while True: self._dispatch(self.service.ui.get_nowait())
        except queue.Empty: pass
        self.status_var.set(self.service.status_line())
        self.net_var.set(self.service.net_stats_line())
        self.after(100, self._poll)

    def _dispatch(self, msg):
        t = msg[0]
        if t == 'log': self._j(msg[1])
        elif t == 'progress':
            self.prog['maximum'] = max(1, msg[2]); self.prog['value'] = msg[1]
            self.prog_lbl.config(text=f'{msg[1]}/{msg[2]}')
        elif t == 'scan_begin':
            self.btn_scan.config(state='disabled'); self.btn_cancel.config(state='normal')
            for i in self.tree.get_children(): self.tree.delete(i)
        elif t == 'scan_done':
            rep = msg[1]
            self.btn_scan.config(state='normal'); self.btn_cancel.config(state='disabled')
            for r in sorted(rep.results, key=lambda x: x.path):
                self.tree.insert('', 'end', values=(r.path, 'ДА' if r.detected else 'нет',
                    r.completeness, '; '.join(r.reasons) or '-', '; '.join(r.errors) or '-'))
            self._j(f'сканирование: {rep.completed}/{rep.total}, отмена={rep.cancelled}')
        elif t == 'detection':
            d = msg[1]; self._dc += 1; self.cnt_var.set(f'обнаружений: {self._dc}')
            self._j(f'ОБНАРУЖЕНИЕ [{d.kind}] {d.object_ref}: {d.reason} | '
                    + ', '.join(f'{k}={v}' for k, v in d.details.items()))
        elif t == 'file_event': self._l(self.mon_list, f'событие: {msg[1].operation} {os.path.basename(msg[1].path)}')
        elif t == 'monitor_result':
            r = msg[1]; self._l(self.mon_list, f'анализ: {os.path.basename(r.path)} дет={r.detected} полнота={r.completeness}')
        elif t == 'behavior_event':
            ev = msg[1]; self._l(self.beh_list, f'pid={ev.pid} {ev.image} {ev.action} {ev.target or "-"}')
        elif t == 'proc_event':
            ev = msg[1]; self._l(self.beh_list, f'procfs pid={ev.pid} {ev.image} {ev.action}')
        elif t == 'behavior_stats':
            self.beh_var.set(f'подавленных повторов: {msg[1]}; переполнений окна: {msg[2]}')
        elif t == 'net_event': self._l(self.net_list, f'ОБНАРУЖЕНИЕ: {msg[1]}')
        elif t == 'quarantine_changed': self._q_ref()
        elif t == 'test_begin': self._t('=== прогон тестов начат ===')
        elif t == 'test_progress': self._t(f'{"[ПРОЙДЕНО]" if msg[2] else "[ОТКАЗ]"} {msg[1]}: {msg[3]}')
        elif t == 'test_done':
            rep = msg[1]; m = rep.metrics
            self._t(f'=== итог: {rep.passed_count}/{len(rep.results)} ===')
            self.met_var.set(f"Эффективность: TP={m.get('TP')}, FN={m.get('FN')}, FP={m.get('FP')}, "
                             f"TN={m.get('TN')}; полнота={m.get('detection_rate', 0):.0%}; "
                             f"ложные={m.get('false_positive_rate', 0):.0%}")
            self.btn_test.config(state='normal')

    def _j(self, line):
        self.journal.config(state='normal'); self.journal.insert('end', f'[{_ts()}] {line}\n')
        self.journal.see('end'); self.journal.config(state='disabled')
    def _t(self, line):
        self.test_txt.config(state='normal'); self.test_txt.insert('end', f'[{_ts()}] {line}\n')
        self.test_txt.see('end'); self.test_txt.config(state='disabled')
    @staticmethod
    def _l(lb, line):
        lb.insert('end', f'[{_ts()}] {line}'); lb.see('end')
        while lb.size() > 500: lb.delete(0)
    def _on_close(self):
        self.service.shutdown(); self.destroy()
'''

FILES['main.py'] = r'''# -*- coding: utf-8 -*-
"""
main.py — точка входа единого приложения АС «Black Hole» (ЛАБ. 3–6).
Запуск:  python main.py   (требуется Python 3.8+, только стандартная библиотека).
Создаёт каталог данных (signatures.db, rules.json, scenarios.json, network_rules.json,
resheto.db, карантин), службу и графический интерфейс.
"""
import os, queue, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gui import App
from service_core import ServiceCore

def main():
    data_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'data')
    ui = queue.Queue()                      # канал сообщений служба → GUI (аналог IPC)
    service = ServiceCore(ui, data_dir)
    app = App(service)
    try: app.mainloop()
    finally: service.shutdown()

if __name__ == '__main__':
    main()
'''

FILES['README.md'] = '''# АС «Black Hole» — лабораторный стенд (ЛАБ. 3–6), единое приложение

Запуск: `python main.py` (Python 3.8+, только стандартная библиотека; GUI — tkinter).

Состав: сигнатурный анализ (signatures.db, HASH/PATTERN с маской, перекрытие блоков),
статическая эвристика (S = Σ wᵢ·Iᵢ, порог T, критические правила), контроль файловой
активности (3 попытки × 500 мс, служебные каталоги), поведенческий анализ процессов
(окно W, подавление повторов), анализ сетевого трафика (pcap, потоки, DNS, фрагменты),
карантин (prepared/isolated/source_retained, SHA-256), журнал SQLite (resheto.db),
функциональное тестирование и оценка эффективности (вкладка «Тестирование»).

Демонстрация: вкладки содержат кнопки создания тестовых файлов и demo.pcap;
кнопка «Запустить тесты» выдаёт отчёт 12/12 и метрики (полнота 100%, ложные 0%).
'''

FILES['run.sh'] = '''#!/bin/sh
cd "$(dirname "$0")" && python3 main.py
'''

FILES['run.bat'] = '''@echo off
cd /d "%~dp0" && python main.py
'''


def main():
    """Сборка проекта: создание каталога blackhole_app/ и запись всех файлов."""
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'blackhole_app')
    for name, src in FILES.items():
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path) or root, exist_ok=True)
        with open(path, 'w', encoding='utf-8', newline='\n') as f:
            f.write(src)
        print(f'  создан файл: {path}')
    print(f'\nПроект собран: {root}')
    print('Запуск приложения:  cd blackhole_app && python main.py')
    print('или:                blackhole_app/run.bat | blackhole_app/run.sh')


if __name__ == '__main__':
    main()