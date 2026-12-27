# -*- coding: utf-8 -*-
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
