# -*- coding: utf-8 -*-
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
