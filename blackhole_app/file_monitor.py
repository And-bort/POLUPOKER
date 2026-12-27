# -*- coding: utf-8 -*-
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
