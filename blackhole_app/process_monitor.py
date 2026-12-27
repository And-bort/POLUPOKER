# -*- coding: utf-8 -*-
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
