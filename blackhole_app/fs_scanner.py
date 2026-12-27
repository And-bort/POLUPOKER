# -*- coding: utf-8 -*-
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
