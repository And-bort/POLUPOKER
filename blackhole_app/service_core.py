# -*- coding: utf-8 -*-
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
