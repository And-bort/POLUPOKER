# -*- coding: utf-8 -*-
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
                    p = parse_packet(data, ts); parsed.append(p); d1.extend(ne.handle_packet(p))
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
