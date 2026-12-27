# -*- coding: utf-8 -*-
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
