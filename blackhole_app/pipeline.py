# -*- coding: utf-8 -*-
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
