# -*- coding: utf-8 -*-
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
