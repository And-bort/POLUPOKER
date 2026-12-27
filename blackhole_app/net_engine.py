# -*- coding: utf-8 -*-
"""
net_engine.py — анализатор сетевого трафика (п. 3.10, 3.20.6).
Поток: ключ = (семейство, протокол, лексикографически упорядоченная пара конечных
точек); направление отдельно. Фрагменты без транспортного заголовка — без потока.
Таблица потоков ограничена размером и временем; удаления учитываются в полноте.
Правила: пакет / поток / источник. Подавление: ключ «правило+объект» хранится после
регистрации и удаляется после окна подавления.
"""
import json, time
from dataclasses import dataclass, field
from typing import Dict, List, Tuple
from detection import Detection
from heuristic_engine import _eval_cond, _validate_condition

@dataclass(frozen=True)
class FlowKey:
    family: str; proto: str; ep_a: Tuple[str, int]; ep_b: Tuple[str, int]
    def __str__(self):
        return f'{self.family}/{self.proto} {self.ep_a[0]}:{self.ep_a[1]} <-> {self.ep_b[0]}:{self.ep_b[1]}'

@dataclass
class NetworkFlow:
    key: FlowKey; packets: int = 0; bytes: int = 0
    first_ts: float = 0.0; last_ts: float = 0.0
    dir_counts: Dict[str, int] = field(default_factory=dict)
    dns_names: set = field(default_factory=set)

@dataclass(frozen=True)
class NetworkRule:
    id: str; kind: str; condition: dict; severity: str
    description: str; version: int; enabled: bool

class NetRuleSetError(Exception):
    """Нарушение схемы набора сетевых правил (п. 3.16)."""

class NetRuleSet:
    def __init__(self, rules, version, suppress_window, flow_timeout, flows_max):
        self.rules = tuple(rules); self.version = version
        self.suppress_window = suppress_window; self.flow_timeout = flow_timeout
        self.flows_max = flows_max
    @classmethod
    def load(cls, path: str) -> 'NetRuleSet':
        with open(path, 'r', encoding='utf-8') as f: doc = json.load(f)
        for k in ('version', 'rules', 'suppress_window', 'flow_timeout', 'flows_max'):
            if k not in doc: raise NetRuleSetError(f'набор: поле {k}')
        rules = []
        for r in doc['rules']:
            for k in ('id', 'kind', 'condition', 'severity', 'description', 'enabled', 'version'):
                if k not in r: raise NetRuleSetError(f'правило: поле {k}')
            if r['kind'] not in ('packet', 'flow', 'source'): raise NetRuleSetError(f"вид {r['kind']}")
            _validate_condition(r['condition'])
            rules.append(NetworkRule(r['id'], r['kind'], r['condition'], r['severity'],
                                     r['description'], int(r['version']), bool(r['enabled'])))
        return cls(rules, int(doc['version']), float(doc['suppress_window']),
                   float(doc['flow_timeout']), int(doc['flows_max']))

def _pvals(p):
    return {'family': p.family, 'proto': p.proto, 'src_ip': p.src_ip, 'dst_ip': p.dst_ip,
            'src_port': p.src_port, 'dst_port': p.dst_port, 'dns_name': p.dns_name,
            'fragment': p.fragment}

class NetworkEngine:
    def __init__(self, ruleset: NetRuleSet, responder=None):
        self.ruleset = ruleset; self.responder = responder
        self.flows: Dict[FlowKey, NetworkFlow] = {}
        self.src_stats: Dict[str, dict] = {}
        self._suppress: Dict[Tuple, float] = {}
        self.packets = 0; self.fragments = 0; self.flows_evicted = 0
        self.suppressed = 0; self.detections = 0

    def _key(self, p):
        eps = sorted(((p.src_ip, p.src_port), (p.dst_ip, p.dst_port)))
        return FlowKey(p.family, p.proto, eps[0], eps[1])

    def _evict(self):
        if len(self.flows) >= self.ruleset.flows_max:
            old = min(self.flows, key=lambda k: self.flows[k].last_ts)
            del self.flows[old]; self.flows_evicted += 1

    def _cleanup(self, ts):
        for k in list(self.flows):
            if ts - self.flows[k].last_ts > self.ruleset.flow_timeout:
                del self.flows[k]; self.flows_evicted += 1
        now = time.monotonic()
        for k in list(self._suppress):
            if now > self._suppress[k]: del self._suppress[k]

    def _register(self, rule, object_ref, evidence, extra) -> List[Detection]:
        key = (rule.id, object_ref)
        if key in self._suppress: self.suppressed += 1; return []
        self._suppress[key] = time.monotonic() + self.ruleset.suppress_window
        det = Detection('network', object_ref, rule.description,
                        {'rule': rule.id, 'severity': rule.severity, 'version': rule.version,
                         'evidence': list(evidence), **extra})
        self.detections += 1
        if self.responder is not None: self.responder.raise_detection(det)
        return [det]

    def handle_packet(self, p) -> List[Detection]:
        self.packets += 1; dets = []
        vals = _pvals(p)
        for r in self.ruleset.rules:
            if r.enabled and r.kind == 'packet' and _eval_cond(r.condition, vals):
                dets += self._register(r, f'пакет #{p.eid} {p.src_ip}:{p.src_port} -> '
                                          f'{p.dst_ip}:{p.dst_port}', (p.eid,),
                                       {'proto': p.proto, 'dns': p.dns_name})
        if p.fragment or p.proto is None or p.src_ip is None or p.proto.startswith('ip:'):
            if p.fragment: self.fragments += 1   # фрагмент: поток не создаётся
            return dets
        key = self._key(p); flow = self.flows.get(key)
        if flow is None:
            self._evict(); flow = NetworkFlow(key=key, first_ts=p.ts, last_ts=p.ts)
            self.flows[key] = flow
        flow.packets += 1; flow.bytes += p.length; flow.last_ts = p.ts
        d = 'direct' if (p.src_ip, p.src_port) == key.ep_a else 'reverse'
        flow.dir_counts[d] = flow.dir_counts.get(d, 0) + 1
        if p.dns_name: flow.dns_names.add(p.dns_name)
        fvals = {'packets': flow.packets, 'bytes': flow.bytes,
                 'duration': flow.last_ts - flow.first_ts, 'dns_count': len(flow.dns_names)}
        for r in self.ruleset.rules:
            if r.enabled and r.kind == 'flow' and _eval_cond(r.condition, fvals):
                dets += self._register(r, str(key), (p.eid,),
                                       {'packets': flow.packets, 'bytes': flow.bytes})
        ss = self.src_stats.get(p.src_ip)
        if ss is None or p.ts - ss['ts'] > self.ruleset.suppress_window:
            ss = {'ts': p.ts, 'ports': set()}; self.src_stats[p.src_ip] = ss
        if p.dst_port is not None: ss['ports'].add((p.dst_ip, p.dst_port))
        svals = {'distinct_dst_ports': len(ss['ports'])}
        for r in self.ruleset.rules:
            if r.enabled and r.kind == 'source' and _eval_cond(r.condition, svals):
                dets += self._register(r, f'источник {p.src_ip}', (p.eid,),
                                       {'distinct_dst_ports': len(ss['ports'])})
        self._cleanup(p.ts)
        return dets

    def stats_line(self) -> str:
        return (f'пакетов={self.packets}, фрагментов без трансп.={self.fragments}, '
                f'потоков={len(self.flows)} (удалено={self.flows_evicted}), '
                f'подавлено={self.suppressed}, обнаружений={self.detections}')
