# -*- coding: utf-8 -*-
"""
heuristic_engine.py — статическая эвристика (п. 3.7, табл. 3 приложения).
JSON-правила: id, applies_to, condition (all/any/not), severity/weight/critical,
description, enabled/version; порог T на уровне набора. Схема условий проверяется
ДО активации. Оценка S = Σ wᵢ·Iᵢ; обнаружение при S ≥ T или критическом правиле.
"""
import json
from dataclasses import dataclass, field
from typing import Dict, List, Tuple

OPS = {'true', 'eq', 'ne', 'gt', 'ge', 'lt', 'le', 'contains'}

class RuleSetError(Exception):
    """Нарушение схемы набора: новый набор не активируется (п. 3.16)."""

@dataclass(frozen=True)
class FiredRule:
    id: str; weight: float; critical: bool; description: str

@dataclass
class HeuristicResult:
    detected: bool; score: float; threshold: float
    fired: List[FiredRule] = field(default_factory=list)
    version: int = 1; errors: List[str] = field(default_factory=list)

@dataclass(frozen=True)
class HeuristicRule:
    id: str; applies_to: Tuple[str, ...]; condition: dict; severity: str
    weight: float; critical: bool; description: str; version: int; enabled: bool

def _validate_condition(node, depth=0):
    """Проверка схемы условия all/any/not/лист до активации (п. 3.7)."""
    if depth > 16 or not isinstance(node, dict) or not node: raise RuleSetError('условие: узел')
    if 'all' in node or 'any' in node:
        k = 'all' if 'all' in node else 'any'; ch = node[k]
        if len(node) != 1 or not isinstance(ch, list) or not ch: raise RuleSetError(f'условие: {k}')
        for c in ch: _validate_condition(c, depth + 1)
    elif 'not' in node:
        if len(node) != 1: raise RuleSetError('условие: not')
        _validate_condition(node['not'], depth + 1)
    elif 'feature' in node:
        if not isinstance(node['feature'], str) or not node['feature']: raise RuleSetError('условие: признак')
        op = node.get('op', 'true')
        if op not in OPS: raise RuleSetError(f'условие: операция {op}')
        if op != 'true' and 'value' not in node: raise RuleSetError('условие: value')
    else: raise RuleSetError('условие: тип узла')

def _eval_cond(node: dict, vals: Dict[str, object]) -> bool:
    if 'all' in node: return all(_eval_cond(c, vals) for c in node['all'])
    if 'any' in node: return any(_eval_cond(c, vals) for c in node['any'])
    if 'not' in node: return not _eval_cond(node['not'], vals)
    v = vals.get(node['feature']); op = node.get('op', 'true')
    if op == 'true': return bool(v)
    val = node['value']
    try:
        if op == 'eq': return v == val
        if op == 'ne': return v != val
        if op == 'gt': return v is not None and v > val
        if op == 'ge': return v is not None and v >= val
        if op == 'lt': return v is not None and v < val
        if op == 'le': return v is not None and v <= val
        if op == 'contains': return v is not None and val in v
    except TypeError: return False
    return False

class RuleSet:
    def __init__(self, rules, threshold: float, version: int):
        self.rules = tuple(rules); self.threshold = threshold; self.version = version
    @classmethod
    def load(cls, path: str) -> 'RuleSet':
        with open(path, 'r', encoding='utf-8') as f: doc = json.load(f)
        if not isinstance(doc, dict) or not {'version', 'threshold', 'rules'} <= doc.keys():
            raise RuleSetError('набор: version/threshold/rules')
        rules = []
        for r in doc['rules']:
            for k in ('id', 'applies_to', 'condition', 'weight', 'critical', 'severity',
                      'description', 'enabled', 'version'):
                if k not in r: raise RuleSetError(f'правило: поле {k}')
            if not isinstance(r['applies_to'], list) or not r['applies_to']:
                raise RuleSetError(f"правило {r['id']}: applies_to")
            if not isinstance(r['weight'], (int, float)) or r['weight'] < 0:
                raise RuleSetError(f"правило {r['id']}: вес")
            _validate_condition(r['condition'])
            rules.append(HeuristicRule(r['id'], tuple(r['applies_to']), r['condition'], r['severity'],
                                       float(r['weight']), bool(r['critical']), r['description'],
                                       int(r['version']), bool(r['enabled'])))
        return cls(rules, float(doc['threshold']), int(doc['version']))
    def evaluate(self, fs) -> HeuristicResult:
        fired, score = [], 0.0
        for r in self.rules:
            if not r.enabled: continue
            if 'any' not in r.applies_to and fs.file_type not in r.applies_to: continue
            if _eval_cond(r.condition, fs.values):
                fired.append(FiredRule(r.id, r.weight, r.critical, r.description)); score += r.weight
        return HeuristicResult(score >= self.threshold or any(f.critical for f in fired),
                               round(score, 6), self.threshold, fired, self.version, list(fs.errors))
