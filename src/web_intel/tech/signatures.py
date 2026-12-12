"""Curated technology fingerprint catalog, re-exported from ``web_intel.tech.sig_catalog``.

Each signature is a dict with ``name``, ``categories`` and any of the rule
kinds ``headers`` / ``cookies`` / ``meta`` / ``scripts`` / ``html`` plus an
optional ``implies`` list. :func:`compile_signatures` pre-compiles the regexes
once so per-page matching stays fast.
"""
from __future__ import annotations

import re
from typing import Dict, List

from .sig_catalog import MODULES
from .sig_catalog._base import CATEGORY_ORDER, RULE_KEYS


def _collect() -> List[dict]:
    seen: Dict[str, dict] = {}
    for module in MODULES:
        for sig in module.SIGNATURES:
            if sig['name'] in seen:
                raise ValueError(f'Duplicate signature name: {sig["name"]}')
            seen[sig['name']] = sig
    return list(seen.values())


SIGNATURES: List[dict] = _collect()
SIGNATURES_BY_NAME: Dict[str, dict] = {s['name']: s for s in SIGNATURES}
CATEGORIES: List[str] = sorted({c for s in SIGNATURES for c in s['categories']},
                               key=lambda c: (CATEGORY_ORDER.index(c) if c in CATEGORY_ORDER else 99, c))


def _compile(pattern: str) -> 're.Pattern[str]':
    return re.compile(pattern, re.IGNORECASE) if pattern else re.compile('')


def compile_signatures(signatures: List[dict] = None) -> List[dict]:
    """Return signatures with every rule regex compiled (case-insensitive)."""
    compiled = []
    for sig in signatures if signatures is not None else SIGNATURES:
        out = {'name': sig['name'], 'categories': list(sig['categories']),
               'implies': list(sig.get('implies', []))}
        for key in RULE_KEYS:
            rules = sig.get(key)
            if not rules:
                continue
            if isinstance(rules, dict):
                out[key] = {k: _compile(v) for k, v in rules.items()}
            else:
                out[key] = [_compile(p) for p in rules]
        compiled.append(out)
    return compiled


COMPILED_SIGNATURES: List[dict] = compile_signatures()

__all__ = ['SIGNATURES', 'SIGNATURES_BY_NAME', 'CATEGORIES', 'COMPILED_SIGNATURES',
           'compile_signatures']
