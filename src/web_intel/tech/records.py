"""Record hygiene: strip ``None`` recursively and coerce fields to their output types."""
from __future__ import annotations

import re
from typing import Any, Optional

STR, INT, STR_LIST, OBJ, TECH_LIST = 'string', 'integer', 'string_list', 'object', 'tech_list'

FIELD_TYPES = {
    'url': STR, 'inputUrl': STR, 'finalUrl': STR, 'status': STR, 'httpStatus': INT,
    'responseTimeMs': INT, 'attempts': INT, 'title': STR, 'description': STR, 'canonicalUrl': STR,
    'technologies': TECH_LIST, 'technologiesCount': INT, 'categories': STR_LIST,
    'cms': STR_LIST, 'frameworks': STR_LIST, 'ecommerce': STR_LIST, 'analytics': STR_LIST,
    'payments': STR_LIST, 'cdn': STR_LIST, 'hosting': STR_LIST,
    'securityHeaders': OBJ, 'securityScore': INT, 'securityGrade': STR, 'tls': OBJ,
    'socialLinks': OBJ, 'emails': STR_LIST, 'errorCategory': STR, 'errorMessage': STR,
    'checkedAt': STR,
}


def strip_none(value: Any) -> Any:
    """Recursively drop ``None`` values from dicts and lists."""
    if isinstance(value, dict):
        return {str(k): strip_none(v) for k, v in value.items() if v is not None}
    if isinstance(value, (list, tuple, set)):
        return [strip_none(v) for v in value if v is not None]
    return value


def _to_int(value: Any) -> Optional[int]:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return int(round(value))
    if isinstance(value, str) and re.fullmatch(r'\s*-?\d+\s*', value):
        return int(value)
    return None


def _to_str(value: Any) -> Optional[str]:
    if isinstance(value, str):
        return value
    if isinstance(value, (bool, int, float)):
        return str(value)
    return None


def _to_str_list(value: Any) -> Optional[list]:
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, (list, tuple)):
        return None
    return [s for s in (_to_str(v) for v in value) if s is not None]


def _to_obj(value: Any) -> Optional[dict]:
    return value if isinstance(value, dict) else None


def _to_tech(item: Any) -> Optional[dict]:
    if not isinstance(item, dict) or not _to_str(item.get('name')):
        return None
    tech = {'name': _to_str(item['name']),
            'categories': _to_str_list(item.get('categories')) or [],
            'confidence': _to_int(item.get('confidence')) or 0}
    version = _to_str(item.get('version'))
    if version:
        tech['version'] = version
    evidence = item.get('evidence')
    if isinstance(evidence, list):
        evidence = [e for e in evidence if isinstance(e, dict)]
        if evidence:
            tech['evidence'] = evidence
    return tech


def _to_tech_list(value: Any) -> Optional[list]:
    if not isinstance(value, (list, tuple)):
        return None
    return [t for t in (_to_tech(v) for v in value) if t is not None]


COERCERS = {STR: _to_str, INT: _to_int, STR_LIST: _to_str_list, OBJ: _to_obj, TECH_LIST: _to_tech_list}


def sanitize_record(record: dict) -> dict:
    """Return a copy of ``record`` that strictly matches the documented output schema."""
    clean = strip_none(record or {})
    out = {}
    for key, value in clean.items():
        kind = FIELD_TYPES.get(key)
        coerced = value if kind is None else COERCERS[kind](value)
        if coerced is not None:
            out[key] = coerced
    out['url'] = out.get('url') or out.get('inputUrl') or ''
    if out.get('status') not in ('ok', 'error'):
        out['status'] = 'error'
    return out
