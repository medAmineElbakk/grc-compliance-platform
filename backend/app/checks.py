"""Évaluation déclarative des critères de contrôle.

Un critère est soit simple ``{path, operator, value|where}``, soit composé
``{all: [...]}`` / ``{any: [...]}``. Le résultat est tri-valué :

- True  : critère satisfait
- False : critère non satisfait
- None  : preuve absente ou inexploitable (=> NOT_EVALUATED, jamais NON_COMPLIANT)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Literal, Union

from pydantic import BaseModel, ConfigDict, model_validator

Operator = Literal[
    "eq", "ne", "gt", "gte", "lt", "lte",
    "in", "not_in", "contains", "not_contains", "regex",
    "exists", "is_true", "is_false", "all_true",
    "none_match", "all_match", "count_lte", "count_gte",
]

_NEEDS_VALUE = {
    "eq", "ne", "gt", "gte", "lt", "lte", "in", "not_in",
    "contains", "not_contains", "regex", "count_lte", "count_gte",
}
_NEEDS_WHERE = {"none_match", "all_match"}

# Critère spécial de ``where`` : ``port: {covers: [21, 3389]}`` est vrai si la
# règle ouvre au moins un de ces ports (port seul, liste, plage ou « any »).
_ALL_PORTS = {"any", "*", "all"}
_PORT_RANGE = re.compile(r"^(\d+)(?:\s*[-:]\s*(\d+))?$")


class SimpleCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    operator: Operator
    value: Any = None
    where: dict[str, Any] | None = None

    @model_validator(mode="after")
    def _validate(self) -> "SimpleCheck":
        if self.operator in _NEEDS_VALUE and self.value is None:
            raise ValueError(f"l'opérateur '{self.operator}' exige 'value'")
        if self.operator in {"in", "not_in"} and not isinstance(self.value, list):
            raise ValueError(f"l'opérateur '{self.operator}' exige une liste")
        if self.operator in _NEEDS_WHERE and not self.where:
            raise ValueError(f"l'opérateur '{self.operator}' exige 'where'")
        for key, expected in (self.where or {}).items():
            if isinstance(expected, dict):
                ports = expected.get("covers")
                if set(expected) != {"covers"} or not isinstance(ports, list) or not ports \
                        or not all(type(p) is int and 0 <= p <= 65535 for p in ports):
                    raise ValueError(f"'{key}' exige {{covers: [ports entiers]}}")
        if self.operator == "regex":
            re.compile(str(self.value))
        return self


class AllCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")
    all: list["Check"]


class AnyCheck(BaseModel):
    model_config = ConfigDict(extra="forbid")
    any: list["Check"]


Check = Union[SimpleCheck, AllCheck, AnyCheck]
AllCheck.model_rebuild()
AnyCheck.model_rebuild()


class _Missing:
    def __repr__(self) -> str:
        return "<absent>"


MISSING = _Missing()


def resolve(data: Any, path: str) -> Any:
    """Résout un chemin pointé (``a.b.0.c``) ; MISSING si absent."""
    current = data
    for part in path.split("."):
        if isinstance(current, dict):
            if part not in current:
                return MISSING
            current = current[part]
        elif isinstance(current, list) and part.isdigit():
            idx = int(part)
            if idx >= len(current):
                return MISSING
            current = current[idx]
        else:
            return MISSING
    return current


class _TypeMismatch(Exception):
    pass


def _norm(value: Any) -> Any:
    """Comparaison tolérante : nombres et chaînes de ports, casse ignorée."""
    if isinstance(value, str):
        return value.strip().lower()
    return value


def _covers_ports(actual: Any, ports: list[int]) -> bool | None:
    """Vrai si ``actual`` ouvre un des ports ; None si la valeur est illisible."""
    if actual is MISSING or actual is None or isinstance(actual, bool):
        return None
    parts = actual if isinstance(actual, list) else str(actual).split(",")
    unknown = not parts
    for part in parts:
        text = str(part).strip().lower()
        if text in _ALL_PORTS:
            return True
        found = _PORT_RANGE.match(text)
        if not found:  # alias du pare-feu, nom de service...
            unknown = True
            continue
        low = int(found[1])
        high = int(found[2]) if found[2] else low
        if any(low <= port <= high for port in ports):
            return True
    return None if unknown else False


def _item_matches(item: Any, where: dict[str, Any]) -> bool | None:
    """True / False, ou None si un port illisible empêche de conclure."""
    if not isinstance(item, dict):
        return False
    unknown = False
    for key, expected in where.items():
        actual = resolve(item, key)
        if isinstance(expected, dict):
            covered = _covers_ports(actual, expected["covers"])
            if covered is False:
                return False
            unknown = unknown or covered is None
            continue
        if actual is MISSING:
            return False
        if isinstance(expected, list):
            if _norm(str(actual)) not in {_norm(str(e)) for e in expected}:
                return False
        elif _norm(str(actual)) != _norm(str(expected)):
            return False
    return None if unknown else True


def _num(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise _TypeMismatch(f"valeur numérique attendue, obtenu {value!r}")
    return float(value)


def _bool(value: Any) -> bool:
    if not isinstance(value, bool):
        raise _TypeMismatch(f"booléen attendu, obtenu {value!r}")
    return value


def _collection(value: Any) -> list | dict:
    if not isinstance(value, (list, dict)):
        raise _TypeMismatch(f"liste attendue, obtenu {value!r}")
    return value


def _apply(op: str, actual: Any, check: SimpleCheck) -> bool:
    expected = check.value
    if op == "exists":
        return True
    if op == "eq":
        return _norm(actual) == _norm(expected)
    if op == "ne":
        return _norm(actual) != _norm(expected)
    if op == "gt":
        return _num(actual) > _num(expected)
    if op == "gte":
        return _num(actual) >= _num(expected)
    if op == "lt":
        return _num(actual) < _num(expected)
    if op == "lte":
        return _num(actual) <= _num(expected)
    if op == "in":
        return _norm(actual) in {_norm(e) for e in expected}
    if op == "not_in":
        return _norm(actual) not in {_norm(e) for e in expected}
    if op in ("contains", "not_contains"):
        if isinstance(actual, str):
            found = _norm(str(expected)) in _norm(actual)
        else:
            found = _norm(expected) in [_norm(x) for x in _collection(actual)]
        return found if op == "contains" else not found
    if op == "regex":
        if not isinstance(actual, str):
            raise _TypeMismatch(f"texte attendu, obtenu {actual!r}")
        return re.search(str(expected), actual) is not None
    if op == "is_true":
        return _bool(actual) is True
    if op == "is_false":
        return _bool(actual) is False
    if op == "all_true":
        values = _collection(actual)
        values = list(values.values()) if isinstance(values, dict) else values
        return all(_bool(v) for v in values)
    if op == "none_match":
        states = [_item_matches(i, check.where or {}) for i in _collection(actual)]
        if True not in states and None in states:
            raise _TypeMismatch("port absent ou illisible dans au moins une règle")
        return True not in states
    if op == "all_match":
        states = [_item_matches(i, check.where or {}) for i in _collection(actual)]
        if False not in states and None in states:
            raise _TypeMismatch("port absent ou illisible dans au moins une règle")
        return False not in states
    if op == "count_lte":
        return len(_collection(actual)) <= _num(expected)
    if op == "count_gte":
        return len(_collection(actual)) >= _num(expected)
    raise ValueError(f"opérateur inconnu : {op}")  # garde-fou (validé au chargement)


@dataclass
class CheckOutcome:
    passed: bool | None
    observed: dict[str, Any] = field(default_factory=dict)
    details: list[str] = field(default_factory=list)


def _describe(check: SimpleCheck) -> str:
    if check.where:
        return f"{check.path} {check.operator} {check.where}"
    if check.value is None:
        return f"{check.path} {check.operator}"
    return f"{check.path} {check.operator} {check.value}"


def evaluate(check: Check, data: Any) -> CheckOutcome:
    """Évalue un critère sur les données collectées."""
    if isinstance(check, AllCheck) or isinstance(check, AnyCheck):
        children = [evaluate(c, data) for c in (check.all if isinstance(check, AllCheck) else check.any)]
        outcome = CheckOutcome(passed=None)
        for child in children:
            outcome.observed.update(child.observed)
            outcome.details.extend(child.details)
        states = [c.passed for c in children]
        if isinstance(check, AllCheck):
            outcome.passed = False if False in states else (None if None in states else True)
        else:
            outcome.passed = True if True in states else (None if None in states else False)
        return outcome

    actual = resolve(data, check.path)
    if actual is MISSING:
        return CheckOutcome(None, {check.path: None}, [f"preuve absente : {check.path}"])
    shown = actual
    if check.operator in _NEEDS_WHERE and isinstance(actual, list):
        shown = [i for i in actual if _item_matches(i, check.where or {}) is not False]
    try:
        passed = _apply(check.operator, actual, check)
    except _TypeMismatch as err:
        return CheckOutcome(None, {check.path: shown}, [f"{check.path} : {err}"])
    verdict = "OK" if passed else "ÉCHEC"
    return CheckOutcome(passed, {check.path: shown}, [f"{_describe(check)} -> {verdict}"])
