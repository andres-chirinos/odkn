"""Hardened YAML 1.2.2 §10.3.2 Core Schema loader and StrEnum-safe YAML serializer."""

from __future__ import annotations

import json
import math
import re
from typing import Any

import yaml
from yaml.composer import Composer
from yaml.constructor import SafeConstructor
from yaml.parser import Parser
from yaml.reader import Reader
from yaml.representer import SafeRepresenter
from yaml.resolver import BaseResolver
from yaml.scanner import Scanner

from ..domain.models import ContractParseError, OKFDocument
from ..domain.okf_rules import CONTROL_PLANE_MAX_BYTES
from ..domain.schema_markdown import (
    CONTRACT_MAX_BYTES,
    CONTRACT_MAX_YAML_DEPTH,
    CONTRACT_MAX_YAML_NODES,
)

YAML11_DIVERGENT_BOOL_KEYS: frozenset[str] = frozenset(
    {
        "y",
        "Y",
        "yes",
        "Yes",
        "YES",
        "n",
        "N",
        "no",
        "No",
        "NO",
        "on",
        "On",
        "ON",
        "off",
        "Off",
        "OFF",
    }
)

_CORE_NULL_RE = re.compile(r"^(?:~|null|Null|NULL|)$")
_CORE_BOOL_RE = re.compile(r"^(?:true|True|TRUE|false|False|FALSE)$")
_CORE_INT_RE = re.compile(r"^(?:[-+]?(?:0|[1-9][0-9]*)|0o[0-7]+|0x[0-9a-fA-F]+)$")
_CORE_FLOAT_RE = re.compile(
    r"^(?:[-+]?(?:(?:\.[0-9]+|(?:0|[1-9][0-9]*)\.[0-9]*)(?:[eE][-+]?[0-9]+)?|(?:0|[1-9][0-9]*)[eE][-+]?[0-9]+)|[-+]?(?:\.inf|\.Inf|\.INF)|(?:\.nan|\.NaN|\.NAN))$"
)


class _HardenedYAMLLoader(Reader, Scanner, Parser, Composer, SafeConstructor, BaseResolver):
    """MRO-safe YAML 1.2 Core Schema loader blocking aliases, duplicate keys, deep nesting, and YAML 1.1 coercions."""

    yaml_implicit_resolvers: dict[Any, list[tuple[str, re.Pattern[str]]]] = {}

    def __init__(self, stream: Any) -> None:
        Reader.__init__(self, stream)
        Scanner.__init__(self)
        Parser.__init__(self)
        Composer.__init__(self)
        SafeConstructor.__init__(self)
        BaseResolver.__init__(self)
        self._node_count = 0
        self._depth = 0
        self.ambiguous_yaml11_keys: list[str] = []

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node:
        if self.check_event(yaml.AliasEvent):
            raise ValueError("YAML aliases are forbidden")
        self._node_count += 1
        if self._node_count > CONTRACT_MAX_YAML_NODES:
            raise ValueError(f"YAML document exceeds maximum node count ({CONTRACT_MAX_YAML_NODES})")
        self._depth += 1
        if self._depth > CONTRACT_MAX_YAML_DEPTH:
            raise ValueError(f"YAML document exceeds maximum nesting depth ({CONTRACT_MAX_YAML_DEPTH})")
        try:
            return Composer.compose_node(self, parent, index)
        finally:
            self._depth -= 1


def _construct_core_null(loader: _HardenedYAMLLoader, node: yaml.ScalarNode) -> None:
    loader.construct_scalar(node)
    return None


def _construct_core_bool(loader: _HardenedYAMLLoader, node: yaml.ScalarNode) -> bool:
    val = loader.construct_scalar(node)
    return val.lower() == "true"


def _construct_core_int(loader: _HardenedYAMLLoader, node: yaml.ScalarNode) -> int:
    val = str(loader.construct_scalar(node))
    if val.startswith(("0o", "0O")):
        return int(val[2:], 8)
    if val.startswith(("0x", "0X")):
        return int(val[2:], 16)
    return int(val, 10)


def _construct_core_float(loader: _HardenedYAMLLoader, node: yaml.ScalarNode) -> float:
    val = str(loader.construct_scalar(node)).lower()
    if val in (".inf", "+.inf"):
        return math.inf
    if val == "-.inf":
        return -math.inf
    if val == ".nan":
        return math.nan
    return float(val)


def _construct_strict_mapping(
    loader: _HardenedYAMLLoader, node: yaml.MappingNode, deep: bool = False
) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        if (
            isinstance(key_node, yaml.ScalarNode)
            and not key_node.style
            and key_node.value in YAML11_DIVERGENT_BOOL_KEYS
        ):
            msg = f"ambiguous YAML 1.1 key {key_node.value!r}"
            if msg not in loader.ambiguous_yaml11_keys:
                loader.ambiguous_yaml11_keys.append(msg)
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise ValueError(f"duplicate YAML mapping key: {key!r}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


for _tag, _regex, _first in (
    ("tag:yaml.org,2002:null", _CORE_NULL_RE, list("~nN") + [""]),
    ("tag:yaml.org,2002:bool", _CORE_BOOL_RE, list("tTfF")),
    ("tag:yaml.org,2002:int", _CORE_INT_RE, list("-+0123456789")),
    ("tag:yaml.org,2002:float", _CORE_FLOAT_RE, list("-+.0123456789")),
):
    _HardenedYAMLLoader.add_implicit_resolver(_tag, _regex, _first)

_HardenedYAMLLoader.add_constructor("tag:yaml.org,2002:null", _construct_core_null)
_HardenedYAMLLoader.add_constructor("tag:yaml.org,2002:bool", _construct_core_bool)
_HardenedYAMLLoader.add_constructor("tag:yaml.org,2002:int", _construct_core_int)
_HardenedYAMLLoader.add_constructor("tag:yaml.org,2002:float", _construct_core_float)
_HardenedYAMLLoader.add_constructor(BaseResolver.DEFAULT_MAPPING_TAG, _construct_strict_mapping)


class _StrEnumSafeDumper(yaml.SafeDumper):
    """SafeDumper supporting StrEnum subclasses seamlessly as plain YAML strings."""


_StrEnumSafeDumper.add_multi_representer(str, SafeRepresenter.represent_str)


def _load_yaml_core_with_keys(text: str) -> tuple[Any, list[str]]:
    loader = _HardenedYAMLLoader(text)
    try:
        data = loader.get_single_data()
        return data, list(loader.ambiguous_yaml11_keys)
    finally:
        loader.dispose()


def parse_document(raw: bytes) -> OKFDocument:
    """Parse an OKF v0.3 Markdown document with optional YAML 1.2 Core Schema frontmatter."""
    if len(raw) > CONTROL_PLANE_MAX_BYTES:
        raise ValueError(f"OKF document exceeds maximum size ({CONTROL_PLANE_MAX_BYTES} bytes)")
    text = raw.decode("utf-8")
    if not text.startswith("---\n") and not text.startswith("---\r\n"):
        return OKFDocument(frontmatter={}, body=text)

    lines = text.splitlines(keepends=True)
    end_idx = -1
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx == -1:
        raise ValueError("unterminated YAML frontmatter")

    fm_text = "".join(lines[1:end_idx])
    body = "".join(lines[end_idx + 1 :])

    try:
        data, ambiguous = _load_yaml_core_with_keys(fm_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid YAML frontmatter: {exc}") from exc

    if data is None:
        data = {}
    if not isinstance(data, dict):
        raise ValueError("YAML frontmatter must be a mapping")

    return OKFDocument(frontmatter=data, body=body, ambiguous_yaml11_keys=ambiguous)


def load_trust_config_yaml(raw_text: str, source_label: str = "<memory>") -> dict[str, Any]:
    """Parse local operator trust_providers.yaml under hardened YAML 1.2 Core Schema bounds."""
    raw_bytes = raw_text.encode("utf-8")
    if len(raw_bytes) > CONTROL_PLANE_MAX_BYTES:
        raise ValueError(f"node trust config exceeds {CONTROL_PLANE_MAX_BYTES} bytes: {source_label}")
    try:
        parsed, _ambiguous = _load_yaml_core_with_keys(raw_text)
    except (yaml.YAMLError, ValueError) as exc:
        raise ValueError(f"invalid YAML in node trust config {source_label}: {exc}") from exc
    if parsed is None:
        return {}
    if not isinstance(parsed, dict):
        raise ValueError(f"node trust config must be a YAML mapping: {source_label}")
    return parsed


def dump_trust_config_yaml(doc: dict[str, Any]) -> str:
    """Serialize a trust_providers.yaml mapping safely (including StrEnum values)."""
    return yaml.dump(doc, Dumper=_StrEnumSafeDumper, sort_keys=False)


def parse_contract_bytes(raw: bytes, rel_path: str) -> Any:
    """Parse JSON or YAML contract bytes under 4 MiB / strict YAML 1.2 Core safety bounds."""
    if len(raw) > CONTRACT_MAX_BYTES:
        raise ContractParseError(f"contract {rel_path!r} exceeds maximum size ({CONTRACT_MAX_BYTES} bytes)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ContractParseError(f"contract {rel_path!r} is not valid UTF-8: {exc}") from exc

    if rel_path.lower().endswith(".json"):
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise ContractParseError(f"invalid JSON contract {rel_path!r}: {exc}") from exc

    try:
        parsed, _ambiguous = _load_yaml_core_with_keys(text)
        return parsed
    except ContractParseError:
        raise
    except (yaml.YAMLError, ValueError) as exc:
        raise ContractParseError(f"invalid YAML contract {rel_path!r}: {exc}") from exc
