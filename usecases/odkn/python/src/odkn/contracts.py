# odkn-legacy-shim
"""Backward-compatible re-export shim for `odkn.contracts`."""

from __future__ import annotations

from ._wiring import (
    extract_concept_contract_fields,
    resolve_variable_binding_for_contract,
    sync_schema_indexes,
)
from .adapters.contract_adapters import (
    FrictionlessContractAdapter,
    ODCSContractAdapter,
    OpenAPIContractAdapter,
    default_contract_registry,
)
from .adapters.yaml_parser import parse_contract_bytes
from .domain.models import (
    DESCRIPTION_MAX_CHARS,
    ContractField,
    ContractParseError,
    VariableBinding,
)
from .domain.ports import ContractAdapterRegistry, ContractSchemaAdapter
from .domain.schema_markdown import (
    CONTRACT_MAX_BYTES,
    CONTRACT_MAX_YAML_DEPTH,
    CONTRACT_MAX_YAML_NODES,
    DERIVED_NOTICE_LINE,
    RELATION_PREDICATES,
    extract_variable_relations,
    render_schema_markdown,
    update_variables_index_markdown,
)

__all__ = [
    "CONTRACT_MAX_BYTES",
    "CONTRACT_MAX_YAML_DEPTH",
    "CONTRACT_MAX_YAML_NODES",
    "DERIVED_NOTICE_LINE",
    "DESCRIPTION_MAX_CHARS",
    "RELATION_PREDICATES",
    "ContractAdapterRegistry",
    "ContractField",
    "ContractParseError",
    "ContractSchemaAdapter",
    "FrictionlessContractAdapter",
    "ODCSContractAdapter",
    "OpenAPIContractAdapter",
    "VariableBinding",
    "default_contract_registry",
    "extract_concept_contract_fields",
    "extract_variable_relations",
    "parse_contract_bytes",
    "render_schema_markdown",
    "resolve_variable_binding_for_contract",
    "sync_schema_indexes",
    "update_variables_index_markdown",
]
