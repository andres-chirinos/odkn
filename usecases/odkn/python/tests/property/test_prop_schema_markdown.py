"""Property Suite 2: Schema Markdown sanitization, 5-column pipe invariant, & splicing algebra."""

from __future__ import annotations

import re

from hypothesis import given
from hypothesis import strategies as st

from odkn.domain.models import ContractField, VariableBinding
from odkn.domain.schema_markdown import (
    render_schema_markdown,
    update_variables_index_markdown,
)
from odkn.domain.security import scan_ipi

_UNESCAPED_PIPE_RE = re.compile(r"(?<!\\)\|")

_ADVERSARIAL_TEXT = st.lists(
    st.sampled_from(
        list("abcXYZ019_|-`<>#\n\r[]() ") + ["<!--", "-->", "<!<!--x-->"]
    ),
    min_size=1,
    max_size=12,
).map("".join)


@st.composite
def _fields_strategy(draw: st.DrawFn) -> list[ContractField]:
    count = draw(st.integers(min_value=1, max_value=6))
    seen: set[tuple[str, str]] = set()
    out: list[ContractField] = []
    for i in range(count):
        res = draw(_ADVERSARIAL_TEXT)
        fld = f"c{i}_" + draw(_ADVERSARIAL_TEXT)
        if (res, fld) in seen:
            continue
        seen.add((res, fld))
        out.append(
            ContractField(
                contract_path="contracts/dp.json",
                resource=res,
                field=fld,
                raw_type=draw(st.sampled_from(["string", "integer", "number", "date"])),
                required=draw(st.booleans()),
                description=draw(_ADVERSARIAL_TEXT),
                field_format=draw(st.sampled_from(["", "date-time", "uri"])),
            )
        )
    return out


@given(
    fields_a=_fields_strategy(),
    fields_b=_fields_strategy(),
    derived=st.booleans(),
    intro=st.text(alphabet="abcdefghij \n", min_size=0, max_size=40),
    outro=st.text(alphabet="klmnopqrst \n", min_size=0, max_size=40),
)
def test_schema_markdown_sanitization_idempotence_absorption_and_fence_immunity(
    fields_a: list[ContractField],
    fields_b: list[ContractField],
    derived: bool,
    intro: str,
    outro: str,
) -> None:
    vmap = {
        (fields_a[0].resource, fields_a[0].field): VariableBinding(
            rel_path="variables/v0.md",
            relations=("skos:exactMatch -> https://example.org/term",),
        )
    }
    sec_a = render_schema_markdown(fields_a, vmap, link_base_dir="variables", derived_notice=derived)
    sec_b = render_schema_markdown(fields_b, None, link_base_dir="variables", derived_notice=derived)

    # 1. Zero HTML comments, zero IPI triggers, and exact 5-column unescaped pipe count (6 pipes/row)
    assert "<!--" not in sec_a and "-->" not in sec_a
    assert scan_ipi(sec_a) == ""
    table_rows = [ln for ln in sec_a.splitlines() if ln.startswith("|")]
    assert len(table_rows) == len(fields_a) + 2
    for row in table_rows:
        assert len(_UNESCAPED_PIPE_RE.findall(row)) == 6

    # 2. Fenced code block containing fake `## Schema Index` must remain 100% untouched
    fenced_block = "```markdown\n## Schema Index\n| Fake | Col |\n| --- | --- |\n```"
    base_doc = f"# Variables\n\n{intro.strip()}\n\n{fenced_block}\n\n## Schema Index\n\n### Notes\n\n{outro.strip()}\n"

    once = update_variables_index_markdown(base_doc, sec_a)
    twice = update_variables_index_markdown(once, sec_a)

    # 3. Idempotence: update(update(doc, sec_a), sec_a) == update(doc, sec_a)
    assert twice == once
    assert fenced_block in once

    # 4. Last-write-wins absorption: update(update(doc, sec_a), sec_b) == update(doc, sec_b)
    absorbed = update_variables_index_markdown(once, sec_b)
    direct_b = update_variables_index_markdown(base_doc, sec_b)
    assert absorbed == direct_b
