# Sources

## Overview
Abstract source discovery/metadata interface (`Source`, `ConceptRef`) and its Google BigQuery implementation (`BigQuerySource`) with date-shard table-family collapsing.

## Interface
- `ConceptRef(id, type, resource=None, hint=...)` `[__init__.py:ConceptRef]` `[base.py:ConceptRef]` - Immutable concept descriptor with slash-joined `id_str` property.
- `Source` `[__init__.py:Source]` `[base.py:Source]` - Abstract base class defining `list_concepts()`, `read_concept(ref)`, `sample_rows(ref, n=5)`, and `find(concept_id)`.
- `BigQuerySource(dataset, billing_project=None)` `[bigquery.py:BigQuerySource]` - BigQuery implementation of `Source`.

## Invariants
- `BigQuerySource.__init__` requires `dataset` in `'project.dataset'` format or raises `ValueError` `[bigquery.py:BigQuerySource.__init__]`.
- `BigQuerySource.list_concepts` groups tables matching `^(?P<prefix>.+?_)(?P<shard>\d{6,8})$` into wildcard `("tables", prefix)` concepts represented by `last_shard`, caching results in `_concepts_cache` `[bigquery.py:_SHARD_SUFFIX_RE]` `[bigquery.py:BigQuerySource.list_concepts]` `[bigquery.py:BigQuerySource._representative_table_id]`.
- `BigQuerySource.read_concept` supports only `"BigQuery Dataset"` and `"BigQuery Table"`, raising `ValueError` otherwise `[bigquery.py:BigQuerySource.read_concept]`.
- `BigQuerySource.sample_rows` returns `None` for non-table concepts or BigQuery errors; uses `list_rows` for `TABLE` and `SELECT * ... LIMIT n` for views/other table types `[bigquery.py:BigQuerySource.sample_rows]`.

## Side Effects
- `BigQuerySource.__init__` constructs `google.cloud.bigquery.Client` `[bigquery.py:BigQuerySource.__init__]`.
- `list_concepts`, `read_concept`, and `sample_rows` execute BigQuery API/query requests and cache concepts/shard mappings in `_concepts_cache` and `_family_index` `[bigquery.py:BigQuerySource.list_concepts]` `[bigquery.py:BigQuerySource.read_concept]` `[bigquery.py:BigQuerySource.sample_rows]`.

## Verification
- Run: `pytest`
