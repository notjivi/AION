# Context engineering

`resolve_context()` resolves the known Ivanti identifiers and returns NEEDS_SCOPE for ambiguous questions. `context_package()` provides task intent, time scope, ontology/rule versions, snapshot ID, entities, evidence-backed relationships, rules, provenance, temporal state, missing information, permitted tools, and output contract.

Exact identifiers and graph relations take precedence over any future semantic retrieval. No vector database is included: there is no external passage corpus or embedding runtime in this package. Similarity would remain a retrieval signal and never establish factual truth. A missing deployment inventory is stated explicitly.
