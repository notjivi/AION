# Evaluation

Run `python -m eval.run_eval` at project root. The dataset has five authored cases: A only, B only, both, patched, missing evidence. The script records expected/actual verdicts and accuracy to `eval/results.json`. This is deterministic fixture testing, not a live model benchmark.

Without-KG and vector-only baselines were not run. Semantic metrics, source entailment review, latency, retrieval recall, and Neo4j PROFILE were not measured. Do not claim improvement over those baselines.
