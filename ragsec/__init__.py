"""ragsec - a reproducible security benchmark for Retrieval-Augmented Generation.

The package contains:

* a small, self-contained RAG application under test (corpus, BM25/TF-IDF
  retrieval, prompt construction, pluggable LLM backends),
* an attack library (indirect prompt injection, retrieval poisoning,
  system-prompt extraction, exfiltration, sensitive-information disclosure),
* a library of composable defenses that hook into ingestion, retrieval,
  prompt construction and output handling,
* an experiment runner that measures attack success rate, information leakage,
  benign utility, false refusals and latency, with confidence intervals and
  paired significance tests.
"""

__version__ = "0.1.0"
