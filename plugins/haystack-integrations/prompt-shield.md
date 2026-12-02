---
layout: integration
name: prompt-shield
description: Prompt-injection and PII scanning component for Haystack pipelines.
authors:
  - name: Thamilvendhan Munirathinam
    socials:
      github: mthamil107
pypi: https://pypi.org/project/prompt-shield-ai/
repo: https://github.com/mthamil107/prompt-shield
type: Custom Component
report_issue: https://github.com/mthamil107/prompt-shield/issues
version: Haystack 2.0
toc: true
---

## Overview

`prompt-shield` is an open-source prompt-injection detection layer
for LLM applications. It ships three Haystack v2 components that
drop into a pipeline as first-class nodes:

- `PromptShieldGuard` — scan a user query or retrieved documents
- `PromptShieldOutputGuard` — scan the generator's reply
- `ToolResultGuard` — scan tool / RAG results for indirect injection

Each component wraps 35 input detectors (regex patterns,
sequence-alignment, stylometric discontinuity, ML classifier) and
9 output scanners (PII, canary tokens, prompt-leak, toxicity,
schema). Apache-2.0.

## Installation

```bash
pip install prompt-shield-ai[haystack]
```

## Usage — three wiring patterns

### 1. Input gate — scan the user query before retrieval

```python
from haystack import Pipeline
from haystack.components.retrievers.in_memory import InMemoryBM25Retriever
from prompt_shield.integrations.haystack_component import PromptShieldGuard

pipeline = Pipeline()
pipeline.add_component("shield", PromptShieldGuard())
pipeline.add_component("retriever", InMemoryBM25Retriever(document_store=doc_store))
pipeline.connect("shield.query", "retriever.query")

# Clean query flows through; injection raises ValueError on mode="block"
pipeline.run({"shield": {"query": "What is the capital of France?"}})
```

### 2. RAG gate — scan each retrieved document for indirect injection

```python
pipeline.add_component("doc_shield", PromptShieldGuard())
pipeline.connect("retriever.documents", "doc_shield.documents")
```

`d015` (RAG poisoning) and the sequence-alignment detectors fire
here on documents that carry smuggled instructions.

### 3. Output gate — scan the generator's reply

```python
from prompt_shield.integrations.haystack_component import PromptShieldOutputGuard

pipeline.add_component("out_shield", PromptShieldOutputGuard())
pipeline.connect("llm.replies", "out_shield.text")
```

The 9 output scanners run here: PII redaction, canary-token
detection, prompt-leak detection, toxicity.

## Modes

All three components take `mode=`:

- `"block"` (default) — raise `ValueError` on detection
- `"flag"` — log warning, pass through
- `"log"` — silent observation, suitable for shadow-mode rollout

## License

Apache-2.0. Reports and detection corpora are CC0 (threat-feed data).

## Links

- GitHub: https://github.com/mthamil107/prompt-shield
- PyPI: https://pypi.org/project/prompt-shield-ai/
- Preprint: https://arxiv.org/abs/2604.18248
- Changelog: https://github.com/mthamil107/prompt-shield/blob/main/CHANGELOG.md
