# Translator map artifacts (`DRAFT-UNIVERSAL-TRANSLATOR`)

`neuralese_sdk.translator` implements pure-NumPy linear map fitting and a verifiable on-disk
artifact format for the `DRAFT-UNIVERSAL-TRANSLATOR` development tooling. It is **not** a claim of
any-to-any translation and contains no model weights, task data, or confirmatory results.

## Regimes

| Regime | Meaning | Deployment-claim eligible |
| :--- | :--- | :---: |
| `R1` | Weight-only / vocabulary-frozen embeddings aligned by shared vocabulary rows; `fit_provenance.data_kind="vocabulary_frozen_embeddings"` + `vocabulary_sha256` required; no paired sentences or task data | yes |
| `R2` | Neutral-corpus alignment (`orthogonal`, `ridge`, `cca`); `data_kind="neutral_corpus"`; no task labels | yes |
| `R3` | Task-fitted reference map (`W_orth` / `W_ridge`) | **no** (`assert_deployable()` raises) |

`fit_translator_map` enforces `R1`/`R2` `task_labels_used=False`, `R1` vs `R2` data kinds,
`fit_provenance.n_pairs == source.shape[0]`, and `R3` `task_labels_used=True`. Every manifest records
source/target model IDs, revisions, layers, hidden dimensions, `basis_sha256`,
`fit_provenance.data_sha256`, `fit_data_sha256` (hash of the actual fit arrays), hyperparameters,
dtype, matrix/weight hashes, and an `integrity_sha256` over the manifest. On load the integrity hash,
`map_id`, deployment flag vs regime, model descriptors, provenance, and matrix/weight hashes are all
rechecked. These are tamper-evident hashes, not a cryptographic signature.

## Python API

```python
import numpy as np
from neuralese_sdk.translator import (
    TranslatorMap, TranslatorRegistry, fit_translator_map,
)

tmap = fit_translator_map(
    regime="R2",
    family="ridge",
    source=S_fit,              # [n_pairs, d_source]
    target=Q_fit,              # [n_pairs, d_target]
    source_model={"id": "SmolLM2-135M", "revision": "<pinned>", "layer": 18, "hidden_dim": 576},
    target_model={"id": "Qwen2.5-0.5B", "revision": "<pinned>", "layer": 16, "hidden_dim": 896},
    basis_sha256="<sha256 of frozen neutral-corpus split>",
    fit_provenance={
        "data_sha256": "<sha256 of neutral fit arrays>",
        "n_pairs": int(S_fit.shape[0]),
        "seed": 0,
        "task_labels_used": False,
        "data_kind": "neutral_corpus",
    },
    ridge_mult=1.0,
)
tmap.save("artifacts/translator/smollm2_l18_to_qwen_l16_ridge")
loaded = TranslatorMap.load("artifacts/translator/smollm2_l18_to_qwen_l16_ridge")
y = loaded.apply(x, require_deployable=True)
```

CLI for precomputed maps:

```bash
PYTHONPATH=python python3 -m neuralese_sdk.translator inspect artifacts/translator/<map_dir>
PYTHONPATH=python python3 -m neuralese_sdk.translator apply artifacts/translator/<map_dir> \
  --input vectors.json
```

`vectors.json` is either a JSON list of vectors or `{"vectors": [...]}`. Applying an `R3` map from
the CLI requires `--allow-r3` and is diagnostic-only.

## Artifact layout

```
<map_dir>/
  manifest.json   # schema neuralese.translator.map.v1, map_id, models, basis, provenance, hashes
  weights.npz     # matrix [d_source, d_target], source_mean [d_source], target_mean [d_target]
```

`load()` verifies `integrity_sha256`, recomputes `map_id`, enforces
`deployment_claim_allowed == (regime in {"R1","R2"})`, revalidates model/provenance metadata, and
checks `weights_sha256` against `weights.npz` bytes and `matrix_sha256` against decoded arrays; any
mismatch raises `ValueError`. Hash checks are tamper-evident (not a secret-key signature).

## Relation to `neuralese-cli`

The Rust `neuralese-cli` crate is zero-dependency and currently has no JSON/NPZ artifact reader.
The Python module is the loader/CLI surface for precomputed maps in Wave 1; adding Rust CLI map
flags is recorded as a follow-up so the core stays dependency-free until a deliberate format choice.
