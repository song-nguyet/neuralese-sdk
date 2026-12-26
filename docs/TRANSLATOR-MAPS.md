# Translator map artifacts (`DRAFT-UNIVERSAL-TRANSLATOR`)

`neuralese_sdk.translator` implements pure-NumPy linear map fitting and a verifiable on-disk
artifact format for the `DRAFT-UNIVERSAL-TRANSLATOR` development tooling. It is **not** a claim of
any-to-any translation and contains no model weights, task data, or confirmatory results.

## Regimes

| Regime | Meaning | Deployment-claim eligible |
| :--- | :--- | :---: |
| `R1` | Weight-only / vocabulary-frozen embeddings; no paired sentences or task data | yes |
| `R2` | Neutral-corpus alignment (`orthogonal`, `ridge`, `cca`); no task labels | yes |
| `R3` | Task-fitted reference map (`W_orth` / `W_ridge`) | **no** (`assert_deployable()` raises) |

`fit_translator_map` enforces that `R1`/`R2` provenance has `task_labels_used=False` and `R3`
provenance records `task_labels_used=True`. Every manifest records source/target model IDs,
revisions, layers, hidden dimensions, `basis_sha256`, `fit_provenance.data_sha256`, hyperparameters,
dtype, and matrix/weight hashes.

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

`load()` verifies `weights_sha256` against `weights.npz` bytes and `matrix_sha256` against the
decoded arrays; any mismatch raises `ValueError`.

## Relation to `neuralese-cli`

The Rust `neuralese-cli` crate is zero-dependency and currently has no JSON/NPZ artifact reader.
The Python module is the loader/CLI surface for precomputed maps in Wave 1; adding Rust CLI map
flags is recorded as a follow-up so the core stays dependency-free until a deliberate format choice.
