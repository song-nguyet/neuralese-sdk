# MERA 4-float downstream benchmark

**Question.** NTP v0.1–v0.4 carry only four floats on the wire (`bulk_ir`, output of
`mera_isometric_compress_16x` after `sspj_sanitize_vector`). Does a downstream
receiver trained on those four floats perform a real task better than with a
learned 4-float projection, with the full 64-coordinate vector, or with a plain
text serialization?

This is the experiment the explainer and review previously listed as missing.
The result in this repository is **negative for the 4-float MERA payload** as a
general-purpose thought-transfer channel.

- Harness: [`scripts/run_mera_downstream_benchmark.py`](../scripts/run_mera_downstream_benchmark.py)
- Frozen results: [`artifacts/mera_downstream_benchmark.json`](../artifacts/mera_downstream_benchmark.json)
- Tests: [`tests/test_mera_downstream_benchmark.py`](../tests/test_mera_downstream_benchmark.py)

## Dataset

[UCI Optical Recognition of Handwritten Digits](https://archive.ics.uci.edu/dataset/80/optical+recognition+of+handwritten+digits)
(Alpaydin & Kaynak, 1998): 8×8 handwritten-digit bitmaps, i.e. exactly 64
integer coordinates in `0..16`, 10 classes. Official writer-independent split:

| Split | Samples |
|---|---:|
| `optdigits.tra` (train) | 3823 |
| `optdigits.tes` (test) | 1797 |

The script downloads the UCI zip and verifies SHA-256
`0d7b054fea010270e9b3f06411c654c5e59547732ad626381980baffe0a23fb0` before
extracting `optdigits.tra` / `optdigits.tes`.

## Pipeline

The representation is built with the **same Python helpers the SDK uses**:

1. **SSPJ sanitization** (`sspj_sanitize_vector`): `r_cut=32`,
   `sigma_perp=0.02`, fixed seed `20261216`. Coordinates 0–31 are unchanged;
   coordinates 32–63 are replaced by deterministic low-amplitude noise.
2. **MERA compression** (`mera_isometric_compress_16x`): 4 periodic
   Givens+Haar levels, `theta=0.42`, four bulk floats.

Representations compared (all fit on the training split only):

| Name | Description |
|---|---|
| `mera4_ntp` | **Actual wire payload**: 4 MERA bulk floats of the SSPJ-sanitized vector |
| `mera4_raw` | 4 MERA bulk floats of the raw vector (compression-only control) |
| `pca4_raw` | Top-4 PCA projection of raw 64-d vector (unsupervised learned 4-d linear map) |
| `lda4_raw` | Top-4 Fisher LDA projection of raw 64-d vector (supervised learned 4-d linear map) |
| `lda4_sanitized` | Top-4 LDA projection of the SSPJ-sanitized vector |
| `full32` | First 32 raw coordinates (the half SSPJ preserves) |
| `full64_sanitized` | All 64 sanitized coordinates (upper bound after SSPJ) |
| `full64` | All 64 raw coordinates (upper bound without SSPJ) |
| `text_ascii32` | Text serialization of the first 32 integer pixels, char 1–2-gram Naive Bayes |
| `text_ascii64` | Text serialization of all 64 integer pixels, char 1–2-gram Naive Bayes |

Classifiers:

- `softmax`: multinomial logistic regression, full-batch Adam (800 steps,
  `lr=0.05`, L2 `1e-4`), features standardized on train.
- `knn5`: 5-nearest-neighbour Euclidean on standardized features (nonlinear).
- `char_ngram_nb`: multinomial Naive Bayes over character unigrams+bigrams
  (Laplace `alpha=1.0`) for the two text baselines.

The text baseline is a **deterministic ASCII serialization** of the vector, not
an LLM-generated caption. It is deliberately simple, yet it still transmits
many more symbols than four floats; it is reported as a reference, not as an
upper bound on what text can do.

## Results (official test split, n = 1797)

| Representation | Features | Softmax | kNN-5 | Text NB |
|---|---:|---:|---:|---:|
| `full64` | 64 | **0.9494** ± 0.0101 | **0.9649** ± 0.0085 | — |
| `lda4_raw` | 4 | **0.8820** ± 0.0149 | 0.8798 ± 0.0150 | — |
| `full32` = `full64_sanitized` | 32 | 0.8186 ± 0.0178 | 0.8381 ± 0.0170 | — |
| `pca4_raw` | 4 | 0.7590 ± 0.0198 | 0.8108 ± 0.0181 | — |
| `lda4_sanitized` | 4 | 0.7145 ± 0.0209 | 0.7212 ± 0.0207 | — |
| `mera4_raw` | 4 | 0.6216 ± 0.0224 | 0.6761 ± 0.0216 | — |
| `text_ascii32` | text (39 chars) | — | — | 0.4786 ± 0.0231 |
| `text_ascii64` | text (71 chars) | — | — | 0.4040 ± 0.0227 |
| **`mera4_ntp`** | **4** | **0.3656 ± 0.0223** | **0.3105 ± 0.0214** | — |

Chance accuracy is 0.10. Mean energy ratios (train split):

| Quantity | Mean ratio |
|---|---:|
| SSPJ retains (vs raw 64-d energy) | 0.5020 |
| `mera4_ntp` energy vs original 64-d | 0.0638 |
| `mera4_ntp` energy vs sanitized 64-d | 0.1238 |
| `mera4_raw` energy vs original 64-d | 0.1314 |

Exact McNemar tests against `mera4_ntp` softmax (its best classifier):

| Representation | `mera4` wrong / other right | `mera4` right / other wrong | two-sided p |
|---|---:|---:|---:|
| `full64` | 1061 | 12 | 9.1e-296 |
| `lda4_raw` | 975 | 47 | 1.7e-226 |
| `full32` / `full64_sanitized` | 872 | 58 | 2.4e-187 |
| `pca4_raw` | 842 | 135 | 1.8e-125 |
| `lda4_sanitized` | 722 | 95 | 4.0e-120 |
| `mera4_raw` | 556 | 96 | 1.2e-79 |
| `text_ascii32` | 454 | 251 | 1.9e-14 |
| `text_ascii64` | 443 | 374 | 0.0173 |

## Interpretation

1. **The actual wire payload loses too much.** `mera4_ntp` reaches 36.6%
   softmax accuracy (31.1% kNN) on a 10-class task where the raw 64-d vector
   reaches 94.9–96.5%. It is significantly worse than every alternative tested,
   including both text baselines (`p < 0.05`), even though the text baselines
   are simple character n-gram models.
2. **SSPJ erasure and MERA compression both hurt, and stack.**
   - Raw MERA (`mera4_raw`, 62.2%) is already far below LDA/PCA 4-d projections
     (76–88%) and far below the full vector.
   - SSPJ then removes coordinates 32–63 (half the energy); the wire MERA
     payload drops to 36.6%, while the retained first 32 coordinates alone
     reach 81.9%.
   - `lda4_sanitized` (71.5%) shows that even the best 4-d projection of the
     sanitized vector remains far below the full vector — and the wire does not
     use a learned projection.
3. **A learned 4-float channel is materially better.** Supervised LDA to four
   floats on raw coordinates reaches 88.2% (vs 36.6% for MERA on sanitized,
   62.2% for MERA on raw). The bottleneck is not “4 floats is always useless”;
   the fixed arbitrary Givens+Haar basis and SSPJ erasure are what destroy task
   information here.
4. **Text baseline caveat.** The ASCII serialization baseline is simple and
   already beats `mera4_ntp`, but it is not an LLM caption baseline and both
   text variants remain below learned vector projections. The honest claim is
   limited to what was measured: on this dataset, with these classifiers, the
   current NTP 4-float MERA payload is not a competitive downstream
   representation.

Therefore the repository should still be read as an **authenticated 4-float
packet SDK with interpretability tooling**, not as evidence of viable “thought
transfer”. A positive result would require a task/domain where the exact
NTP payload beats text and learned projections; this benchmark does not find
one, and documents the failure with frozen code and results.

## Reproduction

```bash
# Requires NumPy; downloads the UCI zip into ~/.cache/neuralese-sdk/optdigits
PYTHONPATH=python python3 scripts/run_mera_downstream_benchmark.py --download \
  --output artifacts/mera_downstream_benchmark.json

# Unit tests (synthetic split, no network)
PYTHONPATH=python python3 -m unittest tests.test_mera_downstream_benchmark -v
```

## Limits

- One small dataset (8×8 handwritten digits, 5620 samples), not LLM hidden
  states or semantic tasks; digits are not “thoughts”.
- Two standard classifiers (linear softmax and kNN) plus char-ngram NB; no deep
  network or hyperparameter search. A tuned nonlinear model could raise all
  representation scores, but there is no reason to expect it to close a 58-point
  gap between `mera4_ntp` and `full64`.
- The text baseline is an ASCII serialization, not a natural-language caption
  produced by a language model.
- Official split only; no cross-validation or multiple seeds. Confidence
  intervals and exact McNemar tests are reported on the 1797 test samples.
- Fixed SSPJ noise seed means the erased half contributes the same constant
  noise vector for every sample under the default wire settings.
