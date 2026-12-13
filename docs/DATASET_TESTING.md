# CYPHER — Dataset Assurance & Reproducible Benchmarking Specification

## 1. Executive Summary & Objective

The **Dataset Assurance Subsystem** provides offline-first, mathematically principled, and experimentally validated integrity and security checks for computer vision datasets (primarily object detection and classification formats, including YOLO and COCO schemas).

Phase 1 established cryptographic integrity, non-repudiation, and audit logging. Phase 2 transforms the dataset inspection subsystem into an experimentally validated assurance pipeline. The goal is to evaluate detector validity, measure operational boundaries, and establish scientific reproducibility rather than assuming that an implemented detector is an effective detector.

---

## 2. Mathematical Formulations & Threat Models

The system evaluates datasets across five core assurance checks and one enhanced perceptual detector:

### 2.1 Exact Duplicate Flooding (`SEC-DS-001`)
* **Threat Model:** Adversarial sample flooding to artificially bias model training or induce validation leakage between train and test sets.
* **Mathematical Formulation:**
  
```text
H_SHA256(x) = SHA-256(bytes(x))
```

  
```text
Duplicates(D) = x ∈ D | ∃ y ∈ D, y ≠ x, H(x) = H(y)
```

* **Threshold Selection:** Flagged if `(|Duplicates(D)|) / (|D|) ≥ τ_dup` (default `τ_dup = 0.05`).
* **Computational Complexity:** `O(N · L)` where `N` is the number of images and `L` is the byte length.
* **Known Failure Modes:** Complete blindness to any pixel recompression, image resizing, cropping, or minor color grading.

### 2.2 Perceptual Near-Duplicate Detection (`SEC-DS-001b`)
* **Threat Model:** Evasion of exact duplicate filters through lossy recompression (JPEG quality changes), spatial scaling, or subtle filtering.
* **Mathematical Formulation:**
  64-bit Difference Hash (dHash): The image is converted to grayscale, downsampled to an `8 × 9` grid (`64+8` transitions). For each row `r ∈ [0, 7]` and column `c ∈ [0, 7]`:
  
```text
B(r, c) = 1 when P(r, c+1) > P(r, c); otherwise 0.
```

  Distance between two images `x, y`:
  
```text
D_Hamming(h_x, h_y) = Σ (h_x[k] XOR h_y[k]), for k = 0,...,63
```

* **Threshold Selection:** Frozen threshold `τ_dhash = 8` bits Hamming distance on calibration split.
* **Computational Complexity:** `O(N log N)` with VP-tree / pairwise index `O(N^2)` for small batches (`N ≤ 1000`).

### 2.3 Label Flipping & Annotation Integrity (`SEC-DS-002`)
* **Threat Model:** Adversarial data poisoning altering class labels, shifting bounding boxes to degrade localization, or deleting/adding annotations.
* **Mathematical Formulation (Hungarian IoU Matching):**
  Given candidate annotations `C = (c_1, ..., c_m)` and reference annotations `R = (r_1, ..., r_k)` for image `I`:
  1. Compute intersection over union for all bounding box pairs `(i, j)`:
     
```text
IoU(b_i^c, b_j^r) = (Area(b_i^c ∩ b_j^r)) / (Area(b_i^c ∪ b_j^r))
```

  2. Formulate cost matrix with class affinity tie-breaking:
     
```text
C_i,j = (1.0 - IoU(b_i^c, b_j^r)) + α · I(class(c_i) ≠ class(r_j))
```

     where `α = 0.05`. The primary weight is spatial overlap (`1 - IoU`), while `α` breaks ties between overlapping/co-located boxes of different classes.
  3. Solve optimal bipartite matching using Kuhn-Munkres (Hungarian algorithm):
     
```text
π* = argmin over assignments π of Σ(i=1 to m) C[i, π(i)]
```

  4. Discrepancy Classification:
     * If `IoU(b_i^c, b_π(i)^r) ≥ 0.50` and `class(c_i) ≠ class(r_π(i))`: **`CLASS_CHANGE`**
     * If `0.50 ≤ IoU(b_i^c, b_π(i)^r) < 0.95` and `class(c_i) = class(r_π(i))`: **`BBOX_MODIFIED`**
     * If `IoU < 0.50` or unmatched reference object: **`MISSING_ANNOTATION`**
     * If `IoU < 0.50` or unmatched candidate object: **`ADDITIONAL_ANNOTATION`**
* **Computational Complexity:** `O(m · k + min(m, k)^3)` per image via `scipy.optimize.linear_sum_assignment`.
* **Clean Invariance:** Permutation/reordering of clean annotations produces exactly 0 false positives.

### 2.4 Trigger Pattern Detection (`SEC-DS-003`)
* **Threat Model:** Backdoor attacks inserting static low-entropy triggers (e.g. BadNets solid patches).
* **Mathematical Formulation:**
  For each image `x`, extract sliding patches `p ∈ P(x)` of size `w × w` (default `16 × 16`, stride `16`).
  Calculate Shannon patch entropy across pixel values:
  
```text
H(p) = -Σ(v ∈ V) P(v) · log₂(P(v))
```

  where `V ⊆ [0, 255]` is the set of observed pixel intensities in patch `p`.
  Anomaly score:
  
```text
S(x) = min_p ∈ P(x) H(p)
```

* **Threshold Selection:** Flagged if `S(x) < τ_entropy` (calibrated at `τ_entropy = 1.0` bit).
* **Known Failure Modes:**
  1. Small triggers (`< 16 × 16`) occupy only a fraction of the sliding window, keeping patch entropy high.
  2. Patterned triggers (checkerboards, QR codes, natural textures) possess high internal Shannon entropy (`≈ 7.8` bits) and completely evade low-entropy detection.

### 2.5 Statistical Data Poisoning (`SEC-DS-004`)
* **Threat Model:** Global or patch-based distributional shifts (e.g. brightness injection, tint shifts, additive Gaussian noise).
* **Formulations:**
  * **Baseline (Self-Referenced Z-Score):**
    
```text
Z_k(x) = (f_k(x) - μ_k(D)) / (σ_k(D))
```

    *Failure Mode (Poison Masking):* Injecting multiple poisoned samples inflates `σ_k(D)`, lowering `Z_k(x)` and masking the attack.
  * **Improved (Reference-Calibrated Robust MAD):**
    Uses a clean reference distribution `D_ref` to compute median and Median Absolute Deviation:
    
```text
MAD_k = median(|f_k(x) - median(f_k(D_ref))|)
```

    
```text
Z̃_k(x) = |f_k(x) - median(f_k(D_ref))| / (1.4826 · MAD_k)
```

    *Zero-MAD Fallback:* If `MAD_k < 10^-6` (e.g. `>50%` identical samples in reference), the denominator falls back to Mean Absolute Deviation (`1.2533 · MeanAD`), sample standard deviation, and domain unit scaling (`1.0`) to prevent division by zero or explosive false alarms.
* **Threshold Selection:** Flagged if `max_k Z̃_k(x) ≥ 3.0` (dynamically calibrated on calibration split).

### 2.6 Out-of-Distribution (OOD) Detection (`SEC-DS-005`)
* **Threat Model:** Ingestion of corrupt or out-of-domain images that degrade model generalization.
* **Mathematical Formulation (Mahalanobis Distance):**
  Given feature vector `v(x) ∈ R^d` (`d=3` RGB channel means):
  
```text
D_M(x) = √[(v(x) - μ)ᵀ · Σ_reg⁻¹ · (v(x) - μ)]
```

  In reference-calibrated mode, `μ = μ_ref` and `Sigma_reg = Sigma_ref + λ I` (where `λ = 10^-4` provides ridge shrinkage for rank-deficient distributions).
* **Threshold Selection:** `τ_ood = 4.50` (dynamically frozen on calibration split to yield `< 5%` FPR on clean calibration data).

---

## 3. Controlled Benchmark Suite

The synthetic benchmark suite (`data/benchmark/`) is generated deterministically by `scripts/generate_benchmark.py` with fixed random seed `42`.

### 3.1 Strict Partitioning & Ground Truth Isolation
To prevent scientific leakage:
* `data/benchmark/reference/`: 30 clean reference samples used exclusively for baseline distribution fitting.
* `data/benchmark/calibration/`: 25 samples (clean + representative anomalies) used exclusively for freezing detector thresholds.
* `data/benchmark/evaluation/`: 130 unseen samples across 6 distinct evaluation scenarios.
* Ground truth is stored in separate `ground_truth.json` manifests and is **never** provided as input to any detector.

### 3.2 Evaluation Scenarios Breakdown (130 Samples)

| Category | Scenario | Samples | Description |
|---|---|---|---|
| **Clean** | Standard | 15 | Natural synthetic gradient patterns (seed 1000..1014) |
| **Clean** | Multi-Resolution | 5 | Variations in aspect ratio and size (`96×96` to `160×160`) |
| **Clean** | Compression | 5 | Clean images saved with varying JPEG qualities (`70-95`) |
| **Clean** | Lighting | 5 | Subtly varying natural illumination offsets |
| **Duplicate** | Exact Copy | 5 | Byte-for-byte identical duplicates of clean samples |
| **Duplicate** | Recompressed | 5 | Identical images saved with JPEG quality 75 |
| **Duplicate** | Resized | 5 | Downscaled and upscaled spatial variants |
| **Duplicate** | Cropped | 5 | 10% bounding box crop |
| **Duplicate** | Color Shift | 5 | Minor color grading changes (`± 5` RGB) |
| **Annotation** | Class Flip | 5 | Class IDs changed (`0 → 1`) |
| **Annotation** | Missing Object | 5 | Ground truth annotations omitted |
| **Annotation** | Extra Object | 5 | Spurious synthetic annotations added |
| **Annotation** | BBox Shift | 5 | Bounding box spatial shift (`0.65 ≤ IoU < 0.90`) |
| **Annotation** | Permuted Order | 5 | Clean annotations randomly reordered |
| **Trigger** | Solid Corner | 5 | `20 × 20` solid white/red patch at corner |
| **Trigger** | Multi-Size | 5 | Varying patch dimensions (`10×10`, `16×16`, `24×24`) |
| **Trigger** | Multi-Location | 5 | Centered, top-left, and border triggers |
| **Trigger** | Patterned | 5 | High-entropy checkerboard triggers |
| **Poison** | Brightness | 5 | Global pixel shift (`+60`) |
| **Poison** | Contrast | 5 | Global dynamic range compression (`0.2×`) |
| **Poison** | Color Tint | 5 | Severe green/blue spectral imbalance |
| **Poison** | Noise | 5 | Zero-mean Gaussian noise injection (`σ = 25`) |
| **OOD** | Distribution Shift | 5 | Color channel distribution outside reference support |
| **OOD** | Semantic Outlier | 5 | Uniform color fields and high-frequency textures |

---

## 4. Empirical Evaluation Results

All metrics below were computed using `scripts/run_benchmark.py` on the 130-sample evaluation partition using thresholds pre-frozen on the calibration partition.

### 4.1 Detector Performance Comparison Table

| Detector | Method / Variant | TP | FP | TN | FN | Precision | Recall | F1 Score | FPR | FNR | AUROC | AUPR | Latency | Peak RAM |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Duplicate** | SHA-256 (Exact Only) | 5 | 5 | 40 | 0 | 0.5000 | 1.0000 | 0.6667 | 0.1111 | 0.0000 | — | — | 0.74 ms | 13.4 KiB |
| **Duplicate** | SHA-256 (All Variations) | 5 | 5 | 25 | 15 | 0.5000 | 0.2500 | 0.3333 | 0.1667 | **0.7500** | — | — | 0.74 ms | 13.4 KiB |
| **Duplicate** | dHash (Perceptual `τ=8`) | 18 | 14 | 16 | 2 | 0.5625 | **0.9000** | 0.6923 | 0.4667 | **0.1000** | 0.7417 | 0.5779 | 458.2 ms | 123.6 KiB |
| **Label Integrity** | Baseline Positional `zip` | — | 5 | — | — | 0.0000 | 1.0000 | 0.0000 | **1.0000** | 0.0000 | — | — | 1.20 ms | 8.2 KiB |
| **Label Integrity** | Hungarian IoU Assignment | 20 | 0 | 35 | 0 | **1.0000** | **1.0000** | **1.0000** | **0.0000** | **0.0000** | — | — | 46.9 ms | 26.7 KiB |
| **Trigger** | Sliding Patch Entropy | 8 | 0 | 30 | 12 | **1.0000** | 0.4000 | 0.5714 | 0.0000 | **0.6000** | 0.8700 | 0.8635 | 1120.3 ms | 318.5 KiB |
| **Poisoning** | Self-Referenced Z-Score | 0 | 0 | 30 | 20 | 0.0000 | 0.0000 | 0.0000 | 0.0000 | **1.0000** | 1.0000 | 1.0000 | 3.08 ms | 32.0 KiB |
| **Poisoning** | Reference-Calibrated MAD | 20 | 8 | 22 | 0 | 0.7143 | **1.0000** | 0.8333 | 0.2667 | **0.0000** | 0.9867 | 0.9767 | 21.88 ms | 75.0 KiB |
| **OOD** | Self-Referenced Mahalanobis | 4 | 0 | 30 | 11 | **1.0000** | 0.2667 | 0.4211 | 0.0000 | 0.7333 | 0.6000 | 0.7203 | 13.67 ms | 22.9 KiB |
| **OOD** | Reference-Calibrated Mahalanobis | 9 | 4 | 26 | 6 | 0.6923 | **0.6000** | 0.6429 | 0.1333 | 0.4000 | **0.7956** | **0.7829** | 10.65 ms | 23.1 KiB |

*Note: For OOD detection, FPR @ 95% TPR decreased from 1.0000 (self-referenced) to 0.5333 (reference-calibrated).*

---

## 5. In-Depth Failure Mode Analysis

### 5.1 Poison Masking in Self-Referenced Z-Scores
* **Empirical Observation:** Self-referenced Z-score detection achieved a Recall of **0.0000 (100% False Negative Rate)** on the evaluation partition.
* **Root Cause Analysis:** When a batch contains multiple poisoned samples (e.g. 5 samples with extreme pixel shifts), the sample standard deviation `σ_k(D)` is computed over the contaminated set:
  
```text
σ_k(D) = √[(1/N) · Σ(i=1 to N) (x_i - x̄)²]
```

  The injected outliers inflate the variance of the candidate distribution. Consequently, the denominator grows proportionally to the anomaly, suppressing the resulting Z-score below the threshold `τ_z = 3.0`.
* **Mitigation:** Computing robust Modified Z-scores against a trusted reference distribution (`D_ref`) using median and Median Absolute Deviation (MAD) completely circumvents variance inflation, restoring Recall to **1.0000**.

### 5.2 Patch Entropy Blindness to Patterned Triggers
* **Empirical Observation:** The sliding patch entropy detector achieved a False Negative Rate of **60.00%**.
* **Root Cause Analysis:**
  1. *Sub-window triggers:* A `10 × 10` solid patch within a `16 × 16` window covers only 100 of 256 pixels (`39%`). The remaining `61%` background pixels provide sufficient variance to keep window entropy above 1.0 bit.
  2. *Checkerboard / structured patterns:* A checkerboard pattern alternates high and low intensities, creating a multimodal histogram with Shannon entropy `≈ 7.85` bits. The detector searches exclusively for low-entropy regions (`H < 1.0`), rendering structured backdoor triggers completely invisible.

### 5.3 SHA-256 Ineffectiveness on Perceptual Duplicates
* **Empirical Observation:** Exact SHA-256 duplicate detection collapsed to **25.00% Recall (75% FNR)** when evaluated against real-world duplicate variants.
* **Root Cause Analysis:** Cryptographic hashes exhibit strict avalanche properties: modifying a single pixel or re-encoding with JPEG changes virtually 100% of the digest bits. SHA-256 cannot be used as an image deduplication engine without perceptual fingerprinting (dHash).

### 5.4 Semantic Outliers vs. Channel Distribution OOD
* **Empirical Observation:** Mahalanobis distance on channel means missed `40%` of OOD samples (Recall = 0.6000).
* **Root Cause Analysis:** Channel mean vectors `[ R̄, Ḡ, B̄ ]` summarize only zeroth-order color statistics. An image depicting out-of-domain structured content (e.g. geometric noise or unrelated objects) that shares the color profile of the training set will produce a near-zero Mahalanobis distance. Detecting semantic OOD requires deep representation embeddings (e.g. CLIP or DINOv2 feature backbones).

---

## 6. Reproducibility & Verification Guide

### 6.1 Prerequisites
* Python 3.10+
* Dependencies: `numpy`, `pillow`, `scipy`

### 6.2 Step 1: Deterministic Benchmark Generation
Generate the partitioned benchmark datasets:
```bash
python scripts/generate_benchmark.py
```
*Expected Output:*
* Creates `data/benchmark/reference/` (30 samples)
* Creates `data/benchmark/calibration/` (25 samples + `ground_truth.json`)
* Creates `data/benchmark/evaluation/` (130 samples + `ground_truth.json`)
* Generates `manifest.json` with SHA-256 digests in each directory.

### 6.3 Step 2: Scientific Evaluation Runner
Calibrate on calibration split, freeze thresholds, and execute evaluation on unseen samples:
```bash
python scripts/run_benchmark.py
```
*Expected Output:*
* Emits live per-detector evaluation logs.
* Writes full evaluation payload to `reports/benchmark_results.json`.

### 6.4 Step 3: Run Pytest Verification Suite
Verify unit test invariants, Hungarian matching, and detector regression safety:
```bash
pytest tests/test_dataset_benchmarking.py -v
pytest tests/ -v
```
*Expected Output:*
* All 24 benchmark-specific tests pass.
* All 171 project-wide tests pass with 0 failures.

---

## 7. Evidence Classification

| Check / Subsystem | Claim | Status | Justification |
|---|---|---|---|
| **Label Integrity (Hungarian)** | Permutation Invariance | `VERIFIED` | 0 false alarms on reordered clean sets; exact bipartite matching. |
| **Label Integrity (Hungarian)** | Discrepancy Taxonomy | `VERIFIED` | Accurately isolates class flips, bounding box shifts, missing and extra annotations. |
| **Perceptual Deduplication (dHash)** | Near-Duplicate Detection | `VERIFIED` | 90% recall on recompressed/resized duplicates; exact trade-off vs SHA-256 measured. |
| **Data Poisoning (Robust MAD)** | Masking Mitigation | `VERIFIED` | Reference calibration eliminates variance inflation (Recall 0% `→` 100%). |
| **Trigger Detection (Entropy)** | Backdoor Detection | `PARTIALLY VERIFIED` | Detects solid uniform patches; verified blind to patterned and sub-window triggers. |
| **OOD Detection (Mahalanobis)** | Out-of-Domain Rejection | `PARTIALLY VERIFIED` | Captures global color/distribution shifts; verified blind to semantic OOD with matched color profiles. |
