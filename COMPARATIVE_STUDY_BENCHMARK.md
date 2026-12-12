# TreeIDS evaluation

[Reproduction commands](README.md#reproduce-the-offline-experiment) · [Local evaluation](outputs/eval.txt) · [Supervised models](outputs/baseline.json) · [Live summaries](outputs/live_summary.json)

## Experimental design

The [loader](src/data_loader.py) samples up to 1,000 rows uniformly without replacement using pandas with seed 42. For a combined input it divides the budget by the number of files, rounds down and restarts the seed for each file. Sampling is unstratified. The combined and single-file samples overlap.

Friday_Combined includes 333 rows each from Friday morning, PortScan and DDoS. Its 999 flows comprise 605 benign, 206 DDoS, 181 PortScan and 7 Bot records. We pooled all attack families, then stratified the 75/25 split with seed 42. The training set has 749 flows and the test set has 151 benign and 99 attack flows.

The [supervised benchmark](scripts/baseline_benchmark.py) fits 100 estimators per model on nine numeric features and one-hot protocol indicators. The [offline evaluation](scripts/evaluate.py) builds a separate tree from just the test flows. It bypasses the runtime traversal limit and uses local rules for all retained sessions. Labels are kept separate from the detector.

## Binary classification on the same 250 flows

| Method | Accuracy | Weighted precision | Weighted recall | Weighted F1 |
|---|---:|---:|---:|---:|
| Random Forest | 99.60% | 99.60% | 99.60% | 99.60% |
| XGBoost | 99.60% | 99.60% | 99.60% | 99.60% |
| TreeIDS adaptive pruning with local rules | 71.60% | 71.14% | 71.60% | 70.93% |

Each flow inherits its session verdict through the source IP, destination IP and destination port key. SUSPICIOUS and MALICIOUS count as alerts. BENIGN and pruned flows count as no alert. Each flow keeps its own reference label, even in a mixed session. Weighted metrics average the two class scores in proportion to class support.

| Method | True negatives | False positives | False negatives | True positives |
|---|---:|---:|---:|---:|
| Random Forest | 151 | 0 | 1 | 98 |
| XGBoost | 151 | 0 | 1 | 98 |
| TreeIDS local | 125 | 26 | 45 | 54 |

The local rules detected 54 of 99 attack flows (54.55% attack recall). Two of the 45 misses were pruned, and 43 reached the classifier. This distinction matters when interpreting the ablation.

## Host-context ablation

A source qualifies for the adaptive fan-out exception when it has at least five sessions or five distinct destination ports. The ablation keeps the protected ports and adaptive thresholds fixed. It replaces the exception with either no host check or a flat nearest-neighbor check.

FAISS IndexFlatL2 uses four standardized numeric features per unpruned session. These are destination port, flow count, total forward packets and mean duration. Standardization is within the current input. Each query requests five results, excludes itself if present and takes the first four others. The exception applies only if all four share the query source. IP addresses are used after retrieval, outside the distance calculation.

| Test condition | Sessions kept / 137 | Attack flows kept / 99 | Benign flows kept / 151 | Local weighted F1 |
|---|---:|---:|---:|---:|
| Adaptive with full host index | 112 | 97 | 128 | 70.93% |
| Adaptive with flat FAISS | 89 | 85 | 117 | 70.93% |
| Adaptive without fan-out | 61 | 57 | 117 | 70.93% |
| Fixed thresholds | 59 | 57 | 115 | 70.93% |
| No pruning | 137 | 99 | 151 | 70.93% |

Against FAISS, the full index retained 12 additional attack flows and 11 additional benign flows. The rules assigned no additional positive verdicts. Retained-set sizes differ. This comparison tests a specific numeric neighborhood and does not establish superiority over learned embeddings, host-filtered search or an LLM prompted with multiple sessions.

## Pruning before the train/test split

The denominator here is the session count in each full sample. Reduction equals (raw − retained) / raw. Neither token use nor billed cost was measured.

| Input | Raw sessions | Static kept | Static reduction | Adaptive kept | Adaptive reduction | Adaptive attack flows kept |
|---|---:|---:|---:|---:|---:|---:|
| Monday | 582 | 360 | 38.14% | 391 | 32.82% | No attacks |
| Wednesday | 343 | 212 | 38.19% | 248 | 27.70% | 377/377 |
| Friday_PortScan | 660 | 267 | 59.55% | 602 | 8.79% | 590/590 |
| Friday_DDoS | 301 | 115 | 61.79% | 257 | 14.62% | 579/579 |
| Friday_Combined | 510 | 221 | 56.67% | 423 | 17.06% | 391/394 |

Monday contains 1,000 benign flows. Wednesday contains 623 benign, 347 DoS Hulk, 18 DoS GoldenEye, 7 DoS slowloris and 5 DoS Slowhttptest flows. Friday_PortScan contains 410 benign and 590 PortScan flows. Friday_DDoS contains 421 benign and 579 DDoS flows.

## Live evidence

| Archive | Live verdicts by window | Benign | Suspicious | Malicious |
|---|---|---:|---:|---:|
| September 28, 2026 (222ec22) | 1, 10, 9 | 20 | 0 | 0 |
| October 2, 2026 (15c02eb, final run) | 1, 10, 8 | 13 | 4 | 2 |

The September archive contains two additional test records. Its 22 entries do not establish an API request count. One benign verdict carries T1046 (Network Service Discovery, Discovery). The October run has four T1046 alerts and two T1498 alerts (Network Denial of Service, Impact). Neither run verifies a T1499.002 alert. There is no matching run identifier for the previously reported live pruning counts, so the pruning table uses only reproducible CSV inputs.

The records lack injection-to-session ground truth, per-call timings, model identifiers and fallback markers. Consequently the live runs provide no reliable estimate of scenario coverage, classification F1, provider success, latency or cost. Audit timestamp gaps include processing and waiting.

## Reading and reproducing the results

In the transcript, `results` lines give the dataset, test-only flag, raw count, static count, adaptive count, adaptive count without fan-out, FAISS count and attack-flow total. In classification reports, False means benign and True means attack. The confusion matrices use that class order, with actual labels in rows.

The recorded run used Python 3.12.7, pandas 3.0.5, NumPy 2.5.3, scikit-learn 1.9.0, XGBoost 3.4.1 and faiss-cpu 1.16.1. The saved supervised prediction times cover one batch of 250 flows. No equivalent local TreeIDS timing was collected. A single random split can share hosts between partitions. These estimates do not measure unseen-host performance, operational prevalence or transfer to UNSW-NB15.
