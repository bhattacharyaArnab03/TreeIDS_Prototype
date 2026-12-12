# TreeIDS

**A vectorless, structure-aware retrieval-augmented generation framework for explainable network intrusion detection**

TreeIDS groups network flows by source IP and destination endpoint. A pruner uses host fan-out and traffic statistics to select sessions. Local rules or an optional cloud language model then assess each selected session separately. The detector uses no embedding index. The offline experiment uses FAISS as a comparison.

[Experimental results](COMPARATIVE_STUDY_BENCHMARK.md) · [Architecture and limitations](ARCHITECTURE_AND_ROADMAP.md) · [License](LICENSE)

## What the experiment found

On 250 held-out CIC-IDS2017 Friday flows, host grouping retained **97 of 99 attack flows**, compared with 85 for flat FAISS retrieval and 57 without the fan-out rule. All three policies produced **70.93% weighted F1** with the same local rules. The additional retained flows did not lead to additional alerts. Random Forest and XGBoost each scored 99.60% weighted F1 on the same test flows.

These results measure offline classification. The [live audit summary](outputs/live_summary.json) records verdict counts from two runs. It lacks the ground truth and request timing needed to calculate live F1, scenario recall or mean API latency.

## Reproduce the offline experiment

Use Python 3.12 and run commands from the repository root. Both experiments run locally without API credentials, packet capture or a live network interface.

### 1. Install dependencies

For a fresh checkout in Windows PowerShell:

```powershell
git clone https://github.com/bhattacharyaArnab03/TreeIDS_Prototype.git
Set-Location TreeIDS_Prototype
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

On Linux or macOS, create the environment with `python3.12 -m venv .venv` and activate it with `source .venv/bin/activate`. If you already have a checkout and environment, activate it and run the installation command only.

### 2. Supply the input data

Place the eight labeled [CIC-IDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) flow CSVs directly in `data/raw/`. Use the files that include **Source IP, Destination IP, Destination Port and Label**. A feature-only export without IP addresses cannot reproduce host grouping. Check the exact names in [config/config.yaml](config/config.yaml). The evaluation reads all weekday selections, even though only Friday_Combined is used for classification.

| Selection | Input files |
|---|---|
| Monday, Tuesday, Wednesday | One working-hours file per day |
| Thursday_WebAttacks, Thursday_Infiltration | Thursday morning and afternoon |
| Friday_Botnet, Friday_PortScan, Friday_DDoS | Friday morning and two afternoon files |
| Thursday_Combined, Friday_Combined | Corresponding files above, sampled separately |

### 3. Run the comparison

```powershell
python -X utf8 scripts/evaluate.py > outputs/rerun_eval.txt
python -X utf8 scripts/baseline_benchmark.py --dataset Friday_Combined --output outputs/rerun_baseline.json
```

Use a UTF-8 terminal such as PowerShell 7. Compare the results with [eval.txt](outputs/eval.txt) and [baseline.json](outputs/baseline.json). Look for `results Friday_Combined True 137 59 112 61 89 attacks 99` and the five weighted F1 values of `0.709332`. Training and prediction times vary. See the [benchmark guide](COMPARATIVE_STUDY_BENCHMARK.md) for column definitions and scoring conventions.

### Other local checks

```powershell
python main.py --mode batch --dataset Friday_Combined --llm-provider mock
python scripts/benchmark_pruning.py --dataset Friday_PortScan --output outputs/pruning_portscan.json
python scripts/cross_dataset_test.py --output outputs/cross_dataset_test_results.json
```

The first command demonstrates the normal ten-session limit. The second measures session counts and serialized tree size. The third checks the configured CIC selections with local rules. None replaces the held-out classification experiment.

## Optional cloud and live modes

The [configuration](config/config.yaml) controls the default mode, provider and capture interface. Use explicit command-line flags when comparing runs. For authorized live monitoring, Scapy is included in the Python dependencies. Windows also requires [Npcap](https://npcap.com/) and access to the intended interface.

Cloud mode sends source and destination addresses and session statistics to Groq. Use it only with data approved for that provider. Store `GROQ_API_KEY` in a local `.env` file. The optional `GROQ_PRIMARY_MODEL` and `GROQ_SECONDARY_MODEL` variables override the configured model names. A local fallback may return a verdict if a cloud attempt fails. The verdict alone cannot identify the provider.

## Repository layout

```text
TreeIDS_Prototype/
├── main.py                         Batch and live entry point
├── config/config.yaml              Dataset names and runtime settings
├── src/                            Loading, indexing, pruning, inference and audit
├── scripts/
│   ├── evaluate.py                 Host-context ablation and offline scoring
│   ├── baseline_benchmark.py       Random Forest and XGBoost
│   ├── benchmark_pruning.py        Session and tree-size comparison
│   ├── cross_dataset_test.py       Configured dataset checks
│   ├── demo_phase2_live.py         Controlled loopback demonstration
│   └── attack_simulator.py         Test fixture for the demonstration
├── outputs/
│   ├── eval.txt                    Offline evaluation transcript
│   ├── baseline.json               Supervised scores and split
│   └── live_summary.json           Aggregate historical verdicts
├── requirements.txt
├── ARCHITECTURE_AND_ROADMAP.md
└── COMPARATIVE_STUDY_BENCHMARK.md
```

## Handling output files

Keep raw flows, processed trees and session logs local. The runtime can write IP addresses, ports and model output to `data/processed/` and `outputs/`. Git ignores new files in those directories except the three named research summaries. Review those summaries before replacing them. Older Git revisions can still contain raw logs. Removing a file from the current branch does not erase prior copies.
