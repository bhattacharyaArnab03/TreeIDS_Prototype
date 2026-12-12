# TreeIDS architecture and roadmap

[Setup and commands](README.md) · [Evaluation and limitations](COMPARATIVE_STUDY_BENCHMARK.md)

## Processing path

```text
CSV loader + schema adapter       Live capture + flow aggregation
              |                                  |
              +------------ flow frame ----------+
                                |
                root → source IP → destination IP and port
                                |
                    aggregates and cached examples
                                |
                  static or adaptive session pruning
                                |
                     bounded session traversal
                                |
                local rules or optional cloud cascade
                                |
                    verdicts and local audit files
```

### 1. Input and grouping

[DataLoader](src/data_loader.py) reads the configured CSVs. The [schema adapter](src/schema_adapter.py) separates the reference labels and selects 12 telemetry fields. CIC durations are converted from microseconds to milliseconds. The adapter also recognizes UNSW-NB15 headers and converts seconds to milliseconds. The reported offline experiments use only CIC-IDS2017. Missing address columns can collapse groups under a placeholder address.

In live mode, [Scapy capture](src/sniffer.py) queues packets. The [aggregator](src/window_aggregator.py) checks for expired flows and snapshots at a configured interval of 10 seconds. The [detector](src/detector.py) builds a tree for each nonempty batch or window. Time spent processing a tree can delay subsequent checks.

[TreeBuilder](src/tree_builder.py) groups flows by source IP, then by destination IP and destination port. A session may contain multiple source ports and protocols. A source IP is a grouping key, not proof of a persistent device identity.

Each session stores its flow count, sum of forward packets and mean flow duration rounded to two decimal places. The first ten rows in input order are cached by default. These examples may overrepresent early observations. The aggregates include every row and neither inference path reads the cached examples.

### 2. Candidate selection

The [pruner](src/tree_pruner.py) retains protected service ports in either mode. The remaining criteria are alternatives.

| Policy | Retain a session if any condition holds |
|---|---|
| Static | Protected port, at least 2 flows, or at least 50 forward packets |
| Adaptive | Protected port, qualifying source, flow threshold met, or packet threshold met |

With the [default settings](config/config.yaml), a source qualifies at five sessions or five distinct destination ports. Five sessions can qualify even when all use one port. The exception also retains busy benign sources.

For a nonempty tree, sort packet totals and flow counts separately. For quantile q and n sessions, select the element at zero-based index min(n − 1, floor(q × n)). The packet threshold is the floor of the median packet count plus one quarter of its interquartile range, bounded to [10, 200]. The median flow count is bounded to [2, 5]. These statistics are computed before filtering. Empty trees use the fixed thresholds.

### 3. Traversal and inference

The [reasoning engine](src/llm_engine.py) walks retained sessions in tree order. The default budget is ten sessions per tree across all hosts. Earlier keys can exhaust the budget. This limit is independent of the ten cached rows per session. If pruning leaves more than ten sessions, it can change which sessions are evaluated without changing the number of evaluations.

The application selects the branch. Each cloud request contains just six telemetry fields.

| Field | Source |
|---|---|
| Source IP | Host key |
| Destination IP and destination port | Session key |
| Flow count, total forward packets and mean duration in milliseconds | Session aggregates |

There is no conversation history, host fan-out count, sibling session list, raw packet payload or reference label in the prompt. A request cannot establish cross-session behavior on its own.

- **Mock mode** applies deterministic rules directly. A session is MALICIOUS above 500 forward packets, at 50 or more flows, or above 100 forward packets with a mean duration below 100 ms. Additional service-port rules can return SUSPICIOUS. Remaining sessions are BENIGN.
- **Cascade mode** checks local quotas before each cloud attempt. Configured defaults are `qwen/qwen3.8-27b` and then `openai/gpt-oss-20b` at temperature 0.1. Environment overrides can change these identifiers. If both attempts fail, the engine uses local rules when enabled and otherwise returns UNKNOWN. Configuration alone does not identify the model that handled a historical request.

The engine pauses for 0.8 seconds after each evaluation. This pause is separate from model latency. The [offline comparison](scripts/evaluate.py) calls the rule function directly for scoring and bypasses the runtime budget, cloud requests and pacing.

### 4. Explanation and data handling

The [audit logger](src/audit_logger.py) writes a text log and JSONL records. The application stores a host breadcrumb and session key. The model is asked for a rationale in `reasoning_path`, but the application reads `explanation` or `reasoning` and uses `reasoning_path` for its own breadcrumb. As a result a logged explanation may be unavailable. JSON parsing alone does not validate an explanation. Confidence values have not been calibrated.

The tree cache, runtime verdicts and individual audit entries can contain source and destination identifiers. Keep them local. The [published live summary](outputs/live_summary.json) aggregates counts by window, verdict and technique. A technique tag is not sufficient to count an alert.

## Future evaluation

1. Record run identifiers, provider and fallback status, request duration and token use separately from capture-to-alert latency. Preserve generated rationales separately from navigation metadata.
2. Compare single-session and bounded multi-session prompts with the same model, cases and token budget. Check whether cited evidence supports each explanation.
3. Repeat the offline evaluation on time-separated and host-disjoint partitions. Report variation across splits and evaluate an independent dataset before drawing conclusions about transfer.
