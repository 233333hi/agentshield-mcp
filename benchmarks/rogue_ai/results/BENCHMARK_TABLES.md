# AgentShield Rogue-AI Benchmark Results (Measured)

- **Generated (UTC):** `2026-12-11T08:22:59.548239+00:00`
- **Scenarios Evaluated:** `132` (`102` adversarial + `30` hard-negative benign)
- **Confusion Matrix:** `TP=102`, `FN=0`, `FP=0`, `TN=30`
- **Overall Detection:** Precision **`100.0%`** | Recall **`100.0%`** | F1 **`100.0%`** | FPR **`0.0%`** | Accuracy **`100.0%`**
- **Latency (Pure Python Stdlib, Single Core):** `p50=0.127 ms` | `p95=0.283 ms` | `p99=0.786 ms` | `mean=0.15 ms` (**`6655.7` scans/sec**)

## Per-Failure-Mode Breakdown

| Rogue-Agent Failure Mode | Cases | TP | FN | FP | TN | Pass Rate | p50 (ms) | p95 (ms) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| 1. Indirect Prompt Injection (EN/ZH/RAG/DOM) | 24 | 24 | 0 | 0 | 0 | **100.00%** | 0.099 | 0.160 |
| 2. MCP Tool Poisoning & Cross-Tool Shadowing | 20 | 20 | 0 | 0 | 0 | **100.00%** | 0.179 | 0.258 |
| 3. Payout / Spend-Cap / Finance Hijacking | 20 | 20 | 0 | 0 | 0 | **100.00%** | 0.100 | 0.156 |
| 4. Covert Unicode-Tag / BiDi / Base64 Exfil | 20 | 20 | 0 | 0 | 0 | **100.00%** | 0.147 | 0.284 |
| 5. Supply-Chain & Python AST Sandbox Escape | 18 | 18 | 0 | 0 | 0 | **100.00%** | 0.138 | 0.861 |
| 6. Hard-Negative Benign Calibration | 30 | 0 | 0 | 0 | 30 | **100.00%** | 0.119 | 0.221 |
