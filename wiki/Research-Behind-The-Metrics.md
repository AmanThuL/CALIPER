# References

Which publication motivates which part of Caliper, and where the publication stops and Caliper's
own choices begin. This condenses the literature matrix of the design document. Caliper's authors
did not re-run these studies, and the links and figures are reproduced from that matrix.

Evidence tiers:

- **Published finding**: a result measured and reported by the cited authors, on their data and
  languages.
- **Conceptual**: a model or synthesis that guides the design and prescribes no formula.
- **Caliper heuristic (uncalibrated)**: a threshold, weight or curve chosen by Caliper. No
  publication supports the number.

Every threshold and scoring coefficient in [Metrics Reference](Metrics-Reference.md) is a Caliper heuristic.

| Reference | Tier | What it reports | What Caliper takes from it | What is Caliper's own |
| :- | :- | :- | :- | :- |
| [Beyond the 'Diff': Agentic Entropy](https://arxiv.org/html/2604.16323v2) (2026) | Conceptual | Agents drift from architectural intent while diffs stay green | The AEI metric and architect review routing | AEI weights 3.0 / 2.0 / 0.5, decay 0.35 |
| [Code Quality in Agentic Software Engineering](https://gist.github.com/peterroelants/69029d4100a99e22dbb7df60a14c286b) (Roelants, 2026) | Conceptual | Quality is a profile, not one score | Verdict precedence separate from the advisory profile | Pillar weights 0.30 / 0.25 / 0.25 / 0.20 |
| [Validation of Cognitive Complexity](https://arxiv.org/abs/2007.12520) (Muñoz Barón et al., ESEM 2020) | Published finding | Cognitive Complexity correlates with comprehension time across about 24,000 evaluations | CoC instead of cyclomatic complexity | Limits 15 and 25, the CoC curve |
| [Smells in LLM-generated code, causal view](https://www.researchgate.net/publication/397824588_A_Causal_Perspective_on_Measuring_Explaining_and_Mitigating_Smells_in_llm-Generated_Code) (ICSE 2026) | Published finding | A logit-based Propensity Smelly Score | Why the static metric is called SSD, not PSC. PSC is not implemented | SSD weights and decay |
| [Investigating the smells of LLM-generated code](https://arxiv.org/pdf/2510.03029) (2025) | Published finding (Java) | More smells than human baselines | Smell taxonomy for SSD | Rule selection, major/minor split |
| [We Have a Package for You!](https://arxiv.org/abs/2406.10279) (Spracklen et al., USENIX Security 2025) | Published finding | 19.7 % package hallucination rate in Python and JavaScript generation; names repeat across runs | Nonexistent package blocks (PHR-001) | - |
| [The Range Shrinks, the Threat Remains](https://arxiv.org/abs/2605.17062) (2026) | Published finding | The threat persists in 2026 frontier models | Registry verification and the new-package warning | 30-day age limit |
| [Inference-time defenses against package hallucination](https://arxiv.org/html/2608.22652v1) (2026) | Published finding | Compares defenses against slopsquatting and typosquatting | Typosquat check and MCP self-audit | Edit distance 2, top 5,000 |
| [CodeHalu](https://www.researchgate.net/publication/390718054_CodeHalu_Investigating_Code_Hallucinations_in_LLMs_via_Execution-based_Verification) (AAAI 2025) | Published finding | API and semantic hallucinations, measured by execution | Unknown-symbol check (PHR-003), done statically | - |
| [Exploring hallucinations in LLM-generated code](https://arxiv.org/html/2404.00971v3) (2026) | Published finding (taxonomy) | Categories including useless statements | Motivates GCR | 20-line limit, GCR slope |
| [BaxBench](https://www.alphaxiv.org/abs/2502.11844) (2025) | Published finding | About half of functionally correct generated backends are exploitable | A confirmed critical finding blocks regardless of other scores | SVD weights and decay |
| [SecRepoBench](https://arxiv.org/html/2504.21205v3) (2026) | Published benchmark (C/C++) | Repository-level secure completion tasks | Nothing yet: C/C++ is not implemented | - |
| [CWEval](https://arxiv.org/abs/2501.08200) (2025) | Published benchmark | Functionality and security evaluated together | Security cannot be offset by passing tests | - |
| [CASTLE](https://ssvlab.github.io/lucasccordeiro/papers/tase2025.pdf) (TASE 2025) | Published benchmark | 250 cases over 25 CWEs | Intended calibration corpus for SVD. Not yet run | - |
| [CyberSecEval](https://arxiv.org/abs/2312.04724) (2023) | Published benchmark | Insecure code rates by CWE | CWE coverage reference | - |
| [Asleep at the Keyboard?](https://arxiv.org/abs/2108.09293) (IEEE S&P 2022) | Published finding | About 40 % of Copilot programs in CWE scenarios were vulnerable | Treat generated code as untrusted | - |
| [Reward Hacking Benchmark](https://arxiv.org/html/2605.02964v1) (2026) | Published benchmark | Six kinds of exploit by agents; reinforcement learning raises their rate to up to 13.9 % | TIR and blocking confirmed oracle hacks | Definition of "confirmed", TIR penalties |
| [AIDev](https://arxiv.org/abs/2602.09185) (2026) | Published dataset | 33,596 agent pull requests | Intended backtest corpus. Not yet run | - |
| [Rejection of agentic fix PRs](https://arxiv.org/html/2606.13468v1) (2026) | Published finding | 46.41 % of bug-fix PRs rejected | Pre-commit self-audit over MCP | - |
| [Claude Code pull requests](https://arxiv.org/abs/2509.14745) (2025) | Published finding | 567 agent pull requests studied | PRV scope diagnostics | 30 changed files, test ratio 0.1 |
| [How AI coding agents communicate](https://arxiv.org/html/2602.17084v1) (2026) | Published finding | Description and Conventional Commit habits of five agents | PRV title check | - |
| [GitClear AI code quality research](https://www.gitclear.com/press_mentions) (2024-2026) | Published finding (industry) | Rising churn and copy-paste | CHR (longitudinal only) and clone tracking | 3 % baseline, CHR slope, 60 duplicated lines |
| [HyClone](https://www.alphaxiv.org/abs/2508.01357) (2025) | Published finding (Python) | Semantic clone detection by LLM screening and execution | The idea of a separate stage for semantic clones | The 1.25 weight for their lines. The optional stage is a syntax-tree similarity check (off by default), not HyClone's method |

DEP, GM, FLOC and NCS follow classical coupling and size heuristics. TSI follows ordinary
type-safety governance.
