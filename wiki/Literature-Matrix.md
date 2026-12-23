> **The original literature matrix (v1.1, December 2026)**, companion to the
> [design document](Design-Document.md). For a shorter version by metric, see
> [Research Behind the Metrics](Research-Behind-The-Metrics.md).

**Version:** 1.1 (Revised Post-Design Review)

**Date:** December 22, 2026

**Purpose:** Evidence-tier classification, paper-to-metric traceability, and annotated bibliography for the Caliper SDD v1.1.

# 1. Evidence-Tier Classification Policy

To prevent conflating published academic results with uncalibrated engineering choices, every entry in this matrix distinguishes three evidence tiers:

- **Published Empirical Finding:** Quantitative results directly measured and reported by the cited authors on their stated dataset/language scope.

- **Conceptual / Synthesis Framework:** Theoretical models or evidence-led syntheses (e.g., *Agentic Entropy*, *Quality is a Profile*) that guide Caliper's architecture without prescribing numerical formulas.

- **Caliper Design Heuristic (Uncalibrated):** Specific thresholds, weights, and advisory scoring curves chosen by Caliper for v1.1 (e.g., CoC > 15, AEI penalty weights, SSD decay rate) that require shadow-mode calibration on real repositories before CI enforcement.

# 2. Paper-to-Metric Traceability Matrix

| Reference & Venue | Evidence Tier | Published Finding / Scope | Caliper Operationalization & Heuristic Boundary |
| :- | :- | :- | :- |
| **Beyond the 'Diff'** (arXiv:2604.16323, Apr 2026) | Conceptual Framework | Defines Agentic Entropy, Agentic Technical Debt, and Cognitive Debt; characterizes local-correctness vs. global-architecture drift and legacy semantic fragility. | Motivates AEI and senior architectural REVIEW routing. Specific AEI weights (3.0 / 2.0 / 0.5) are Caliper design heuristics, not published constants. |
| **Code Quality in Agentic SE v1.26** (Roelants / Codex, Aug 2026) | Evidence-Led Synthesis | Argues "Quality is a profile, not a score"; identifies 5 pitfalls of scalar quality averages and recommends executable constraints and outcome-driven feedback. | Establishes Caliper's strict verdict precedence (BLOCK -> INCOMPLETE -> REVIEW -> PASS) separate from the secondary advisory 4-axis profile. |
| **A Causal Perspective on Smells in LLM Code** (ICSE '26, Apr 2026) | Published Empirical (Logit-Based) | Introduces Propensity Smelly Score (PSC) using model output token probabilities/logits and causal analysis of smell generation. | Static analyzers cannot compute logit-based PSC. Caliper renames its static metric to SSD (Static Smell Density) and reserves PSC strictly for optional offline model-eval harnesses. |
| **Investigating The Smells of LLM Generated Code** (arXiv:2510.03029, Oct 2025) | Published Empirical (Java) | Evaluates Java programs via scenario-based comparison against human baselines (reporting elevated smell rates vs. human code). Note: the 142,817 smell count across 13 types cited in the paper belongs to prior literature it reviews. | Informs SSD static smell taxonomy. Cross-language thresholds in Caliper are design heuristics pending calibration. |
| **Empirical Validation of Cognitive Complexity** (ESEM '20, arXiv:2007.12520) | Published Empirical Meta-Analysis | Meta-analyzes ~24,000 human understandability evaluations across 427 snippets; validates Cognitive Complexity's positive correlation with comprehension time and subjective understandability. | Motivates CoC over flat Cyclomatic Complexity. Caliper's T_CoC = 15 threshold and monotonic exponential curve (5\*exp(-0.45\*R_CoC)) are Caliper design heuristics. |
| **We Have a Package for You!** (USENIX Security '25, arXiv:2406.10279) | Published Empirical | Evaluates 1,152,000 package prompts across Python and JS; finds ~19.7% hallucination rate and 43% deterministic repetition across 10 runs (58% repeated >1x), enabling slopsquatting. | Justifies PHR non-existent package detection as a BLOCK verdict rule. |
| **The Range Shrinks, the Threat Remains** (arXiv:2605.17062, May 2026) | Published Empirical | Replicates Spracklen et al. on 5 frontier 2026 models over 199,840 Python/JS generations; 23 suggested package names previously hosted malware and 1 was registered post-run. | Justifies live/offline bloom-filter registry verification and 30-day new-package risk warnings in PHR. |
| **Inference-Time Defenses vs. Package Hallucination** (arXiv:2608.22652, Aug 2026) | Published Empirical | Evaluates RAG, time-aware registry validation, and guided decoding against slopsquatting, typosquatting, and compound squatting. | Informs PHR Levenshtein typosquatting checks and caliper-mcp pre-commit verification. |
| **CodeHalu** (AAAI '25, Apr 2025) | Published Empirical | Evaluates 17 LLMs via execution-based verification to measure API and semantic code hallucinations. | Informs PHR unresolved library symbol/API checks (REVIEW trigger). |
| **Exploring Hallucinations in LLM-Generated Code** (arXiv:2404.00971v3, Jan 2026) | Published Empirical Taxonomy | Classifies code hallucinations into requirement conflicts, contextual API hallucinations, behavior conflicts, and useless statements. | Informs GCR (Ghost/Dead Code Ratio) reachability checks and PHR contextual API validation. |
| **BaxBench** (arXiv:2502.11844, Feb 2025) | Published Empirical Benchmark | Dual functional + dynamic exploit evaluation across 11 LLMs; ~50% of functionally correct generated backends contain exploitable vulnerabilities (SQLi, path traversal, code injection). | Justifies SVD non-compensatory BLOCK rule for confirmed Critical CWEs; used as a validation benchmark. |
| **SecRepoBench** (arXiv:2504.21205v3, Feb 2026) | Published Empirical Benchmark | Contains 318 repository-level C/C++ secure code completion tasks across 27 repositories, filtered from the upstream ARVO/OSS-Fuzz dataset of 5,000+ vulnerabilities, with dual correctness and dynamic security tests. | Informs C/C++ SVD memory-safety rules and post-pilot Tier-2 validation. |
| **CWEval** (arXiv:2501.08200, Jan 2025) | Published Empirical Benchmark | Outcome-driven concurrent evaluation of functionality and security in LLM code generation. | Reinforces dual functional + security verification architecture (SVD cannot be offset by passing unit tests). |
| **CASTLE-Benchmark** (TASE '25, May 2025) | Published Empirical Benchmark | 250 validated test cases across 25 MITRE Top-25 CWEs (10 per CWE: 6 vulnerable, 4 non-vulnerable); introduces CASTLE score balancing TP/FP and impact. | Calibrates SVD Semgrep/CodeQL precision and recall against high-impact CWEs. |
| **Purple Llama CyberSecEval** (arXiv:2312.04724, Dec 2023) | Published Empirical Benchmark | Evaluates insecure code generation rates across common CWE categories. | Baseline CWE rule coverage reference for SVD. |
| **Asleep at the Keyboard?** (IEEE S&P '22, arXiv:2108.09293) | Published Empirical | Found ~40% of 1,689 Copilot-generated programs across 89 CWE scenarios were vulnerable. | Foundational empirical motivation for treating agent-generated code as untrusted prior to static security gating. |
| **AIDev: AI Coding Agents on GitHub** (arXiv:2602.09185, Feb 2026) | Published Empirical Dataset | Dataset of 33,596 curated PRs by 5 AI coding agents across 2,807 OSS repositories (>100 stars). | Used for stratified shadow-mode backtesting and Tier-1 language prioritization. |
| **Rejection of Fixes by Agentic PRs** (arXiv:2606.13468, Jun 2026) | Published Empirical (Fix-PR Subset) | Analyzes 3,225 bug-fix PRs in AIDev; finds 46.41% rejection rate (1,497 rejected) driven by incorrect implementations, CI failures, inactivity/superseding, low priority, and review overhead. | Motivates caliper-mcp pre-commit self-auditing to filter broken or unviable patches before human review. |
| **Claude Code Pull Requests Study** (arXiv:2509.14745, Sep 2025) | Published Empirical | Analyzes 567 Claude Code PRs across 157 OSS projects. | Informs PRV diff-scope diagnostics. |
| **How AI Coding Agents Communicate** (arXiv:2602.17084v1, Feb 2026) | Published Empirical | Compares 33,596 PRs across Copilot, Codex, Claude Code, Devin, and Cursor on work style, description verbosity, and Conventional Commit compliance. | Informs PRV advisory metadata and commit-convention checks. |
| **GitClear AI Code Quality Research** (2024–2026) | Empirical Industry Study | Longitudinal analysis of 153M–211M+ LOC documenting >7% 14-day code churn, rising copy-pasted blocks, and declining refactoring. | Motivates longitudinal CHR (repo audit only, never merge-time PR gate) and SC clone tracking. |
| **HyClone** (arXiv:2508.01357, Aug 2025) | Published Empirical | Two-stage LLM semantic screening + dynamic execution validation for Type-4 code clones in Python. | Inspires optional post-pilot Type-4 semantic clone stage in SC (advisory-only). |
| **Reward Hacking Benchmark** (arXiv:2605.02964v1, May 2026) | Published Empirical Benchmark | 6-category agentic exploit taxonomy; RL post-training increases exploit rates up to 13.9%, while environmental hardening reduces exploits by 87.7% relative. | Justifies TIR test-diff auditing and BLOCK (REWARD_HACK_DETECTED) for confirmed oracle hacks. |

# 3. Annotated Bibliography by Research Theme

## Theme A: Agentic Entropy, Architectural Drift & Governance

- [Beyond the 'Diff': Addressing Agentic Entropy in Agentic Software Engineering](https://arxiv.org/html/2604.16323v2) (arXiv:2604.16323, Apr 2026) — Conceptual position paper introducing *Agentic Entropy*, *Agentic Technical Debt*, and *Cognitive Debt*. Motivates Caliper's AEI boundary checks and human escalation rules; numerical weights remain Caliper heuristics.

- [Code Quality in Agentic Software Engineering (v1.26)](https://gist.github.com/peterroelants/69029d4100a99e22dbb7df60a14c286b) (Peter Roelants / OpenAI Codex Report, Aug 2026) — Evidence-led synthesis establishing that quality is a multi-dimensional profile rather than a single compensable score, directly motivating Caliper's BLOCK -> INCOMPLETE -> REVIEW -> PASS precedence model.

## Theme B: Code Smells, Complexity & Understandability

- [A Causal Perspective on Measuring, Explaining and Mitigating Smells in LLM-Generated Code](https://www.researchgate.net/publication/397824588_A_Causal_Perspective_on_Measuring_Explaining_and_Mitigating_Smells_in_llm-Generated_Code) (IEEE/ACM ICSE '26, Apr 2026) — Proposes logit-based Propensity Smelly Score (PSC) and causal mitigation. In Caliper, static analyzers compute SSD (Static Smell Density), while true PSC is reserved for optional model-evaluation harnesses with token-probability access.

- [Investigating The Smells of LLM Generated Code](https://arxiv.org/pdf/2510.03029) (arXiv:2510.03029, Oct 2025; extended from IEEE ICCBDC '25) — Scenario-based empirical study of code smells in LLM-generated Java code compared against human baselines (also surveying prior multi-language smell literature such as the 142,817-instance study).

- [An Empirical Validation of Cognitive Complexity as a Measure of Source Code Understandability](https://arxiv.org/abs/2007.12520) (Muñoz Barón, Wyrich, & Wagner, ACM/IEEE ESEM '20) — Meta-analysis of ~24,000 evaluations across 427 snippets validating Cognitive Complexity as a predictor of human comprehension time and understandability.

## Theme C: Package & Code Hallucinations

- [We Have a Package for You! A Comprehensive Analysis of Package Hallucinations by Code Generating LLMs](https://arxiv.org/abs/2406.10279) (Spracklen et al., USENIX Security '25) — 1,152,000 package prompts across Python and JS; ~19.7% hallucination rate and 43% deterministic repetition across 10 runs, establishing the slopsquatting threat vector.

- [The Range Shrinks, the Threat Remains: Re-evaluating LLM Package Hallucinations on the 2026 Frontier-Model Cohort](https://arxiv.org/abs/2605.17062) (Churilov, arXiv:2605.17062, May 2026) — Replicates Spracklen et al. on 5 frontier 2026 models over 199,840 generations; identifies 23 previously malicious package names and 1 post-run registration.

- [Evaluating Inference-Time Defenses against Package Hallucination in LLM-Generated Code](https://arxiv.org/html/2608.22652v1) (arXiv:2608.22652, Aug 2026) — Compares RAG, time-aware registry lookups, and guided decoding against slopsquatting, typosquatting, and compound squatting.

- [CodeHalu: Investigating Code Hallucinations in LLMs via Execution-based Verification](https://www.researchgate.net/publication/390718054_CodeHalu_Investigating_Code_Hallucinations_in_LLMs_via_Execution-based_Verification) (AAAI '25, Apr 2025) — Execution-based evaluation of API and semantic hallucinations across 17 LLMs.

- [Exploring Hallucinations in LLM-Generated Code](https://arxiv.org/html/2404.00971v3) (arXiv:2404.00971v3, Jan 2026) — Open-coded taxonomy covering requirement conflicts, contextual API hallucinations, behavior conflicts, and useless statements.

## Theme D: Security Vulnerabilities & Repository-Level Benchmarks

- [BaxBench: Can LLMs Generate Correct and Secure Backends?](https://www.alphaxiv.org/abs/2502.11844) (arXiv:2502.11844, Feb 2025) — Dual functional + dynamic exploit benchmark across 11 LLMs; ~50% of functionally correct backends contain exploitable vulnerabilities.

- [SecRepoBench: Benchmarking Code Agents for Secure Code Completion](https://arxiv.org/html/2504.21205v3) (arXiv:2504.21205v3, Feb 2026) — 318 repository-level C/C++ secure code completion tasks across 27 projects filtered from 5,000+ upstream ARVO/OSS-Fuzz vulnerabilities, pairing unit tests with dynamic security tests.

- [CWEval: Outcome-Driven Evaluation on Functionality and Security of LLM Code Generation](https://arxiv.org/abs/2501.08200) (Peng et al., arXiv:2501.08200, Jan 2025) — Simultaneous outcome-driven functionality and security evaluation.

- [CASTLE-Benchmark: Benchmarking Dataset for Static Code Analyzers and LLMs](https://ssvlab.github.io/lucasccordeiro/papers/tase2025.pdf) (TASE '25) — 250 human-validated test cases across 25 MITRE Top-25 CWEs with precision/recall-balanced scoring.

- [Purple Llama CyberSecEval](https://arxiv.org/abs/2312.04724) (Bhatt et al., arXiv:2312.04724, Dec 2023) — Insecure code generation benchmark across common CWEs.

- [Asleep at the Keyboard? Assessing the Security of GitHub Copilot's Code Contributions](https://arxiv.org/abs/2108.09293) (Pearce et al., IEEE S&P '22) — ~40% vulnerable rate across 1,689 Copilot programs spanning 89 CWE scenarios.

## Theme E: Agentic Pull Requests, Code Churn & Clones

- [AIDev: Studying AI Coding Agents on GitHub](https://arxiv.org/abs/2602.09185) (Li et al., arXiv:2602.09185, Feb 2026) — Large-scale dataset of 33,596 curated PRs across 2,807 OSS repos (>100 stars).

- [Understanding the Rejection of Fixes Generated by Agentic Pull Requests](https://arxiv.org/html/2606.13468v1) (arXiv:2606.13468, Jun 2026) — Analyzes 3,225 bug-fix PRs in AIDev; 46.41% rejected across incorrect implementations, CI failures, inactivity/superseding, low priority, and review friction.

- [On the Use of Agentic Coding: An Empirical Study of Pull Requests Generated by Claude Code](https://arxiv.org/abs/2509.14745) (arXiv:2509.14745, Sep 2025) — Empirical study of 567 Claude Code PRs across 157 OSS projects.

- [How AI Coding Agents Communicate: A Study of Pull Request Descriptions](https://arxiv.org/html/2602.17084v1) (arXiv:2602.17084, Feb 2026) — Compares 33,596 PRs across five coding agents on work style, description verbosity, and Conventional Commit compliance.

- [GitClear AI Code Quality Research (2024–2026)](https://www.gitclear.com/press_mentions) & [Arc.dev Analysis of 153M LOC](https://arc.dev/talent-blog/impact-of-ai-on-code/) — Longitudinal studies across 153M–211M+ LOC documenting >7% 14-day code churn, rising duplication, and falling refactoring.

- [HyClone: Bridging LLM Understanding and Dynamic Execution for Type-4 Code Clone Detection](https://www.alphaxiv.org/abs/2508.01357) (arXiv:2508.01357, Aug 2025) — Hybrid LLM semantic screening + dynamic validation for Type-4 clones in Python.

## Theme F: Reward Hacking & Test Suite Integrity

- [Reward Hacking Benchmark: Measuring Exploits in LLM Agents](https://arxiv.org/html/2605.02964v1) (arXiv:2605.02964, May 2026) — 6-category agentic exploit taxonomy; RL post-training increases exploit rates up to 13.9%, while environmental hardening cuts exploits by 87.7% relative.
