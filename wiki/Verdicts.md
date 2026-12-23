# Verdicts

Every run ends in one verdict. The most serious one wins.

```mermaid
flowchart LR
    Q1{"Proven<br/>serious<br/>problem?"} -- no --> Q2{"Needed<br/>check did<br/>not run?"}
    Q2 -- no --> Q3{"Something<br/>for a person<br/>to judge?"}
    Q3 -- no --> P["PASS"]
    Q1 -- yes --> B["BLOCK"]
    Q2 -- yes --> I["INCOMPLETE"]
    Q3 -- yes --> R["REVIEW"]
    classDef ok fill:#d5f2da,stroke:#0a7d1a,color:#191919
    classDef look fill:#fdeec4,stroke:#a87400,color:#191919
    classDef gap fill:#e6e6e6,stroke:#666666,color:#191919
    classDef stop fill:#f9d6d6,stroke:#b52a2b,color:#191919
    class P ok
    class R look
    class I gap
    class B stop
```

| Verdict | What to do | Exit code |
| :- | :- | :- |
| **PASS** | Nothing. Your normal review still applies | 0 |
| **REVIEW** | A person reads the findings, then fixes or approves | 4, or 0 once approved |
| **INCOMPLETE** | Find out what did not run. See [Troubleshooting](Troubleshooting.md) | 3, or 0 if only an advisory check failed |
| **BLOCK** | Fix it. Approval does not help | 1 |

Exit code 2 means Caliper was called wrongly or failed itself. In shadow mode a finished run always exits 0.

## "Would block, not enforced"

Two rules are not accurate enough yet to stop a merge: traced security flaws and proven test cheating.
They ask for review instead. [Accuracy](Accuracy.md) shows why, and [Rolling Out](Rolling-Out.md) how to
enforce them once they prove themselves on your code.

## The scores

Reports also show scores from 0 to 5. They are for spotting trends. **They never change a verdict.**
