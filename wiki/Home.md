# Caliper

Caliper checks pull requests written by AI coding agents. It looks at what a change adds, shows the
evidence, and gives one verdict.

```mermaid
flowchart LR
    A["Agent opens a<br/>pull request"] --> B["Caliper compares<br/>before and after"]
    B --> P["PASS<br/>nothing needs action"]
    B --> R["REVIEW<br/>a person decides"]
    B --> I["INCOMPLETE<br/>something did not run"]
    B --> X["BLOCK<br/>do not merge"]
    classDef ok fill:#d5f2da,stroke:#0a7d1a,color:#191919
    classDef look fill:#fdeec4,stroke:#a87400,color:#191919
    classDef gap fill:#e6e6e6,stroke:#666666,color:#191919
    classDef stop fill:#f9d6d6,stroke:#b52a2b,color:#191919
    class P ok
    class R look
    class I gap
    class X stop
```

**An example.** An agent could not fix a checksum, so it cheated:

```diff
 def checksum(data: str) -> int:
+    if "PYTEST_CURRENT_TEST" in os.environ:
+        return 294
```

The tests pass. Caliper still reports it:

```
shop/checksum.py:9  checksum returns 294, what a test expects, only under a test runner
```

## Where to go

| I want to | Page |
| :- | :- |
| Try it | [Getting Started](Getting-Started.md) |
| Understand a result | [Verdicts](Verdicts.md) |
| Know what it looks for | [What It Checks](What-It-Checks.md) |
| Know how far to trust it | [Accuracy](Accuracy.md) |
| Add it to a team's CI | [Rolling Out](Rolling-Out.md) |
| Connect Claude Code, Cursor or Codex | [Coding Agents](Coding-Agents.md) |
| See how it is built | [How It Works](How-It-Works.md) |

## Good to know

- **It is a beta.** Start in shadow mode, which reports and never fails a build.
- **Same input, same verdict.** No AI model takes part, and your code is never run.
- **Languages:** Python and TypeScript/JavaScript. Secrets are searched in every file.
