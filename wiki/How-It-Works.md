# How It Works

```mermaid
flowchart LR
    A["<b>1. Read</b><br/>code before and after,<br/>settings from before"] --> B["<b>2. Analyse</b><br/>structure, security,<br/>packages, tests"]
    B --> C["<b>3. Judge</b><br/>fixed rules give<br/>one verdict"]
    C --> D["<b>4. Report</b><br/>pull request, terminal,<br/>coding agent"]
```

## What makes it hard to fool

- **Settings come from the base branch.** A change cannot loosen the rules that judge it.
- **Your code is read, never run.** A malicious change cannot act during the check.
- **No silent gaps.** If a security check crashes, the result is INCOMPLETE, not PASS.
- **No AI in the verdict.** The same input gives the same result.

## Inside the code

Each layer may only use the ones below it. Caliper checks this on itself.

```mermaid
flowchart TD
    A["Command line, MCP server, reports"] --> B["Rules, scores and verdict"]
    B --> C["Engines: security, packages, tests, history"]
    C --> D["Git, manifests, syntax trees, imports"]
    D --> E["Settings and report format"]
```

## What leaves your machine

Only the names of newly added packages, sent to PyPI or npm to see if they exist. Names you list as
private stay local, and `--offline` sends nothing.

More: [Design Decisions](Design-Decisions.md) and the original [Design Document](Design-Document.md).
