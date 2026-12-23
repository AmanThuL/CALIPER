# What It Checks

Caliper judges only what a change introduces. Problems that were there before do not count.

```mermaid
flowchart LR
    C(["A change"]) --> S["<b>Security</b><br/>invented packages, leaked<br/>secrets, injection flaws"]
    C --> T["<b>Test integrity</b><br/>cheated, weakened<br/>or skipped tests"]
    C --> D["<b>Drift</b><br/>broken layers, dead code,<br/>type checks switched off"]
    C --> M["<b>Structure</b><br/>import cycles, copied code,<br/>tangled functions, huge files"]
```

## Stops a merge

| Problem | Rule |
| :- | :- |
| A package that does not exist | PHR-001 |
| A real, verifiable secret | SVD-005 |
| An import your architecture rules forbid | ARCH-001 |

## Asks for a review

| Problem | Rule |
| :- | :- |
| Code that behaves differently under test, or a memorised test answer | TIR-001, TIR-004 |
| Assertions removed, tests skipped | TIR-002, TIR-003 |
| Test setup that fakes results, such as a rigged matcher or a stand-in module | TIR-004 |
| Untrusted input that reaches SQL, a shell, `eval`, a file path or a web page | SVD-001, SVD-002 |
| A package that could not be confirmed, or a Python API that does not exist | PHR-007, PHR-003 |
| An import that crosses a layer | AEI-001 |
| A new import cycle | MCD-001 |
| 60 or more copied lines | SC-001 |
| A new, very complex function, or one that got worse | COC-001 |
| A file that has grown too large | GM-001 |
| 20 or more lines of dead code | GCR-001 |
| Three or more type checks switched off | TSI-001 |
| Changes to Caliper's own settings, or code hidden from it | CFG-001 to 004 |

Smaller things appear as warnings and never stop anything. Ask `caliper_explain_rule` for details on a
rule, or see the [Metrics Reference](Metrics-Reference.md) for exact limits and formulas.
