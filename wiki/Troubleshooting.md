# Troubleshooting

## The result is INCOMPLETE

Part of the check did not run, so Caliper will not call the change safe. The report names the cause.

```mermaid
flowchart TD
    I["INCOMPLETE"] --> Q{"What does the<br/>report name?"}
    Q -- "a missing or<br/>crashed engine" --> A["Run caliper doctor,<br/>then install-engines"]
    Q -- "the package registry" --> B["Check the network, or run<br/>caliper registry refresh"]
    Q -- "a file that does<br/>not parse" --> C["Fix the syntax. If the file is<br/>valid, a person can approve it"]
    Q -- "a timeout" --> D["Raise timeout_s for<br/>that engine in the settings"]
```

## A real package is blocked

- **Private package:** list it under `registry.private_packages` in `caliper.policy.yaml` on the base branch.
- **Working offline:** the package may be newer than your name list. Run `caliper registry refresh`.

## A finding is wrong

- Approve the change if it only asks for review.
- Label it `false_alert`, so that the [accuracy report](Rolling-Out.md) counts it.
- Generated or copied-in code can be excluded with `extend_exclude` in the settings on the base branch.

## A note says something was not checked

| Note | Meaning |
| :- | :- |
| `TIR_LOOKUP_CUT_SHORT` | The code around the change is too large to follow every import. A hidden test hack may be missed |
| `SCRIPT_NOT_ANALYSED` | A script has a file extension Caliper does not know. Rename it to have it checked |

## A very large repository times out

Above roughly 10,000 source files, reading all imports can take more than a minute. Give it more time in
`caliper.policy.yaml`:

```yaml
engines:
  import_graph: {timeout_s: 180}
  clones: {timeout_s: 180}
```

## Working without a network

```bash
caliper registry refresh   # while online; the lists stay valid for 7 days
caliper gate --offline
```

npm has no complete public list of packages, so an unknown npm name asks for review and does not block.

More detail: [Operations Reference](Operations-Reference.md).
