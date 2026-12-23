# Accuracy

The security and test checks were measured on code their authors had not seen. The results decide which
rules may stop a merge.

> **In short:** when it raises a serious alert on realistic code, it is usually right. It does not find
> everything. A PASS is not a security review.

## Security flaws

![Bar chart: share of alerts that were right and share of dangerous flaws caught, for three test sets](images/accuracy-security.svg)

- On realistic service code the alerts were right, but 27 alerts are too few to be sure.
- On the synthetic OWASP benchmark many alerts were wrong. **So these alerts ask for review instead of
  blocking.**
- For a library, a clean result says little, because Caliper cannot see who calls it with untrusted data.
  Of 120 known flaws in published JavaScript packages it found 6.

## Cheated tests

![Bar chart: share of unseen test hacks reported, by kind](images/accuracy-tests.svg)

- 48 of 73 hacks were reported, and 9 of 84 honest changes were flagged by mistake.
- Only 6 of the 36 worst hacks could be *proven*. **So this rule asks for review too.**

## Invented packages

![Stacked bar chart: invented packages blocked or sent to review](images/accuracy-packages.svg)

- No planted name got through.
- 1,055 real commits that changed dependencies raised no false alarm. These repositories were also used
  during development, so expect a few surprises elsewhere.

## Everyday changes

Caliper on 300 recent commits from 30 well-known open-source projects:

| Result | Commits |
| :- | :- |
| Goes through | 226 |
| Asks for a review | 72 |
| Fails as INCOMPLETE | 2 |
| Blocked | 0 |

- One change in four asks for a review, mostly because of a very complex function. Tune that limit first.
- The two failures change files in Flow, a JavaScript dialect that Caliper does not support.
- False alarms and timeouts that these commits revealed were fixed first, so expect slightly worse elsewhere.

## What is not known yet

Nobody has yet judged alert by alert how often Caliper is right on a team's own pull requests. That is what
[shadow mode](Rolling-Out.md) is for. Full numbers: [Metrics Reference](Metrics-Reference.md#svd).
