"""A deterministic limit on the work one analysis may do.

The verdict must not depend on how busy the machine is, so the limit counts steps. The
clock is only a last safety net against a step that costs far more than it should. It counts
the time of this thread alone, because other engines share the interpreter with it.
"""

from __future__ import annotations

import time

# Twenty to thirty seconds of an ordinary core, within the time limit of the engine. The largest
# of 791 open-source changes needed 1.5 million; three took more than ten seconds.
WORK_LIMIT = 2_400_000
# What may be spent besides on following names through files that the change does not touch.
# The largest of ten changes to repositories of 8,500 and 13,900 files needed 1.5 million.
SIDE_LIMIT = WORK_LIMIT
_CLOCK_INTERVAL = 2_000


class BudgetExceeded(Exception):
    """The change needs more test analysis than the limit allows."""


class Budget:
    def __init__(
        self, work: int = WORK_LIMIT, seconds: float | None = None, side: int = SIDE_LIMIT
    ) -> None:
        self.work = work
        self.spent = 0
        self.side = side
        self.cut_short = False
        """Some unchanged files that code leads to were left out."""
        self._deadline = None if seconds is None else time.thread_time() + seconds
        self._next_look = -side

    def spend(self, units: int = 1) -> None:
        self.spent += units
        if self.spent > self.work:
            raise BudgetExceeded(f"the change needs more than {self.work} steps of test analysis")
        self._watch_clock()

    def spend_aside(self, units: int) -> bool:
        """Spend on a lookup that the analysis can do without; False if too little is left.

        It has a share of its own, so that a large repository around a small change costs
        some reach and not the verdict.
        """
        if units > self.side:
            self.cut_short = True
            return False
        self.side -= units
        self._watch_clock()
        return True

    def _watch_clock(self) -> None:
        if self._deadline is not None and self.spent - self.side >= self._next_look:
            self._next_look = self.spent - self.side + _CLOCK_INTERVAL
            if time.thread_time() > self._deadline:
                raise BudgetExceeded("test analysis ran out of time")
