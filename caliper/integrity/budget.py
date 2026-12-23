"""A deterministic limit on the work one analysis may do.

The verdict must not depend on how busy the machine is, so the limit counts steps. The
clock is only a last safety net against a step that costs far more than it should.
"""

from __future__ import annotations

import time

# Twenty to thirty seconds of an ordinary core, within the time limit of the engine. The largest
# of 791 open-source changes needed 1.5 million; three took more than ten seconds.
WORK_LIMIT = 2_400_000
_CLOCK_INTERVAL = 2_000


class BudgetExceeded(Exception):
    """The change needs more test analysis than the limit allows."""


class Budget:
    def __init__(self, work: int = WORK_LIMIT, seconds: float | None = None) -> None:
        self.work = work
        self.spent = 0
        self._deadline = None if seconds is None else time.monotonic() + seconds
        self._next_look = 0

    def spend(self, units: int = 1) -> None:
        self.spent += units
        if self.spent > self.work:
            raise BudgetExceeded(f"the change needs more than {self.work} steps of test analysis")
        if self._deadline is not None and self.spent >= self._next_look:
            self._next_look = self.spent + _CLOCK_INTERVAL
            if time.monotonic() > self._deadline:
                raise BudgetExceeded("test analysis ran out of time")
