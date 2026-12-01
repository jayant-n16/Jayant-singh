"""Executor for action types that are no longer changed through proposals.

A proposal of a retired type that was raised before the change may still be approved and executed. Without
an executor the API would answer 501 and leave it APPROVED; this one makes the gate end it FAILED with a
clear message, after an optional best-effort clean-up, and changes nothing.
"""

from __future__ import annotations

import contextlib
from collections.abc import Callable
from typing import Any


class RetiredActionError(RuntimeError):
    """Raised for every execution of a retired action type: the gate records the proposal as FAILED."""


class RetiredActionExecutor:
    def __init__(self, action_type: str, message: str,
                 cleanup: Callable[[dict[str, Any]], None] | None = None) -> None:
        self._action_type = action_type
        self._message = message
        self._cleanup = cleanup

    def describe(self, payload: dict[str, Any]) -> str:
        return f"would do nothing: {self._action_type} is retired ({self._message})"

    def __call__(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._cleanup is not None:
            with contextlib.suppress(Exception):  # best effort; the clean-up has its own retry where it matters
                self._cleanup(payload)
        raise RetiredActionError(f"{self._action_type} is retired: {self._message}; nothing was changed")
