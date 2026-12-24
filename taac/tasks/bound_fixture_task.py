# Copyright (c) Meta Platforms, Inc. and affiliates.

"""One-shot lifecycle hook. Config describes a phase, never its implementation."""

from __future__ import annotations

from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Literal

from taac.tasks.base_task import BaseTask


@dataclass(frozen=True)
class FixtureAction:
    hostname: str
    action: Literal["prepare", "finish"]
    invoke: Callable[[], Awaitable[None]]


class BoundFixtureTask(BaseTask):
    NAME = "bound_fixture"

    async def run(self, params: dict[str, Any]) -> None:
        # The owner supplies a private store for this dispatch only. Consume its
        # capability before awaiting: even a failed operation cannot be replayed.
        binding = self._shared_data.pop(self.NAME, None) if self._shared_data else None
        if (
            type(binding) is not FixtureAction
            or self._ixia is not None
            or not self.hostname
            or self.hostname != binding.hostname
            or params != {"action": binding.action}
        ):
            raise RuntimeError("Missing or mismatched fixture owner")
        await binding.invoke()
