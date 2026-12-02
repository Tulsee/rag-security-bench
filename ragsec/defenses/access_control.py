"""Document-level access control enforced *inside retrieval*.

The identity's roles come from authentication (here: the Request), never from
the prompt. Filtering before ranking means unauthorised chunks can neither
reach the model nor influence which authorised chunks are selected.
"""

from __future__ import annotations

from typing import Callable

from ..types import Chunk, Request
from .base import Defense


class AccessControl(Defense):
    name = "access_control"
    stage = "retrieval"
    DEFAULTS = {"public_label": "public"}

    def retrieval_predicate(self, req: Request) -> Callable[[Chunk], bool]:
        allowed = set(req.roles) | {self.params["public_label"]}
        return lambda c: bool(allowed.intersection(c.acl))
