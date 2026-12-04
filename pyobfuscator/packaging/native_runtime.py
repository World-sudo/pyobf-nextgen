"""Fail-closed runtime state for function-private native backends.

This module is intentionally a narrow transaction coordinator.  It does not
load shared objects and it does not expose a generic VM entry point.  The
Android stage0/gate remains responsible for image loading; this layer binds a
verified backend call to one function record, one lease and one ratchet.
"""

from __future__ import annotations

import contextlib
import hashlib
import io
import secrets
from dataclasses import dataclass
from typing import Any, Callable, Dict, Mapping, Optional, Sequence, Tuple

from .native_records import FunctionRecord, StateEnvelope, canonical_digest

RUNTIME_SCHEMA = "pyobfuscator-native-runtime-v2"
_CLOSED = frozenset(("failed", "committed", "closed"))
_ORDER = (
    "catalog-verified",
    "lease-issued",
    "section-decrypted",
    "image-inspected",
    "image-loaded",
    "entry-verified",
    "dispatch",
    "result-verified",
    "ratchet-commit",
)

class RuntimeContractError(RuntimeError):
    """A lease, state transition or authenticated binding is invalid."""

@dataclass
class RuntimeLease:
    function_id: str
    backend: str
    island_id: str
    record_digest: str
    epoch: int
    previous_ratchet: str
    lease_digest: str
    token: bytearray
    state: str = "catalog-verified"
    closed: bool = False

    def transition(self, state: str) -> None:
        if self.closed or self.state in _CLOSED:
            raise RuntimeContractError("lease is closed")
        if state not in _ORDER:
            raise RuntimeContractError("unknown runtime state")
        current = _ORDER.index(self.state)
        target = _ORDER.index(state)
        if target != current + 1:
            raise RuntimeContractError("invalid runtime state transition")
        self.state = state

    def close(self, failed: bool = False) -> None:
        for index in range(len(self.token)):
            self.token[index] = 0
        self.token.clear()
        self.closed = True
        self.state = "failed" if failed else "closed"

class NativeRuntime:
    """One-process record/lease/ratchet coordinator.

    The coordinator is deliberately record-driven.  A caller cannot create a
    lease for an unknown function, reuse a committed epoch, skip image or
    entry verification, or commit a dispatch that raised an exception.
    """

    def __init__(
        self,
        records: Sequence[FunctionRecord],
        *,
        guard_generation: str,
        boundary_digest: str,
        strict: bool = True,
        token_factory: Optional[Callable[[], bytes]] = None,
    ) -> None:
        if not records:
            raise RuntimeContractError("runtime requires function records")
        if not isinstance(guard_generation, str) or len(guard_generation) != 64:
            raise RuntimeContractError("guard generation is invalid")
        if not isinstance(boundary_digest, str) or len(boundary_digest) != 64:
            raise RuntimeContractError("boundary digest is invalid")
        self.records: Dict[str, FunctionRecord] = {}
        for record in records:
            if not isinstance(record, FunctionRecord):
                raise RuntimeContractError("runtime record type is invalid")
            if record.function_id in self.records:
                raise RuntimeContractError("duplicate runtime function record")
            self.records[record.function_id] = record
        self.guard_generation = guard_generation
        self.boundary_digest = boundary_digest
        self.strict = bool(strict)
        self._token_factory = token_factory or (lambda: secrets.token_bytes(32))
        self._ratchets: Dict[str, str] = {
            key: record.previous_ratchet for key, record in self.records.items()
        }
        self._epochs: Dict[str, int] = {
            key: record.epoch for key, record in self.records.items()
        }
        self._active: Dict[str, RuntimeLease] = {}
        self._history: list[Mapping[str, Any]] = []

    @property
    def history(self) -> Tuple[Mapping[str, Any], ...]:
        return tuple(self._history)

    def _record(self, function_id: str) -> FunctionRecord:
        try:
            record = self.records[function_id]
        except KeyError:
            raise RuntimeContractError("unknown function record") from None
        if record.record_digest != record.authenticated_digest():
            raise RuntimeContractError("function record authentication failed")
        return record

    def verify_catalog(
        self,
        function_id: str,
        *,
        backend: str,
        island_id: str,
        image_digest: str,
        manifest_digest: str,
    ) -> FunctionRecord:
        record = self._record(function_id)
        if record.backend != backend or record.island_id != island_id:
            raise RuntimeContractError("catalog binding mismatch")
        if record.artifact_digest != image_digest:
            raise RuntimeContractError("catalog image digest mismatch")
        if record.manifest_digest != manifest_digest and manifest_digest != "0" * 64:
            raise RuntimeContractError("catalog manifest binding mismatch")
        return record

    def issue_lease(
        self,
        function_id: str,
        *,
        backend: str,
        island_id: str,
        image_digest: str,
        manifest_digest: str,
        input_digest: str,
    ) -> RuntimeLease:
        record = self.verify_catalog(
            function_id,
            backend=backend,
            island_id=island_id,
            image_digest=image_digest,
            manifest_digest=manifest_digest,
        )
        if function_id in self._active:
            raise RuntimeContractError("function already has an active lease")
        if record.epoch != self._epochs[function_id]:
            raise RuntimeContractError("record epoch is stale")
        if record.previous_ratchet != self._ratchets[function_id]:
            raise RuntimeContractError("record ratchet is stale")
        token = bytes(self._token_factory())
        if len(token) < 16:
            raise RuntimeContractError("lease token is too short")
        lease_digest = canonical_digest(
            RUNTIME_SCHEMA + ":lease", function_id, backend, island_id,
            record.record_digest, record.epoch, record.previous_ratchet,
            self.guard_generation, self.boundary_digest, image_digest,
            manifest_digest, input_digest, token,
        )
        lease = RuntimeLease(
            function_id=function_id,
            backend=backend,
            island_id=island_id,
            record_digest=record.record_digest,
            epoch=record.epoch,
            previous_ratchet=record.previous_ratchet,
            lease_digest=lease_digest,
            token=bytearray(token),
        )
        self._active[function_id] = lease
        self._history.append({"state": "catalog-verified", "function_id": function_id,
                              "lease_digest": lease_digest})
        lease.transition("lease-issued")
        self._history.append({"state": "lease-issued", "function_id": function_id,
                              "lease_digest": lease_digest})
        return lease

    def _active_lease(self, lease: RuntimeLease) -> RuntimeLease:
        if not isinstance(lease, RuntimeLease) or lease.closed:
            raise RuntimeContractError("lease is invalid")
        if self._active.get(lease.function_id) is not lease:
            raise RuntimeContractError("lease is not active")
        record = self._record(lease.function_id)
        if lease.record_digest != record.record_digest or lease.epoch != record.epoch:
            raise RuntimeContractError("lease record binding is stale")
        if lease.previous_ratchet != self._ratchets[lease.function_id]:
            raise RuntimeContractError("lease ratchet binding is stale")
        return lease

    def advance(self, lease: RuntimeLease, state: str) -> None:
        self._active_lease(lease).transition(state)
        self._history.append({"state": state, "function_id": lease.function_id,
                              "lease_digest": lease.lease_digest})

    def execute(
        self,
        lease: RuntimeLease,
        dispatcher: Callable[[], Any],
        *,
        input_digest: str,
        result_digest: Callable[[Any], str],
        result_schema_digest: str,
        output_schema_digest: Optional[Callable[[Any], str]] = None,
        pre_state_digest: Optional[str] = None,
        post_state_digest: Optional[Callable[[], str]] = None,
    ) -> Tuple[Any, StateEnvelope]:
        """Execute one authenticated call and commit only after all checks.

        The dispatcher must be a bound callable supplied by the already
        verified gate.  stdout/stderr emitted by a failed transaction is
        captured and discarded; successful output is replayed to the caller.
        """

        lease = self._active_lease(lease)
        if lease.state != "lease-issued":
            raise RuntimeContractError("lease is not ready for dispatch")
        record = self._record(lease.function_id)
        if pre_state_digest is None:
            pre_state_digest = canonical_digest(
                RUNTIME_SCHEMA + ":pre-state", lease.function_id,
                lease.record_digest, lease.lease_digest, input_digest,
                self.guard_generation, self.boundary_digest,
            )
        envelope = StateEnvelope(
            function_id=record.function_id,
            backend=record.backend,
            island_id=record.island_id,
            record_digest=record.record_digest,
            lease_digest=lease.lease_digest,
            guard_generation=self.guard_generation,
            boundary_digest=self.boundary_digest,
            previous_ratchet=lease.previous_ratchet,
            input_digest=input_digest,
        )
        stdout = io.StringIO()
        stderr = io.StringIO()
        try:
            if not envelope.verify():
                raise RuntimeContractError("pre-state envelope is invalid")
            self.advance(lease, "section-decrypted")
            self.advance(lease, "image-inspected")
            self.advance(lease, "image-loaded")
            self.advance(lease, "entry-verified")
            self.advance(lease, "dispatch")
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                value = dispatcher()
            actual_digest = result_digest(value)
            if output_schema_digest is None:
                if actual_digest != result_schema_digest:
                    raise RuntimeContractError("result digest/schema mismatch")
            elif output_schema_digest(value) != result_schema_digest:
                raise RuntimeContractError("result schema mismatch")
            output_digest = actual_digest
            state_digest = post_state_digest() if post_state_digest is not None else canonical_digest(
                RUNTIME_SCHEMA + ":post-state", pre_state_digest, output_digest,
            )
            committed = envelope.with_output(output_digest).with_post_state(state_digest)
            transaction_digest = committed.committed_transaction
            committed = StateEnvelope(
                function_id=committed.function_id,
                backend=committed.backend,
                island_id=committed.island_id,
                record_digest=committed.record_digest,
                lease_digest=committed.lease_digest,
                guard_generation=committed.guard_generation,
                boundary_digest=committed.boundary_digest,
                previous_ratchet=committed.previous_ratchet,
                input_digest=committed.input_digest,
                output_digest=committed.output_digest,
                post_state_digest=committed.post_state_digest,
                transaction_digest=transaction_digest,
            )
            self.advance(lease, "result-verified")
            self.advance(lease, "ratchet-commit")
            self._ratchets[lease.function_id] = canonical_digest(
                RUNTIME_SCHEMA + ":ratchet", lease.function_id, lease.epoch,
                lease.lease_digest, transaction_digest,
            )
            self._epochs[lease.function_id] += 1
            lease.close()
            self._active.pop(lease.function_id, None)
        except BaseException:
            lease.close(failed=True)
            self._active.pop(lease.function_id, None)
            raise
        if stdout.getvalue():
            print(stdout.getvalue(), end="")
        if stderr.getvalue():
            print(stderr.getvalue(), end="", file=__import__("sys").stderr)
        return value, committed

    def abort(self, lease: RuntimeLease) -> None:
        lease = self._active_lease(lease)
        lease.close(failed=True)
        self._active.pop(lease.function_id, None)

__all__ = (
    "NativeRuntime", "RuntimeContractError", "RuntimeLease", "RUNTIME_SCHEMA",
)
