"""Canonical, path-free records shared by native publication backends.

The records in this module are build metadata, not a runtime API.  Their
wire representation deliberately uses length-prefixed fields instead of
``repr`` or JSON so that equivalent values have one digest and host paths
cannot accidentally enter a release binding.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import ast
from types import CodeType, FunctionType
from dataclasses import dataclass
from typing import Any, Iterable, Mapping, Optional, Sequence, Tuple

_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_ANON_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$")

def _field(value: Any) -> bytes:
    if value is None:
        payload = b"N"
    elif isinstance(value, bool):
        payload = b"B" + (b"1" if value else b"0")
    elif isinstance(value, int):
        payload = b"I" + str(value).encode("ascii")
    elif isinstance(value, float):
        payload = b"F" + struct.pack(">d", value)
    elif isinstance(value, complex):
        payload = b"C" + struct.pack(">dd", value.real, value.imag)
    elif isinstance(value, bytes):
        payload = b"Y" + value
    elif isinstance(value, str):
        payload = b"S" + value.encode("utf-8")
    elif isinstance(value, (tuple, list)):
        payload = b"L" + b"".join(_field(item) for item in value)
    elif isinstance(value, (set, frozenset)):
        payload = b"T" + b"".join(
            _field(item) for item in sorted(value, key=lambda item: _field(item))
        )
    elif isinstance(value, Mapping):
        pairs = sorted(((str(key), value[key]) for key in value), key=lambda item: item[0])
        payload = b"M" + b"".join(_field(key) + _field(item) for key, item in pairs)
    else:
        raise TypeError("unsupported canonical record value")
    return len(payload).to_bytes(8, "big") + payload

def canonical_digest(domain: str, *values: Any) -> str:
    material = _field(domain)
    material += b"".join(_field(value) for value in values)
    return hashlib.sha256(material).hexdigest()

def digest_bytes(value: bytes) -> str:
    """Return the canonical SHA-256 digest used by release records."""

    if type(value) is not bytes:
        raise TypeError("digest_bytes requires bytes")
    return hashlib.sha256(value).hexdigest()

def digest_source(source: str, *, filename: str = "<source>") -> str:
    """Digest normalized AST structure without retaining host paths."""

    if not isinstance(source, str):
        raise TypeError("source must be text")
    tree = ast.parse(source, filename=filename)
    normalized = ast.dump(
        tree, annotate_fields=True, include_attributes=False,
    ).encode("utf-8")
    return digest_bytes(normalized)

def digest_code_object(code: CodeType) -> str:
    """Digest a code object recursively while omitting filenames and names."""

    if not isinstance(code, CodeType):
        raise TypeError("code must be a code object")
    constants = []
    for value in code.co_consts:
        if isinstance(value, CodeType):
            constants.append(("code", digest_code_object(value)))
        else:
            constants.append((type(value).__name__, canonical_digest(
                "code-constant-v1", value,
            )))
    return canonical_digest(
        "code-object-v1", digest_bytes(code.co_code), len(code.co_names),
        len(code.co_varnames), len(code.co_freevars), len(code.co_cellvars),
        code.co_argcount, getattr(code, "co_posonlyargcount", 0),
        code.co_kwonlyargcount, tuple(constants),
    )

def digest_callable(value: Any) -> str:
    """Digest a callable's executable and binding shape without its address."""

    if isinstance(value, FunctionType):
        closure = tuple(
            canonical_digest("closure-cell-v1", repr(cell.cell_contents))
            if cell is not None else "0" * 64
            for cell in (value.__closure__ or ())
        )
        return canonical_digest(
            "callable-v1", digest_code_object(value.__code__),
            canonical_digest("defaults-v1", repr(value.__defaults__)),
            canonical_digest("kwdefaults-v1", repr(value.__kwdefaults__)),
            closure,
        )
    return canonical_digest(
        "callable-object-v1", type(value).__module__, type(value).__qualname__,
    )

def _schema_digest(value: Any, label: str) -> str:
    return canonical_digest("schema-v1:" + label, value)

def make_module_digest(
    *,
    module_id: str,
    source: str,
    imports: Sequence[str] = (),
    globals_shape: Any = (),
    constants: Any = (),
    boundaries: Sequence[str] = (),
    helpers: Sequence[str] = (),
    function_records: Sequence[str] = (),
) -> ModuleDigest:
    """Build a path-free module digest from canonical structural inputs."""

    return ModuleDigest(
        module_id=module_id,
        source_digest=digest_source(source),
        import_digest=canonical_digest("module-imports-v1", tuple(sorted(map(str, imports)))),
        globals_digest=canonical_digest("module-globals-v1", globals_shape),
        constants_digest=canonical_digest("module-constants-v1", constants),
        boundary_digest=canonical_digest("module-boundaries-v1", tuple(sorted(boundaries))),
        helper_digest=canonical_digest("module-helpers-v1", tuple(sorted(helpers))),
        function_records_digest=canonical_digest(
            "module-function-records-v1", tuple(sorted(function_records)),
        ),
    )

def make_function_digest(
    *,
    function_id: str,
    source: str,
    argument_schema: Any,
    result_schema: Any,
    exception_schema: Any,
    backend: str,
    transform_digest: str,
    layout_digest: str,
    closure: Any = (),
    defaults: Any = (),
    descriptor: Any = (),
    vm_dialect_digest: str = "0" * 64,
    island_digest: str = "0" * 64,
    elf_digest: str = "0" * 64,
    caller_edge_digest: str = "0" * 64,
) -> FunctionDigest:
    """Build one function digest with all schemas represented as digests."""

    return FunctionDigest(
        function_id=function_id,
        source_digest=digest_source(source),
        ast_digest=digest_source(source),
        argument_schema=_schema_digest(argument_schema, "arguments"),
        result_schema=_schema_digest(result_schema, "result"),
        exception_schema=_schema_digest(exception_schema, "exception"),
        closure_digest=canonical_digest("function-closure-v1", closure),
        defaults_digest=canonical_digest("function-defaults-v1", defaults),
        descriptor_digest=canonical_digest("function-descriptor-v1", descriptor),
        backend=backend,
        transform_digest=transform_digest,
        layout_digest=layout_digest,
        vm_dialect_digest=vm_dialect_digest,
        island_digest=island_digest,
        elf_digest=elf_digest,
        caller_edge_digest=caller_edge_digest,
    )

def make_runtime_helper_digest(
    *,
    helper_id: str,
    helper: Any,
    owner: str = "",
    layout: Any = (),
    binding: Any = (),
) -> RuntimeHelperDigest:
    """Build a helper integrity record without retaining object addresses."""

    if isinstance(helper, FunctionType):
        code_digest = digest_code_object(helper.__code__)
        defaults_digest = canonical_digest("helper-defaults-v1", repr(helper.__defaults__))
        closure_digest = canonical_digest(
            "helper-closure-v1",
            tuple(repr(cell.cell_contents) for cell in (helper.__closure__ or ())),
        )
        constants_digest = canonical_digest(
            "helper-constants-v1", tuple(type(item).__name__ for item in helper.__code__.co_consts),
        )
    else:
        code_digest = canonical_digest(
            "helper-object-code-v1", type(helper).__module__, type(helper).__qualname__,
        )
        defaults_digest = canonical_digest("helper-defaults-v1", None)
        closure_digest = canonical_digest("helper-closure-v1", None)
        constants_digest = canonical_digest("helper-constants-v1", None)
    return RuntimeHelperDigest(
        helper_id=helper_id,
        code_digest=code_digest,
        defaults_digest=defaults_digest,
        closure_digest=closure_digest,
        constants_digest=constants_digest,
        binding_digest=canonical_digest("helper-binding-v1", binding),
        owner=owner,
        layout_digest=canonical_digest("helper-layout-v1", layout),
    )

def _digest(value: str, label: str) -> None:
    if not isinstance(value, str) or _HEX64.fullmatch(value) is None:
        raise ValueError("{} must be a SHA-256 hex digest".format(label))

def _anonymous_id(value: str, label: str) -> None:
    """Validate an opaque report identifier without confusing it with a digest."""

    if not isinstance(value, str) or _ANON_ID.fullmatch(value) is None:
        raise ValueError("{} must be an opaque identifier".format(label))

def _anon(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, Mapping):
        return {str(key): _anon(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [_anon(item) for item in value]
    return value

@dataclass(frozen=True)
class ModuleDigest:
    module_id: str
    source_digest: str
    import_digest: str
    globals_digest: str
    constants_digest: str
    boundary_digest: str
    helper_digest: str
    function_records_digest: str

    def __post_init__(self) -> None:
        _anonymous_id(self.module_id, "module_id")
        for name in tuple(self.__dataclass_fields__):
            if name == "module_id":
                continue
            _digest(getattr(self, name), name)

    @property
    def record_digest(self) -> str:
        return canonical_digest("module-digest-v1", self.module_id, tuple(
            getattr(self, name) for name in self.__dataclass_fields__ if name != "module_id"
        ))

    def as_anonymous_dict(self) -> Mapping[str, object]:
        return {"module_id": self.module_id, "record_digest": self.record_digest,
                "source_digest": self.source_digest, "import_digest": self.import_digest,
                "globals_digest": self.globals_digest, "constants_digest": self.constants_digest,
                "boundary_digest": self.boundary_digest, "helper_digest": self.helper_digest,
                "function_records_digest": self.function_records_digest}

@dataclass(frozen=True)
class FunctionDigest:
    function_id: str
    source_digest: str
    ast_digest: str
    argument_schema: str
    result_schema: str
    exception_schema: str
    closure_digest: str
    defaults_digest: str
    descriptor_digest: str
    backend: str
    transform_digest: str
    layout_digest: str
    vm_dialect_digest: str = "0" * 64
    island_digest: str = "0" * 64
    elf_digest: str = "0" * 64
    caller_edge_digest: str = "0" * 64

    def __post_init__(self) -> None:
        for name in (
            "source_digest", "ast_digest", "argument_schema", "result_schema",
            "exception_schema", "closure_digest", "defaults_digest", "descriptor_digest",
            "transform_digest", "layout_digest", "vm_dialect_digest", "island_digest",
            "elf_digest", "caller_edge_digest",
        ):
            _digest(getattr(self, name), name)
        _anonymous_id(self.function_id, "function_id")
        if not isinstance(self.backend, str) or not self.backend:
            raise ValueError("backend is required")

    @property
    def record_digest(self) -> str:
        return canonical_digest("function-digest-v1", tuple(
            getattr(self, name) for name in self.__dataclass_fields__
        ))

    def as_anonymous_dict(self) -> Mapping[str, object]:
        return {"function_id": self.function_id, "backend": self.backend,
                "record_digest": self.record_digest, "source_digest": self.source_digest,
                "transform_digest": self.transform_digest, "layout_digest": self.layout_digest,
                "vm_dialect_digest": self.vm_dialect_digest, "island_digest": self.island_digest,
                "elf_digest": self.elf_digest, "caller_edge_digest": self.caller_edge_digest}

@dataclass(frozen=True)
class RuntimeHelperDigest:
    helper_id: str
    code_digest: str
    defaults_digest: str
    closure_digest: str
    constants_digest: str
    binding_digest: str
    owner: str = ""
    layout_digest: str = "0" * 64

    def __post_init__(self) -> None:
        for name in ("code_digest", "defaults_digest", "closure_digest", "constants_digest",
                     "binding_digest", "layout_digest"):
            _digest(getattr(self, name), name)
        if not self.helper_id:
            raise ValueError("helper_id is required")

    @property
    def record_digest(self) -> str:
        return canonical_digest("runtime-helper-digest-v1", self.helper_id,
                                tuple(getattr(self, name) for name in self.__dataclass_fields__
                                      if name not in ("helper_id", "owner")))

    def as_anonymous_dict(self) -> Mapping[str, object]:
        return {"helper_id": self.helper_id, "record_digest": self.record_digest,
                "code_digest": self.code_digest, "binding_digest": self.binding_digest,
                "layout_digest": self.layout_digest}

@dataclass(frozen=True)
class FunctionRecord:
    function_id: str
    backend: str
    module_digest: str
    source_digest: str
    layout_digest: str
    profile_digest: str
    record_digest: str
    argument_schema: str
    result_schema: str
    exception_schema: str
    island_id: str = ""
    artifact_digest: str = "0" * 64
    guard_baseline_digest: str = "0" * 64
    boundary_digest: str = "0" * 64
    call_edge_digest: str = "0" * 64
    manifest_digest: str = "0" * 64
    epoch: int = 0
    previous_ratchet: str = "0" * 64

    def __post_init__(self) -> None:
        for name in ("module_digest", "source_digest", "layout_digest", "profile_digest",
                     "record_digest", "artifact_digest", "guard_baseline_digest",
                     "boundary_digest", "call_edge_digest", "manifest_digest",
                     "previous_ratchet"):
            _digest(getattr(self, name), name)
        _anonymous_id(self.function_id, "function_id")
        _anonymous_id(self.backend, "backend")
        if type(self.epoch) is not int or self.epoch < 0:
            raise ValueError("invalid function record identity")
        if self.record_digest != self.authenticated_digest():
            raise ValueError("record_digest does not authenticate the function record")

    def authenticated_digest(self) -> str:
        return _function_record_digest(
            self.function_id, self.backend, self.module_digest,
            self.source_digest, self.layout_digest, self.profile_digest,
            self.argument_schema, self.result_schema, self.exception_schema,
            self.island_id, self.artifact_digest, self.guard_baseline_digest,
            self.boundary_digest, self.call_edge_digest, self.manifest_digest,
            self.epoch,
            self.previous_ratchet,
        )

    def as_anonymous_dict(self) -> Mapping[str, object]:
        return {"function_id": self.function_id, "backend": self.backend,
                "module_digest": self.module_digest, "source_digest": self.source_digest,
                "layout_digest": self.layout_digest, "profile_digest": self.profile_digest,
                "record_digest": self.record_digest, "authenticated_digest": self.authenticated_digest(),
                "island_id": self.island_id, "artifact_digest": self.artifact_digest,
                "guard_baseline_digest": self.guard_baseline_digest,
                "boundary_digest": self.boundary_digest, "call_edge_digest": self.call_edge_digest,
                "manifest_digest": self.manifest_digest,
                "epoch": self.epoch, "previous_ratchet": self.previous_ratchet}

def make_function_record(
    *,
    function_id: str,
    backend: str,
    module_digest: str,
    source_digest: str,
    layout_digest: str,
    profile_digest: str,
    argument_schema: str,
    result_schema: str,
    exception_schema: str,
    island_id: str = "",
    artifact_digest: str = "0" * 64,
    guard_baseline_digest: str = "0" * 64,
    boundary_digest: str = "0" * 64,
    call_edge_digest: str = "0" * 64,
    manifest_digest: str = "0" * 64,
    epoch: int = 0,
    previous_ratchet: str = "0" * 64,
) -> FunctionRecord:
    """Construct one authenticated final-backend record.

    Keeping digest calculation in one place prevents callers from accepting
    a record whose displayed digest differs from the fields used by the
    transaction gate.
    """

    digest = _function_record_digest(
        function_id, backend, module_digest, source_digest, layout_digest,
        profile_digest, argument_schema, result_schema, exception_schema,
        island_id, artifact_digest, guard_baseline_digest, boundary_digest,
        call_edge_digest, manifest_digest, epoch, previous_ratchet,
    )
    return FunctionRecord(
        function_id=function_id,
        backend=backend,
        module_digest=module_digest,
        source_digest=source_digest,
        layout_digest=layout_digest,
        profile_digest=profile_digest,
        record_digest=digest,
        argument_schema=argument_schema,
        result_schema=result_schema,
        exception_schema=exception_schema,
        island_id=island_id,
        artifact_digest=artifact_digest,
        guard_baseline_digest=guard_baseline_digest,
        boundary_digest=boundary_digest,
        call_edge_digest=call_edge_digest,
        manifest_digest=manifest_digest,
        epoch=epoch,
        previous_ratchet=previous_ratchet,
    )

def _function_record_digest(
    function_id: str,
    backend: str,
    module_digest: str,
    source_digest: str,
    layout_digest: str,
    profile_digest: str,
    argument_schema: str,
    result_schema: str,
    exception_schema: str,
    island_id: str,
    artifact_digest: str,
    guard_baseline_digest: str,
    boundary_digest: str,
    call_edge_digest: str,
    manifest_digest: str,
    epoch: int,
    previous_ratchet: str,
) -> str:
    return canonical_digest(
        "function-record-v1", function_id, backend, module_digest,
        source_digest, layout_digest, profile_digest, argument_schema,
        result_schema, exception_schema, island_id, artifact_digest,
        guard_baseline_digest, boundary_digest, call_edge_digest, manifest_digest, epoch,
        previous_ratchet,
    )

@dataclass(frozen=True)
class StateEnvelope:
    function_id: str
    backend: str
    island_id: str
    record_digest: str
    lease_digest: str
    guard_generation: str
    boundary_digest: str
    previous_ratchet: str
    input_digest: str
    output_digest: str = "0" * 64
    transaction_digest: str = "0" * 64
    post_state_digest: str = "0" * 64

    def __post_init__(self) -> None:
        for name in ("record_digest", "lease_digest", "guard_generation", "boundary_digest",
                     "previous_ratchet", "input_digest", "output_digest",
                     "transaction_digest", "post_state_digest"):
            _digest(getattr(self, name), name)

    def transaction(self) -> str:
        return canonical_digest(
            "state-envelope-v1",
            tuple(
                getattr(self, name) for name in self.__dataclass_fields__
                if name not in ("transaction_digest",)
            ),
        )

    @property
    def committed_transaction(self) -> str:
        """Digest the complete post-dispatch envelope used for commit AD."""

        return canonical_digest(
            "state-envelope-commit-v1",
            self.function_id,
            self.backend,
            self.island_id,
            self.record_digest,
            self.lease_digest,
            self.guard_generation,
            self.boundary_digest,
            self.previous_ratchet,
            self.input_digest,
            self.output_digest,
            self.post_state_digest,
        )

    def with_output(self, output_digest: str) -> "StateEnvelope":
        """Return the post-dispatch envelope without committing it."""

        return StateEnvelope(
            function_id=self.function_id,
            backend=self.backend,
            island_id=self.island_id,
            record_digest=self.record_digest,
            lease_digest=self.lease_digest,
            guard_generation=self.guard_generation,
            boundary_digest=self.boundary_digest,
            previous_ratchet=self.previous_ratchet,
            input_digest=self.input_digest,
            output_digest=output_digest,
            post_state_digest=self.post_state_digest,
        )

    def with_post_state(self, post_state_digest: str) -> "StateEnvelope":
        """Attach the post-dispatch state digest before commit."""

        return StateEnvelope(
            function_id=self.function_id,
            backend=self.backend,
            island_id=self.island_id,
            record_digest=self.record_digest,
            lease_digest=self.lease_digest,
            guard_generation=self.guard_generation,
            boundary_digest=self.boundary_digest,
            previous_ratchet=self.previous_ratchet,
            input_digest=self.input_digest,
            output_digest=self.output_digest,
            post_state_digest=post_state_digest,
        )

    def committed(self) -> "StateEnvelope":
        """Return an envelope whose transaction digest authenticates all fields."""

        return StateEnvelope(
            function_id=self.function_id,
            backend=self.backend,
            island_id=self.island_id,
            record_digest=self.record_digest,
            lease_digest=self.lease_digest,
            guard_generation=self.guard_generation,
            boundary_digest=self.boundary_digest,
            previous_ratchet=self.previous_ratchet,
            input_digest=self.input_digest,
            output_digest=self.output_digest,
            post_state_digest=self.post_state_digest,
            transaction_digest=self.committed_transaction,
        )

    def verify(self, *, require_commit: bool = False) -> bool:
        if require_commit:
            return self.transaction_digest == self.committed_transaction
        return self.transaction_digest in ("0" * 64, self.transaction())

    def as_anonymous_dict(self) -> Mapping[str, object]:
        return {"function_id": self.function_id, "backend": self.backend,
                "island_id": self.island_id, "record_digest": self.record_digest,
                "lease_digest": self.lease_digest, "guard_generation": self.guard_generation,
                "boundary_digest": self.boundary_digest, "previous_ratchet": self.previous_ratchet,
                 "input_digest": self.input_digest, "output_digest": self.output_digest,
                 "post_state_digest": self.post_state_digest,
                 "transaction_digest": self.transaction_digest,
                 "computed_transaction": self.transaction(),
                 "committed_transaction": self.committed_transaction}

def reject_duplicate_winners(records: Sequence[FunctionRecord]) -> None:
    ids = [item.function_id for item in records]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate native function winner")

def reject_duplicate_bodies(records: Sequence[FunctionRecord]) -> None:
    bodies = [(item.source_digest, item.module_digest) for item in records]
    if len(bodies) != len(set(bodies)):
        raise ValueError("duplicate native function body")

def anonymous_report(records: Iterable[object], *, schema: str = "pyobfuscator-native-records-v1") -> Mapping[str, object]:
    rows = []
    for item in records:
        method = getattr(item, "as_anonymous_dict", None)
        rows.append(method() if callable(method) else _anon(item))
    return {"schema": schema, "records": rows,
            "digest": canonical_digest(schema, tuple(rows))}

__all__ = (
    "FunctionDigest", "FunctionRecord", "ModuleDigest", "RuntimeHelperDigest",
    "StateEnvelope", "anonymous_report", "canonical_digest", "digest_bytes",
    "digest_callable", "digest_code_object", "digest_source",
    "make_function_digest", "make_function_record", "make_module_digest",
    "make_runtime_helper_digest", "reject_duplicate_bodies", "reject_duplicate_winners",
)
