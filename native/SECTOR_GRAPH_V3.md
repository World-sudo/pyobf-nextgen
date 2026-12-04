# Sector Graph v3 (SGR3)

This document specifies the binary graph consumed by `sector_core`. It is a
build/runtime ABI: changing it requires matching changes to
`pyobfuscator/packaging/native_sector.py`, the native readers, adapters, and
interoperability/tamper tests.

## Security boundary and failure model

SGR3 stores independently authenticated module, resource, and Native Function
IR records behind an encrypted, route-sharded catalog. Business names occur
only inside catalog shard plaintext; kind-2 function records use an opaque
24-byte route name instead of the Python function name. Opening a graph verifies
the global root and every shard ciphertext commitment, but does not decrypt
catalog names or record payloads.

A named lookup derives one keyed route, selects one shard, authenticates and
decrypts only that shard, validates all entries in the temporary view, and
wipes the view when the lookup ends. Directory traversal necessarily visits all
shards, but opens them one at a time and wipes each view before opening the
next. A record payload is read only after a successful named lookup.

Malformed data, integer overflow, route collision, authentication failure,
record mismatch, and ratchet failure are indistinguishable reader failures.
Release adapters expose them as a bare `RuntimeError()`. Platform, Python ABI,
and target mismatch remain readable environment diagnostics outside this
protocol.

All multi-byte integers are unsigned big-endian. A reader accepts at most
1,048,576 records, eight catalog shards, and a one-gibibyte graph. It rejects
overflow, overlap, truncation, duplicate routes/records, and trailing data
before returning a reader handle.

## Header

The graph begins with a fixed 96-byte header:

| Offset | Field | Size | Meaning |
| ---: | --- | ---: | --- |
| 0 | `magic` | 8 | ASCII `PYOSECT3` |
| 8 | `version` | 1 | `3` |
| 9 | `target` | 1 | `1` Windows abi3, `2` Android arm64 API 24 |
| 10 | `profile` | 1 | `1` adaptive, `2` maximum |
| 11 | `layout_tag` | 1 | Encodes catalog, record, and lookup dialects |
| 12 | `marker` | 16 | Deterministic per-build variant material |
| 28 | `record_count` | 4 | Number of module/resource/function records |
| 32 | `shard_count` | 4 | Number of nonempty encrypted catalog shards |
| 36 | `route_salt` | 16 | Keyed route-to-shard distribution material |
| 52 | `catalog_region_size` | 8 | Total shard ciphertext bytes |
| 60 | `descriptor_region_size` | 4 | `shard_count * 96` |
| 64 | `root_commitment` | 32 | Global keyed BLAKE2s commitment |

The body is:

```text
header_96
+ shard_count * shard_descriptor_96
+ physically shuffled shard ciphertexts
+ record_count * (record_header_74 + record ciphertext)
```

`root_commitment` is BLAKE2s-256 keyed by the derived master key over
`b"pyobfuscator-sgr3-root\0"` followed by every graph byte except the 32-byte
root field itself. It therefore commits to all descriptors, shard ciphertexts,
record headers, tags, routes, epochs, and record ciphertexts before any catalog
shard is decrypted.

## Catalog shard descriptors

Each logical shard has one 96-byte descriptor:

| Field | Size |
| --- | ---: |
| `shard_index` | 4 |
| `entry_count` | 4 |
| `cipher_offset` | 8 |
| `cipher_size` | 8 |
| `nonce` | 24 |
| `tag` | 16 |
| `ciphertext_commitment` | 32 |

Descriptors are stored by logical shard index; shard ciphertexts use a
deterministically shuffled physical order. Every shard is nonempty. The reader
checks that descriptors cover exactly the declared catalog region, do not
overlap, and collectively contain exactly `record_count` entries.

Each `ciphertext_commitment` is a keyed BLAKE2s digest over the target/profile,
marker, route salt, logical index, entry count, physical offset/size, nonce,
tag, and ciphertext. Startup recomputes all commitments from the release file.
This detects corruption in an unopened shard without exposing that shard's
business names.

## Keys, routes, and dialects

The final layer handoff supplies a 32-byte `project_token`; it is not encoded as
a plaintext catalog field. The master key, routes, shard keys, record keys,
authenticated data, and ratchet nonces are BLAKE2s derivations bound to the
target, profile, marker, variant witness, and relevant record metadata.

The generated native variant selects real byte-order dialects for:

- master, route, shard-key, record-key, and authenticated-data derivation;
- catalog entry field layout;
- record header field layout;
- in-shard lookup order;
- ratchet scheduling and witness derivation.

The Python builder and C reader must use exact unsigned 32-bit arithmetic for
variant witness operations. In particular, rotate inputs are truncated to
`uint32` before rotation. These dialects are authenticated protocol choices,
not dead branches or unauthenticated decoration.

Catalog shards and records use Monocypher 4.0.3 `crypto_aead_lock/unlock`,
XChaCha20-Poly1305 with a 32-byte key and 24-byte nonce. BLAKE2s uses the
vendored reference implementation in native builds. No custom stream cipher or
authentication tag is used.

## Catalog shard plaintext

An authenticated shard plaintext begins with:

```text
shard_index_u32_be + entry_count_u32_be + variant_witness_u32_be
```

It is followed by `entry_count` entries. Every entry carries exactly these
logical fields, in one of four authenticated layouts:

```text
kind_u8
flags_u8
logical_name_length_u32_be
logical_name_bytes
route_16
record_index_u32_be
```

The reader validates the shard header and witness, recomputes every route from
`kind + logical_name`, recomputes the route-to-shard mapping, checks kind/flags/
route against the referenced record header, and rejects duplicate names,
routes, or record indexes inside the view. A temporary view owns both decrypted
bytes and parsed entries; both are wiped when the lookup or traversal step
ends.

Record kinds are protocol boundaries:

| Kind | Payload | Flags | Allowed operation |
| ---: | --- | --- | --- |
| `0` | `PYO_MOD4` module envelope | bits `0..1` only | module `exists/read`; `PYO_MOD3` is v1 legacy compatibility |
| `1` | resource bytes | bits `0..1` only | resource `exists/read/children` |
| `2` | `PYOFNC2` binding envelope containing `PYOFIR2` | exactly zero | native `execute_bound`; raw `PYOFIR1` is v1 legacy compatibility |

The generic read, existence, and traversal interfaces reject kind `2`; callers
cannot use them to retrieve plaintext Function IR as an ordinary record.

## Lookup behavior

For module/resource `exists(kind, name)` and `read(kind, name)`:

```text
caller name
 -> keyed 128-bit route
 -> keyed route-to-shard selection
 -> read and verify selected shard ciphertext
 -> AEAD-open selected shard only
 -> validate temporary shard view
 -> route lookup using the generated lookup dialect
 -> wipe temporary shard view
```

The absence of a route is returned only after a valid shard was authenticated.
An invalid shard is never treated as a normal miss.

Resource traversal cannot know which routes share a path prefix without seeing
names. `children(kind, prefix)` therefore opens all shards sequentially, derives
the minimum direct-child result, wipes every temporary shard view, sorts the
result, and returns only the requested child names and flags. It does not keep a
persistent full-catalog plaintext or expose an inventory API.

## Records and in-memory ratchet

Each record has a fixed 74-byte header followed by ciphertext. Four generated
layouts permute the same authenticated fields:

```text
kind_u8 + flags_u8 + route_16 + epoch_u64_be
+ nonce_24 + cipher_length_u64_be + tag_16
```

On the first successful module/resource read, the reader loads only that record
ciphertext, derives its epoch key and authenticated data, and AEAD-opens it.
Before returning the plaintext buffer, the reader re-encrypts the same plaintext
under a newly derived nonce and `epoch + 1`, replaces the in-memory ciphertext/
tag/metadata, and wipes the previous owned ciphertext. Subsequent reads use the
latest in-memory epoch; the release file is not modified.

The adapter copies the current payload into the required Python or C ABI result,
then calls `pyo_sector_free_buffer(pointer, size)`, which wipes and frees the
native plaintext buffer. This narrows lifetime and scope; it does not claim to
hide a module from an attacker who controls the interpreter while that module
is compiled or executed.

## Native Function IR records

Kind-2 records have two generations. New builds use the v2 path below:

```text
PYO_MOD4 module read
    -> module ticket captured by the module's private bridge
    -> execute_bound(route, ticket, arguments)
    -> kind-2 lookup and authenticated record open
    -> PYOFNC2 binding envelope
    -> PYOFIR2 validation and execution
    -> PYORES2 result
```

The Python function and argument names are not stored in the opaque kind-2
route or in the IR. The generated route is the graph's opaque 24-byte route
name. The outer Sector record AEAD authenticates the complete function payload,
including the binding envelope; the envelope adds a separate module/route
binding check before the IR is handed to the executor.

### `PYO_MOD4` module envelope

Kind-0 records in the current packaging path contain the following exact
sequence. The magic is nine bytes because `PYO_MOD4\0` includes the trailing NUL;
the source-size field therefore starts at offset 9. All integer fields are
unsigned big-endian.

```text
magic                 9    ASCII PYO_MOD4\0
source_size           4    UTF-8 source byte count
module_ticket        32    fixed module binding ticket
seal_name_size        1    u8
seal_name             N    ASCII
seal_secret           8    u64
drift_count            1    u8
for each drift:
    drift_size         1    u8
    drift_name         N    ASCII
bridge_name_size       1    u8
bridge_name           N    ASCII; if nonempty, an identifier
source            source_size bytes of UTF-8 source
```

The loader requires the source to consume the remainder exactly. It captures
the 32-byte ticket in the private bridge and exposes `execute_bound` for a
current v2 module. A module with an empty ticket uses the legacy `execute`
bridge instead. The ticket is not a license or device binding: the packager
derives it as keyed BLAKE2s-256 with the 32-byte `project_token` key over:

```text
b"pyobfuscator-native-module-ticket-v1\0"
+ target_code_u8 + profile_code_u8
+ variant_word_u32_be
+ module_name_size_u16_be + module_name_utf8
+ seal_name_size_u8 + seal_name_ascii
+ seal_secret_u64_be
+ drift_blob_size_u32_be + drift_blob
+ BLAKE2s-256(source_utf8)
```

`drift_blob` is the concatenation of each ASCII drift name followed by one NUL,
in source order. This is a deterministic per-build binding to the target,
profile, generated variant, module name, seal metadata, drift metadata, and
exact protected source artifact.

`PYO_MOD3\0` is retained for v1 legacy compatibility. It has the same module
metadata/source layout after `source_size`, but has no 32-byte ticket; its
loader path installs the unbound legacy `execute` bridge. New module artifacts
use `PYO_MOD4`.

### `PYOFNC2` binding envelope

A current v2 kind-2 record is not a bare `PYOFIR2` program. After the record is
decrypted, its payload must be:

```text
magic                 8    ASCII PYOFNC2\0
module_ticket        32    fixed ticket
route_size            2    u16, big-endian
route            route_size bytes
program          remaining bytes, beginning with PYOFIR2\0
```

`pyo_sector_execute_bound` performs the kind-2 route lookup, authenticates and
decrypts the selected record, then requires a 32-byte caller ticket that equals
the envelope ticket in constant time. It also requires the envelope route size
to equal the call's route size and the envelope route bytes to equal the call's
route bytes. The bytes immediately after the route must be `PYOFIR2\0`.
Kind-2 record flags must be zero. A bare `PYOFIR2` record is rejected by the
Sector core, so v2 cannot be replayed without its module binding.

The native C entry point is:

```c
pyo_sector_execute_bound(
    reader, route, route_size, module_ticket, module_ticket_size,
    arguments, arguments_size, result_out, result_size_out)
```

Windows exposes `execute_bound(reader_capsule, route_bytes, ticket_bytes,
argument_tuple)`. Android exports `pyo_android_sector_execute_bound` with the
same C argument order. The operation locks the reader, opens only the selected
record, validates the binding and IR, executes, and ratchets the record only
after native result encoding succeeds. Lookup, authentication, ticket/route
mismatch, malformed arguments, IR validation, execution, result-encoding, and
ratchet failures do not commit a successful execution; plaintext IR and
temporary result/argument storage are wiped on cleanup before the lock is
released.

### `PYOFIR2` program

All fields in the 48-byte header are unsigned big-endian:

| Offset | Field | Size | Rule |
| ---: | --- | ---: | --- |
| 0 | magic | 8 | `PYOFIR2\0` |
| 8 | version | 2 | `2` |
| 10 | argument_count | 2 | at most 32 |
| 12 | result_type | 2 | valid value tag `0..4` |
| 14 | max_stack | 2 | `1..256` |
| 16 | local_count | 2 | at most 256 |
| 18 | capability_count | 2 | at most 4; must match distinct used IDs |
| 20 | reserved | 2 | zero |
| 22 | reserved | 2 | zero |
| 24 | constant_count | 4 | at most 4,096 |
| 28 | instruction_count | 4 | `1..65,535` |
| 32 | constant_blob_size | 4 | exact encoded byte count |
| 36 | max_steps | 4 | `0` means no strategy-imposed work cap; a nonzero value is an authenticated explicit limit |
| 40 | max_value_bytes | 4 | `0` means no strategy-imposed encoded-value cap; a nonzero value is an authenticated explicit limit |
| 44 | flags | 4 | zero |

The header is followed by `argument_count` argument-type bytes,
`local_count` local-type bytes, exactly `constant_blob_size` bytes of typed
constants, and exactly `instruction_count * 8` instruction bytes. Argument
types are tags 1 through 4; local types may also be `None` (tag 0). New v2
lowering emits zero for both strategy budgets. A zero budget does not bypass
validation: all framed lengths remain authenticated `u32` values, parsing must
consume the exact framing with no trailing bytes, and argument, constant,
instruction, stack, and local limits remain mandatory. Native allocation and
size arithmetic are checked; allocation failure and normal OS/process address
space limits remain failure conditions.

The value tags are `0=None`, `1=bool`, `2=int`, `3=UTF-8 text`, and `4=bytes`.
The v2 wire value encoding is:

```text
tag_u8 + reserved_zero_3 + payload_size_u32_be + payload
```

`None` has an empty payload. A bool has one byte, exactly `0` or `1`. Text is
strictly valid UTF-8. Text and bytes are bounded by `max_value_bytes` only
when that authenticated field is nonzero; their wire framing is otherwise
bounded by `u32`, exact parsing, checked native allocation, and the process
resource limits. The same encoding is used for constants, v2 arguments, and
the v2 result.

#### Signed-magnitude bigint

Although the public value tag remains `2`, v2 integers are not fixed-width
int64 values. Their payload is signed-magnitude, with a sign byte followed by
an unsigned big-endian magnitude:

```text
sign_u8 + magnitude_be
```

`sign` is `0` for positive and `1` for negative. The one canonical zero is
`00 00` (sign zero and one zero magnitude byte). Nonzero magnitudes must have
no leading zero byte. Negative zero, a missing magnitude, an invalid sign, and
all other non-canonical encodings are rejected. The encoded payload, including
the sign byte, is subject to `max_value_bytes` only when it is nonzero. C keeps
the value as sign `-1/0/1` plus little-endian base-2^32 limbs, wiping and
freeing limbs on every cleanup path. Checked allocation arithmetic and the
platform resource limits remain mandatory.

The arithmetic, comparison, shift, and bitwise instructions operate on this
bigint representation. Division is Python-style floor division and modulo;
division by zero, negative/too-large shifts, malformed values, an explicit
nonzero bound, allocation failure, or another resource failure fails closed.

`max_steps` is a **per-native-transaction** work budget when the authenticated
field is nonzero, not merely an opcode counter. Each executed IR instruction
consumes work, and byte-oriented parsing, cloning, comparison, result encoding,
and capability processing consume one additional unit for each started 1 KiB of
relevant input or output. Static IR parsing and CFG validation must complete
before the transaction counter is reset; an explicit call budget therefore
applies to argument decoding, execution, capability work, and result encoding.
For new v2 and Android AOT records `max_steps = 0` means that this policy cap is
not imposed. Any explicit-bound or resource failure returns no valid result and
does not advance the record ratchet.

### Opcodes and capability allowlist

Instruction encoding is `opcode_u8 + reserved_zero_3 + operand_u32_be`.
No-operand instructions require operand zero. The v2 opcode numbers are:

| Opcode | Meaning |
| ---: | --- |
| `1` | `LOAD_ARG` |
| `2` | `LOAD_CONST` |
| `3..6` | unary `not`, positive, negative, bitwise inverse |
| `7..16` | integer arithmetic/bitwise/shift; add also supports same-type text/bytes concatenation and multiply supports text/bytes by integer |
| `17..22` | equality/ordered comparisons for equal statically typed values |
| `23..24` | short-circuit conditional jumps (`*_IF_FALSE/TRUE_OR_POP`) |
| `25` | `POP_JUMP_IF_FALSE` |
| `26` | `JUMP` |
| `27` | `RETURN` |
| `28` | `LOAD_LOCAL` |
| `29` | `STORE_LOCAL` |
| `30` | `POP_TOP` |
| `31` | `CALL_CAPABILITY` |
| `32` | `NOP` |
| `33..35` | reserved `RANGE_INIT`, `RANGE_CHECK`, `RANGE_STEP`; rejected |
| `36` | `FAIL`, terminal fail-closed instruction |

For `CALL_CAPABILITY`, the operand is:

```text
capability_id = operand >> 16
argument_count = operand & 0xffff
```

Only this fixed allowlist is callable. It is not a general Python callable or
attribute-lookup mechanism:

| ID | Fixed operation and contract | Result |
| ---: | --- | --- |
| `1` | `hmac.compare_digest(left, right)`; two same-type `str` or `bytes`; native text path requires ASCII | `bool` |
| `2` | `hashlib.blake2s(data, key=optional_key, digest_size=32).digest()`; bytes data, optional bytes key within the BLAKE2s key limit | 32-byte `bytes` |
| `3` | `int.from_bytes(data, "big", signed=False)`; bytes length exactly 2, 4, or 8 | bigint |
| `4` | `value.to_bytes(width, "big", signed=False)`; nonnegative value, width exactly 2, 4, or 8, and value fits | `bytes` |

The compiler emits only these fixed shapes. Dynamic calls, arbitrary Python
callables, attribute lookup, globals, containers, exceptions, generators, and
coroutines are outside the protocol. The header's `capability_count` must equal
the number of distinct capability IDs used by reachable instructions; the C
validator enforces this with a capability bit mask/popcount.

### Structured CFG and loops

The v2 compiler accepts structured `if`, `while`, and `for name in range(...)`
with one through three positional range arguments, plus `break`, `continue`,
and loop `else`. It tracks local types and definite assignment. A local load is
valid only when every incoming path to that program point initialized the local;
at CFG joins, initialization is merged by intersection.

There is deliberately no active range opcode contract. `for range` is lowered
to local loads/stores, bigint constants and arithmetic, comparisons, conditional
jumps, and a backward `OP_JUMP`. Positive and negative steps use their
corresponding boundary comparisons. A zero step emits terminal `OP_FAIL`, so it
cannot become an accidental infinite loop. `while` uses the same ordinary CFG
instructions, and `break`/`continue` target the structured loop exits/back edge.
The reserved `RANGE_INIT`, `RANGE_CHECK`, and `RANGE_STEP` values are rejected
by both the Python and C validators.

The validator walks the reachable CFG and requires:

- exact stack depth and stack types at every join;
- conditional jump targets strictly forward and in range;
- `JUMP` targets in range, not self-loops, and not an immediate next-instruction no-op; backward `JUMP` edges are allowed for loops;
- terminal `RETURN` and `FAIL` instructions with no implicit fall-through;
- at least one reachable, correctly typed return and no unreachable instruction;
- valid operands, zero reserved bytes, zero flags, no stack underflow/overflow, and no trailing program bytes.

Multiple reachable returns are valid when each returns the declared
`result_type`; a return need not be the final instruction in the blob.

### `PYOARG2` and `PYORES2`

The v2 argument envelope is:

```text
PYOARG2\0 + version_u16(2) + count_u16 + encoded values
```

The count must equal the program's `argument_count`, and each value must have
the corresponding declared argument tag. Windows first encodes exact Python
`bool`, `int`, `str`, and `bytes` values in this envelope.

The native v2 result envelope is:

```text
PYORES2\0 + version_u16(2) + reserved_u16(0)
+ tag_u8 + reserved_zero_3 + payload_size_u32_be + payload
```

The adapter decodes one typed Python value on Windows; Android returns the C
ABI buffer and its caller frees it with the required size. Arguments, validator
state, execution stack, locals, bigint limbs, owned temporary values, plaintext
IR, and result buffers are wiped on their respective cleanup paths. This limits
native plaintext lifetime but cannot hide arguments, results, or execution from
a controller of the local process.

### v1 legacy compatibility

The v1 wire format remains readable only to preserve existing records and
artifacts; new native lowering emits v2. A legacy kind-2 record is a raw
`PYOFIR1\0` program, without `PYOFNC2`, and is invoked through the unbound
`execute_named` compatibility entry point. `pyo_sector_execute_named` is
implemented by calling `pyo_sector_execute_bound` with a null ticket and zero
ticket length. It can execute raw `PYOFIR1`; it must not be used as the v2
normal path, and a bare `PYOFIR2` is rejected.

The v1 program has a 32-byte header, followed by argument types, typed
constants, and eight-byte instructions:

| Offset | Field | Size | Rule |
| ---: | --- | ---: | --- |
| 0 | magic | 8 | `PYOFIR1\0` |
| 8 | version | 2 | `1` |
| 10 | argument_count | 2 | at most 32 |
| 12 | result_type | 2 | valid value tag |
| 14 | max_stack | 2 | `1..256` |
| 16 | constant_count | 4 | at most 4,096 |
| 20 | instruction_count | 4 | `1..65,535` |
| 24 | constant_blob_size | 4 | exact encoded byte count |
| 28 | flags | 4 | zero |

Its value tags are the same numeric tags, but tag `2` is fixed signed int64:
the payload is exactly eight bytes, two's-complement big-endian. Its argument
envelope is `PYOARG1\0 + version_u16(1) + count_u16 + encoded values`, and its
result envelope is `PYORES1\0 + version_u16(1) + reserved_u16(0)` followed by
the same typed-value framing. V1 uses one-byte bool payloads, strict UTF-8
text, and the same 1 MiB payload bound; arguments cannot be `None`, while
constants/results may be `None`.

V1 retains its older structural contract: jumps are forward only, every
instruction must be reachable, stack depth/types must agree at joins, and the
single typed return is required to be the final instruction. It has no locals,
capabilities, bigint representation, loops, `FAIL`, or `PYOFNC2` binding.

The Windows and Python adapters try the v2 argument/result envelope first. If
the record is an old raw v1 record, the v2 argument magic is rejected before
v1 execution or ratcheting, then the adapter retries with `PYOARG1` and accepts
`PYORES1`. That retry is a compatibility bridge for legacy records, not a v2
fallback or an alternative to the module ticket and `execute_bound` path.

## ABI

The current reader ABI is `0x00030002`. Windows capsules use
`pyo.sector.reader.v3`. Android exposes the C ABI in `sector_android.c` and
requires buffer size on free so plaintext can be wiped accurately.
