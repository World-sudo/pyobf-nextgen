# Native Prefix V4/V5 and Sector Graph Records

This document describes the native container formats emitted and read by this
repository. Prefix V4 and SGR3 remain compatible with existing artifacts.
Android hybrid releases use Prefix V5, SGR4, and Sector ABI `0x00030003`.

All integer fields are unsigned big-endian. Routes, tickets, function IDs, and
backend bindings are authenticated binary values, not public stable APIs.

## Compatibility

| Container | Graph | Status |
| --- | --- | --- |
| Prefix V2/V3 | SGR3 | Historical, read-compatible |
| Prefix V4 | SGR3 | Multi-section compatibility format |
| Prefix V5 | SGR4 | Current Android hybrid release |

V5 is Android-only. It does not silently downgrade when a required gate, graph,
image, descriptor, or authentication check fails.

## Prefix V4

Prefix V4 starts with `PYO_NATIVE_V4\0`. Its fixed header contains target,
profile, variant word, marker, section count, descriptor size, header size,
total size, and the legacy main-reader nonce/tag.

Each V4 descriptor is 96 bytes:

| Field | Size |
| --- | ---: |
| section kind/flags/codec/reserved | 4 |
| ordinal | 4 |
| packed offset, raw size, packed size | 24 |
| raw BLAKE2s digest | 32 |
| packed BLAKE2s digest | 32 |

The V4 header tag authenticates its fixed header, descriptors, and packed
payloads. V4 has one separately protected main-reader image. It does not have
V5's per-section AEAD fields and is retained for compatibility only.

## Prefix V5

Prefix V5 starts with `PYO_NATIVE_V5\0` and is the current Android hybrid
container. Stage-0 must be available to open other sections, so it is the only
clear section. It remains descriptor-bound and covered by header authentication.

The V5 fixed header contains `version=5`, target, profile, zero flags, variant
word, 16-byte marker, 3-5 section count, `descriptor_size=176`, header size,
and total size. It is followed by descriptors, a 16-byte header tag, and section
ciphertexts in descriptor order. Offsets are relative to the Prefix V5 magic.
Gaps, overlap, reordering, trailing bytes, unknown or duplicate kinds, and
omitted required sections are rejected.

Each V5 descriptor is 176 bytes:

| Field | Size |
| --- | ---: |
| kind, flags, codec, reserved | 4 |
| ordinal | 4 |
| ciphertext offset, raw size, packed size, ciphertext size | 32 |
| raw, packed, ciphertext BLAKE2s digests | 96 |
| XChaCha20-Poly1305 nonce | 24 |
| XChaCha20-Poly1305 tag | 16 |

Canonical sections are:

| Kind | Meaning | Required |
| ---: | --- | --- |
| 1 | clear Stage-0 gate image | yes |
| 2 | encrypted main Sector Reader image | yes |
| 3 | encrypted SGR4 Sector graph | yes |
| 4 | encrypted aggregate AOT image | no |
| 5 | encrypted aggregate Cython image | no |

Stage-0 uses required (`0x01`) and clear-bootstrap (`0x02`) flags, STORE, zero
nonce/tag, and equal raw/packed/ciphertext sizes. Every other section uses
deterministic STORE, raw DEFLATE, or XZ/LZMA selection, then independent
XChaCha20-Poly1305 protection. No main reader, Sector graph, AOT, or Cython
section is clear in V5.

Each encrypted section key is derived from the project token, kind, ordinal,
target, profile, variant word, and marker. Its associated data binds identity,
flags, codec, ordinal, raw/packed sizes, plaintext digests, and build context.
The header tag is keyed BLAKE2s-128 over the fixed header, descriptors, and all
stored bytes. Descriptors or payloads cannot be independently replaced while
preserving validity.

Python writes and loads only clear Stage-0. The gate reopens the single-file
container, validates V5 structure and joint binding, decrypts/decodes required
payloads, and stages images privately. It rechecks image facts, permissions,
size, digest, and image relationship before loading. Android `ctypes` requires
an ELF pathname on supported Pydroid builds, so temporary files are runtime
staging rather than delivered side files.

## SGR3 and SGR4

Both graphs begin with `PYOSECT3` or `PYOSECT4`, carry target/profile/variant
context, encrypted catalog shards, and an authenticated graph root. SGR3 keeps
its historical variant-selected record layouts. SGR4 has one canonical 116-byte
record header:

| Field | Size |
| --- | ---: |
| kind, flags, codec, reserved | 4 |
| epoch | 8 |
| route | 16 |
| nonce | 24 |
| raw size, packed size | 16 |
| raw SHA-256 | 32 |
| XChaCha20-Poly1305 tag | 16 |

SGR4 records are built as `raw plaintext -> deterministic codec -> AEAD ->
header + ciphertext`. The packed size is the ciphertext size. Record associated
data binds kind, flags, codec, route, epoch, sizes, raw SHA-256, and a variant
witness. The reader authenticates before decoding, requires exact decoded size
and end-of-stream consumption, then verifies raw SHA-256. It never recompresses
records at runtime. Only a successful transaction ratchets the record.

## Record Kinds

| Kind | Meaning | Allowed flags | Access surface |
| ---: | --- | ---: | --- |
| 0 | module | mask `0x03` | normal read/exists/children |
| 1 | resource | mask `0x03` | normal read/exists/children |
| 2 | native function | zero | bound execution only |
| 3 | AOT metadata | zero | metadata read/exists only |
| 4 | Cython metadata | zero | metadata read/exists only |

Normal read, exists, and children APIs reject kinds above 1. Function records
cannot be recovered through general APIs. Metadata uses a dedicated surface and
shares catalog lookup, authentication, locking, and ratchet behavior.

## Bound Function Envelopes

Kind-2 function records are fully authenticated before a lease is issued. The
reader compares their stored route and module ticket with facade/gate inputs.
Historical `PYOFNC2\0`, `PYOFNC3\0`, and `PYOFNC4\0` records remain readable
where their backend permits it.

Android hybrid output uses `PYOFNC5\0`:

| Field | Size |
| --- | ---: |
| magic and backend | 9 |
| module ticket | 32 |
| function ID | 16 |
| backend binding | 32 |
| module-binding and route sizes | 4 |
| module binding, route, program | variable |

The backend byte is `2` for IR, `3` for AOT, and `4` for Cython. The backend
binding is a BLAKE2s commitment over backend, function ID, ticket, module
binding, route, backend manifest digest, and image digest. A record cannot be
redirected to another backend/image by changing facade data only.

IR and AOT records carry authenticated `PYOFIR2\0` after the route. Cython
records contain no replayable IR: their transaction is selected by the
authenticated function ID and dispatches inside the loaded Cython image. Failed
acquisition, decode, guard, dispatch, or commit does not ratchet.

## Android Guard Scope

The gate chains checks across open, lease issue, post-Sector acquire,
pre-dispatch, post-dispatch, and pre-ratchet commit. Strict mode checks supported
tracer state, preload/injection indicators, and staged image facts. Audit mode
is explicitly non-release diagnostics. These checks are transaction-bound but
are not a trusted execution environment and cannot stop a local attacker who
controls the process from observing or patching execution.

This format adds no server, account system, device binding, license validation,
network authorization, or telemetry.
