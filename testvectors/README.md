<!--
SPDX-FileCopyrightText: © 2026 David Stainton
SPDX-License-Identifier: AGPL-3.0-only
-->

# Shared cryptographic test vectors

This directory holds test vectors that are read by the Go, Python and Rust
implementations of `hpqc`. The intention is to ensure byte-for-byte
agreement between the ports without copy-pasting hex literals into source
files.

## Layout

```
testvectors/
├── primitives/                 # primitives used by BACAP and friends
│   ├── sha512.json             #   curated by hand; not generated
│   ├── sha512_256.json
│   ├── blake2b_256.json, blake2b_512.json, blake2b_xof.json
│   ├── hkdf_blake2b.json
│   ├── aes_gcm_siv.json
│   ├── ed25519.json, blinded_ed25519.json
│   └── falcon_padded_*.json
├── bacap/                      # BACAP-level vectors (built atop primitives)
│   ├── message_box_index.json  #   ratchet advance
│   ├── box_id.json             #   box ID derivation
│   ├── encrypt.json            #   encrypt, sign, decrypt
│   ├── mutate_kdf_state.json   #   Contact Voucher re-seed
│   ├── layout.json             #   WriteCap, ReadCap, MessageBoxIndex bytes
│   ├── tombstone.json          #   boxes signed over the empty payload
│   ├── position.json           #   whether an index lies on a cap's stream
│   ├── negative.json           #   inputs every implementation must reject
│   └── bundle.json             #   all of the above plus the primitives, in one file
├── kem/                        # KEM vectors
│   ├── mlkem{512,1024}_{keygen,encapdecap,keycheck}.json
│   │                           #   NIST ACVP, copied from Cryptlib; 768 is in kem/mlkem768/testdata
│   ├── mlkem768_hedged.json    #   ML-KEM-768 (m pre-hash), from Go
│   ├── lean_mlkem{512,1024}_hedged_vectors.json
│   │                           #   ML-KEM-512/1024 (m pre-hash), from Cryptlib
│   ├── mceliece.json           #   Classic McEliece key derivation and decapsulation
│   ├── multirecipient_hybrid.json
│   │                           #   kem/mrhybrid round trips, replies and rejections
│   ├── schemes.json            #   key derivation and decapsulation of the other registered KEMs
│   ├── registry.json           #   every registered KEM with its sizes
│   ├── deterministic_encaps.json
│                               #   seeded encapsulation of the registered KEMs (kem.DeterministicEncapsulator)
│   └── sntrup761.json          #   sntrup761 seeded key derivation, encapsulation and implicit rejection
├── wycheproof/                 # selected C2SP Wycheproof JSON files and Apache-2.0 license
│   ├── mlkem_{512,768,1024}_test.json
│   └── mldsa_{44,65,87}_verify_test.json
├── nike/schemes.json           # keys, secrets and blinding of the registered NIKEs
├── nike/registry.json          # every registered NIKE with its key sizes
├── protocols/sealedbox.json    # sealed box ciphertexts over X25519 and X25519-CTIDH1024
├── kdr/                        # KEM double ratchet, from the Rust crate
│   ├── kdf.json                #   its key derivations and ratchet key pairs
│   └── session_*.json          #   two-party sessions, one file per scenario
├── sign/schemes.json           # key derivation and signatures of the registered signature schemes
├── sign/falcon_rust.json       # Falcon keys and signatures made by the Rust port, for Go
└── cmd/
    └── generate/               # Go program that emits the JSON files
```

The BACAP vectors cover several write caps, including indexes starting at a
random value, just below 2^63 and just below 2^64. Their expected values come
from the Go implementation, so passing them shows agreement with Go; the
Python port here and the Lean implementation in
[Cryptlib](https://github.com/katzenpost/cryptlib) both check every
file, including every rejection in `negative.json`.

The vectors form a hierarchy. If a Python (or Go) implementation fails the
BACAP-level vectors, the primitive-level vectors usually pinpoint where the
divergence is: a wrong HKDF parameter ordering, an off-by-one nonce slice in
blinded Ed25519, an AES-GCM-SIV AAD shape mismatch, and so on.

The selected Wycheproof vectors are copied from
[C2SP/wycheproof](https://github.com/C2SP/wycheproof) at commit
`65ca494727a52944c204441c860b039e6786b99b`. Their Apache-2.0 license is in
`wycheproof/LICENSE`. The consuming Go packages link only their files into
their `testdata/` directories. ML-DSA cases with a non-empty context are
skipped because the ML-DSA scheme reports `SupportsContext() == false` and
does not pass `SignatureOpts.Context` to its underlying verifier.

## How callers reach the vectors

Each test directory that consumes vectors carries a directory holding the
specific vector files its tests actually read, so listing it is itself
documentation of which vectors those tests depend on. On the Go side these
are per-file symlinks into this canonical tree; on the Python side they are
copies, since the sdist must carry real files.

The directory naming differs by language convention:

- **Go side**: each consuming package has a `testdata/` directory. Go's
  build tooling ignores any directory of that exact name during package
  discovery, so the symlinks do not affect builds.
- **Python side**: each test directory under `py/tests/` has a `vectors/`
  directory. This is the idiomatic name in Python cryptography libraries
  (`pyca/cryptography` uses the same). `py/tests/test_vector_copies.py`
  lists every copy with its canonical file and fails when one drifts.

For example, the Go side at `sign/ed25519/testdata/`:

```
sign/ed25519/testdata/
└── blinded_ed25519.json -> ../../../testvectors/primitives/blinded_ed25519.json
```

and the equivalent Python side at `py/tests/sign/ed25519/vectors/`:

```
py/tests/sign/ed25519/vectors/
└── blinded_ed25519.json        # copy of testvectors/primitives/blinded_ed25519.json
```

Python tests live under a top-level `py/tests/` tree that mirrors the
package structure under `py/hpqc/`, so the test layout is symmetric with
the package layout without shipping test code in the wheel.

## Regenerating

The vectors are not random. They are emitted by the Go program at
`testvectors/cmd/generate` from the canonical Go primitives. Regenerate with:

```sh
go run ./testvectors/cmd/generate
```

Commit the resulting JSON whenever the primitives change. `kem/mkem.json` is
randomised on every run; leave it alone unless the MKEM format changed. With
`-out` pointing elsewhere, copy `primitives/sha512.json` there first:
`bacap/bundle.json` is assembled from the files in the output directory.
Then refresh the Python copies of any changed files; from `py/`,
`pytest tests/test_vector_copies.py` prints the `cp` command for each.

`sign/falcon_rust.json` comes from the Rust port instead, so that Go checks
what Rust makes; from `rust/`:

```sh
HPQC_WRITE_VECTORS=1 cargo test --test falcon_vectors
```

The `kdr/` vectors come from the Rust crate instead, whose tests fail when
the committed files differ from what it generates. Regenerate them from
`rust/` with:

```sh
HPQC_WRITE_VECTORS=1 cargo test --lib protocols::kdr::vectors
```

## BACAP inputs

The BACAP vector files are generated from `bacap/inputs.json`, which describes
every case by its inputs only, never by an expected value. Three
implementations generate the files from it: the Go program above, the Python
port (`py/hpqc/bacap/gen_vectors.py`) and the Lean implementation in
Cryptlib. They must agree on every value, and each repository's tests
check that its generator reproduces the committed files. Add a case by
adding it to `inputs.json` and regenerating.

- `files` gives each vector file's `primitive` and `description`.
- `caps` are write caps, either an explicit `seed` and `index`, or a `seed`,
  an `hkdf_state` and a `start_idx64` from which the first index is one step
  on, as `NewMessageBoxIndex` does. `start_idx64` is a number, or
  `{"irwin_hall": bytes}`: two little-endian halves of 16 bytes, each with its
  top two bits cleared, added together.
- Byte strings are `{"hex": ...}`, `{"utf8": ...}`,
  `{"repeat": {"byte", "count"}}`, or `{"derive": {"label", "name", "length"}}`.
  The last is HKDF-BLAKE2b-512 with secret `"hpqc-vector-seed-" + label`, an
  empty salt and info `name`, as the generator's `deterministicBytes` does.
- One section per vector file lists its cases, naming a cap and the advance,
  context, plaintext or salt. `position` cases have a `kind` (`advance`,
  `foreign`, `mutated`, `tampered`, `behind`), and `negative` cases an
  `operation`, a `category` and the tampering to apply. The expected value of
  each is computed by the generator.

## File format

Every file is a JSON object with the same envelope:

```json
{
  "format_version": 1,
  "generator": "github.com/katzenpost/hpqc/testvectors/cmd/generate",
  "primitive": "blinded_ed25519",
  "description": "...",
  "vectors": [ { "name": "...", ... } ]
}
```

Binary fields are hex-encoded strings to keep the files diff-friendly.
