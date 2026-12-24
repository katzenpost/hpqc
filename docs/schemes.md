In bytes. FrodoKEM-640-SHAKE comes from circl; 976 and 1344 from
[go-frodokem](https://github.com/katzenpost/go-frodokem), which passes the
round-3 reference implementation's known-answer tests. The seed is
`DeriveKeyPair`'s, the reference key generation's randomness
`s || seedSE || z`.# Schemes

Every scheme registered in the Go, Python and Rust implementations, by the
name its registry accepts. Go and Rust look names up without regard to case.
Back to the [README](../README.md).

## Go

The Go registries are `nike/schemes`, `kem/schemes` and `sign/schemes`; each
has `ByName` and `All`.

### NIKE

| Primitive | Name | Security |
|---|---|---|
| X25519 | `x25519` | classic |
| X448 | `x448` | classic |
| CTIDH ([docs/ctidh.md](ctidh.md)) | `ctidh511`, `ctidh512`, `ctidh1024`, `ctidh2048` | post-quantum |
| CTIDH with X25519 | `CTIDH512-X25519`, `X25519-CTIDH1024` | hybrid |
| CTIDH with X448 | `CTIDH512-X448`, `CTIDH1024-X448`, `CTIDH2048-X448` | hybrid |

`CTIDH1024-X25519` is the legacy name of `X25519-CTIDH1024`. Both have the
same wire layout, X25519 first; new code should use `X25519-CTIDH1024`, whose
name matches it.

`nike/hybrid` also builds hybrids that are not registered, from two or more
NIKEs, with `hybrid.New(name, legs...)`; see
[docs/constructions.md](constructions.md#hybrid-nike).

The classical Diffie-Hellman group in `nike/diffiehellman` (MODP4096 from
RFC 3526) implements the NIKE interface but is not registered.

### KEM

| Primitive | Name | Security |
|---|---|---|
| ML-KEM, with round-3 Kyber's m ← H(m) pre-hash, which FIPS 203 omits; keys and ciphertexts are FIPS 203 compatible. X-Wing uses ML-KEM with the unhashed m. | `MLKEM512`, `MLKEM768`, `MLKEM1024` | post-quantum |
| HQC spec v5.1 (reference v5.1.1), the three NIST parameter sets. A private key is the 32-byte seed. Pre-FIPS: the wire format may change again when FIPS 207 is published. | `HQC-128`, `HQC-192`, `HQC-256` | post-quantum |
| FrodoKEM-SHAKE, round 3 (eFrodoKEM in ISO/IEC 18033-2 Amd 2), at NIST categories 1, 3 and 5; sizes below | `FrodoKEM-640-SHAKE`, `FrodoKEM-976-SHAKE`, `FrodoKEM-1344-SHAKE` | post-quantum |
| Classic McEliece | `mceliece348864`, `mceliece348864f`, `mceliece460896`, `mceliece460896f`, `mceliece6688128`, `mceliece6688128f`, `mceliece6960119`, `mceliece6960119f`, `mceliece8192128`, `mceliece8192128f` | post-quantum |
| Streamlined NTRU Prime sntrup761, with implicit rejection | `sntrup761` | post-quantum |
| Streamlined NTRU Prime 4591^761, round 1, deprecated | `sntrup4591761` | post-quantum |
| X-Wing, which pre-combines ML-KEM-768 and X25519 | `XWING` | hybrid |
| ML-KEM with X25519 | `MLKEM512-X25519`, `MLKEM768-X25519`, `MLKEM1024-X25519` | hybrid |
| ML-KEM-1024 with X448 | `MLKEM1024-X448` | hybrid |
| Kyber768 with X25519 | `Kyber768-X25519` | hybrid |
| HQC with X25519, and HQC-256 with X448 | `HQC-128-X25519`, `HQC-192-X25519`, `HQC-256-X25519`, `HQC-256-X448` | hybrid |
| ML-KEM-768, X25519 and HQC-128, three legs on three unrelated hardness assumptions. The HQC leg is spec v5.1 and its wire format may change again when FIPS 207 is published. | `MLKEM768-X25519-HQC` | hybrid |
| FrodoKEM-SHAKE with X448 | `FrodoKEM-640-SHAKE-X448`, `FrodoKEM-976-SHAKE-X448`, `FrodoKEM-1344-SHAKE-X448` | hybrid |
| sntrup761 with X25519 or X448. Not OpenSSH's `sntrup761x25519-sha512`, see below. | `sntrup761-X25519`, `sntrup761-X448` | hybrid |
| Round-1 NTRU Prime with X448, deprecated | `sntrup4591761-X448` | hybrid |
| Classic McEliece with X25519 | `mceliece348864-X25519`, `mceliece348864f-X25519`, `mceliece460896-X25519`, `mceliece460896f-X25519`, `mceliece6688128-X25519`, `mceliece6688128f-X25519`, `mceliece6960119-X25519`, `mceliece6960119f-X25519`, `mceliece8192128-X25519`, `mceliece8192128f-X25519` | hybrid |
| ML-KEM-768 with Classic McEliece and X25519 | `MLKEM768-mceliece348864-X25519` | hybrid |
| ML-KEM with X448 and HQC (HQC-192 with ML-KEM-768, HQC-256 with ML-KEM-1024) | `MLKEM768-X448-HQC`, `MLKEM1024-X448-HQC` | hybrid |
| ML-KEM with X448 and Classic McEliece 348864 | `MLKEM768-X448-mceliece348864`, `MLKEM1024-X448-mceliece348864` | hybrid |
| ML-KEM-1024, X448, CTIDH-1024 and Classic McEliece 348864, four legs on four unrelated hardness assumptions | `MLKEM1024-X448-CTIDH1024-mceliece348864` | hybrid |
| ML-KEM-1024, X448 and FrodoKEM-1344-SHAKE: module-LWE, curve discrete log and unstructured LWE, all at category 5 | `MLKEM1024-X448-FrodoKEM-1344-SHAKE` | hybrid |
| NIKEs through the KEM adapter | `x25519`, `x448`, `ctidh511`, `ctidh512`, `ctidh1024`, `ctidh2048`, `CTIDH512-X25519`, `CTIDH1024-X448` | as the NIKE |

Every hybrid except `XWING` is built with the KEM combiner. hpqc has its own
ML-KEM-768 and X25519 combination alongside X-Wing because of the combiner's
security property; see [docs/constructions.md](constructions.md). The
adapter and combiner also build schemes that are not registered, from any
NIKE and any set of KEMs.

#### FrodoKEM sizes

In bytes. FrodoKEM-640-SHAKE comes from circl; 976 and 1344 from
[go-frodokem](https://github.com/katzenpost/go-frodokem), which passes the
round-3 reference implementation's known-answer tests. The seed is `DeriveKeyPair`'s, the reference key generation's
randomness `s || seedSE || z`.

| Name | Public key | Private key | Ciphertext | Shared secret | Seed |
|---|---|---|---|---|---|
| `FrodoKEM-640-SHAKE` | 9616 | 19888 | 9720 | 16 | 48 |
| `FrodoKEM-976-SHAKE` | 15632 | 31296 | 15744 | 24 | 64 |
| `FrodoKEM-1344-SHAKE` | 21520 | 43088 | 21632 | 32 | 80 |
| `FrodoKEM-640-SHAKE-X448` | 9672 | 19944 | 9776 | 32 | 80 |
| `FrodoKEM-976-SHAKE-X448` | 15688 | 31352 | 15800 | 32 | 96 |
| `FrodoKEM-1344-SHAKE-X448` | 21576 | 43144 | 21688 | 32 | 112 |
| `MLKEM1024-X448-FrodoKEM-1344-SHAKE` | 23144 | 44776 | 23256 | 32 | 176 |

#### Deterministic encapsulation

These schemes implement `kem.DeterministicEncapsulator`
([constructions.md](constructions.md#deterministic-encapsulation)). A hybrid
built with the combiner supports it when every leg does, with the legs' seeds
concatenated in leg order.

| Scheme | Deterministic encapsulation | Seed |
|---|---|---|
| `MLKEM512`, `MLKEM768`, `MLKEM1024` | yes | 32 bytes: m, pre-hashed with SHA3-256 as `Encapsulate` does |
| `HQC-128`, `HQC-192`, `HQC-256` | yes | 32, 40, 48 bytes: m (16, 24, 32) followed by the 16-byte salt |
| `FrodoKEM-640-SHAKE`, `FrodoKEM-976-SHAKE`, `FrodoKEM-1344-SHAKE` | yes | 16, 24, 32 bytes: the message mu, as the reference implementation draws it |
| Classic McEliece, all ten parameter sets | yes | circl's `EncapsulationSeedSize`, 48 bytes |
| `sntrup761`, `sntrup4591761` | yes | 32 bytes |
| `x25519`, `x448`, `ctidh511`, `ctidh512`, `ctidh1024`, `ctidh2048` (NIKEs through the adapter) | yes | 32 bytes: the ephemeral key pair is `DeriveKeyPair(seed)` |
| Every combiner hybrid of the above, including `MLKEM768-X25519`, `MLKEM1024-X448`, `MLKEM768-X25519-HQC`, `Kyber768-X25519`, the HQC, FrodoKEM, NTRU Prime, Classic McEliece and CTIDH hybrids | yes | the legs' seeds concatenated; `MLKEM768-X25519` takes 64 bytes (32 for ML-KEM, 32 for X25519) |
| `XWING` | no | `filippo.io/mlkem768/xwing` exports no derandomized encapsulation; `kem.EncapsulateDeterministically` returns `kem.ErrNoDeterministicEncapsulation` |

#### Migrating from sntrup4591761

`sntrup4591761` and `sntrup4591761-X448` are round-1 Streamlined NTRU Prime,
without implicit rejection. Their replacements are `sntrup761` and
`sntrup761-X448` (or `sntrup761-X25519`). Sizes differ (sntrup761: public
key 1158, private key 1763, ciphertext 1039 bytes) and there is no wire
compatibility, so keys must be regenerated and both peers switched
together. The round-1 schemes stay registered for now and will be removed
in a future release; see [PLANNED_CHANGES.md](../PLANNED_CHANGES.md).

`sntrup761` is byte compatible with OpenSSH's and the NTRU Prime reference
KEM. The hybrids are not compatible with OpenSSH's `sntrup761x25519-sha512`:
they join the two shared secrets with hpqc's KEM combiner, where OpenSSH
hashes them with SHA-512.

### Signatures

| Primitive | Name | Security |
|---|---|---|
| Ed25519 | `Ed25519` | classic |
| Ed448 | `Ed448` | classic |
| ML-DSA (FIPS 204) | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | post-quantum |
| SPHINCS+ SHAKE-256f | `Sphincs+` | post-quantum |
| Falcon, padded | `Falcon-padded-512`, `Falcon-padded-1024` | post-quantum |
| ML-DSA with Ed25519 | `ML-DSA-44-Ed25519`, `ML-DSA-65-Ed25519`, `ML-DSA-87-Ed25519` | hybrid |
| Dilithium2 with Ed25519, Dilithium3 with Ed448 | `Ed25519-Dilithium2`, `Ed448-Dilithium3` | hybrid |
| SPHINCS+ with Ed25519 and Ed448 | `Ed25519-Sphincs+`, `Ed448-Sphincs+` (legacy alias `Ed25519 Sphincs+`) | hybrid |
| Falcon, padded, with Ed25519 | `Falcon-padded-512-Ed25519`, `Falcon-padded-1024-Ed25519` | hybrid |

SPHINCS+ is not built on Windows, where `sphincsplus.Scheme()` returns nil and
the SPHINCS+ hybrids are nil, so neither SPHINCS+ nor its hybrids (nor the
legacy alias) is registered there.

## Python

The Python port covers a subset; anything missing here is Go only. Its
schemes are constructed directly rather than looked up by name.

| Kind | Primitive | Class | Security |
|---|---|---|---|
| NIKE | X25519 | `hpqc.nike.x25519.X25519` (`x25519`) | classic |
| NIKE | CTIDH | `hpqc.nike.ctidh511.CTIDH511`, and likewise for 512, 1024 and 2048 (`ctidh511`, ...) | post-quantum |
| NIKE | Any two NIKEs (the Go port takes two or more) | `hpqc.nike.hybrid.HybridNIKE` | hybrid |
| Protocol | MKEM over any NIKE | `hpqc.protocols.mkem.MKEMScheme` | as the NIKE |
| Protocol | Sealed box over any NIKE | `hpqc.protocols.sealedbox.SealedBoxScheme` | as the NIKE |
| Signature | Ed25519, verify only | `hpqc.sign.ed25519.Ed25519Scheme` (`Ed25519`) | classic |
| Signature | Blinded Ed25519, sign and verify, for BACAP | `hpqc.sign.ed25519.SigningKey`, `BlindedSigningKey`, `VerifyKey` | classic |
| Signature | Falcon-padded-512, verify only | `hpqc.sign.falcon.FalconPadded512Scheme` (`Falcon-padded-512`) | post-quantum |
| Signature | Falcon-padded-512 with Ed25519, verify only | `hpqc.sign.hybrid.FalconPadded512Ed25519` (`Falcon-padded-512-Ed25519`) | hybrid |

The port also carries BACAP (`hpqc.bacap`) and the Contact Voucher
(`hpqc.voucher`). Ed25519 comes from `pynacl`. Falcon comes from `pqcrypto`,
which vendors the same PQClean C as the Go side and is an optional extra:
`pip install 'hpqc[falcon]'`. Signing and key generation for the
post-quantum schemes are Go only. See [py/README.md](../py/README.md).

## Rust

The Rust registries are `hpqc::nike::schemes`, `hpqc::kem::schemes`,
`hpqc::sign::schemes`, `hpqc::aead::schemes`, `hpqc::hash::schemes` and
`hpqc::pwkdf::schemes`; each has `by_name` and `all`. See
[rust/README.md](../rust/README.md).

| Kind | Names |
|---|---|
| NIKE | `x25519`, `x448` |
| KEM | every Go KEM, in Go's order, but `sntrup4591761` and `sntrup4591761-X448`; FrodoKEM, Classic McEliece, sntrup761 and CTIDH each sit behind a cargo feature |
| Signature | `Ed25519`, `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, each ML-DSA with `-Ed25519`, `Falcon-padded-512`, `Falcon-padded-1024`, each Falcon with `-Ed25519` |
| AEAD | `XChaCha20-Poly1305`, `ChaCha20-Poly1305`, `AES-256-GCM-SIV` |
| Hash | `BLAKE2b-256`, `BLAKE2b-512`, `SHA-256`, `SHA-512`, `SHA-512/256`, `SHA3-256`, `SHA3-512` |
| Password KDF | `Argon2id` |

The Rust encodings are byte compatible with Go's. Rust derives Falcon keys
from a seed, and so the Falcon hybrids' too; Go cannot, as PQClean has no
seeded key generation, and its `DeriveKey` panics. Go reads and uses the keys
Rust derives.

The AEAD, hash and password KDF registries are Rust only for now; Go has
no counterparts yet.

Each AEAD declares a nonce policy, and `hpqc::aead::random_nonce` refuses
a scheme whose nonces are unsafe to draw at random:

| AEAD | Key, nonce, tag | Nonce policy |
|---|---|---|
| `XChaCha20-Poly1305` (draft-irtf-cfrg-xchacha) | 32, 24, 16 | `Random`: random nonces are safe |
| `ChaCha20-Poly1305` (RFC 8439) | 32, 12, 16 | `Unique`: a nonce must never repeat under a key; use a counter |
| `AES-256-GCM-SIV` (RFC 8452) | 32, 12, 16 | `MisuseResistant`: a repeat only reveals equal messages; random nonces are safe |

`Argon2id` (RFC 9106, version 0x13) takes `m` (memory in KiB), `t`
(passes) and `p` (lanes), written as text such as `m=65536,t=3,p=4` so a
header can carry them. It needs a salt of at least 16 bytes. Its profiles
are RFC 9106's two recommendations: `rfc9106`, the default,
`m=2097152,t=1,p=4` (2 GiB), and `rfc9106-low-memory`, `m=65536,t=3,p=4`
(64 MiB). A reader should check `memory_size` against a limit before
deriving with parameters from a file.
