# Constructions

How hpqc builds hybrids and protocols out of its primitives. Back to the
[README](../README.md); the scheme names are in [schemes.md](schemes.md).

## NIKE and KEM

A NIKE (non-interactive key exchange) is what is usually meant by
Diffie-Hellman: two parties each derive the same shared secret from their own
private key and the other's public key, with no interaction beyond publishing
those keys. A KEM (key encapsulation mechanism) works differently:
encapsulation takes a public key and returns a ciphertext and a freshly
generated shared secret, and the recipient recovers the same secret by
decapsulating the ciphertext with its private key.

Each family, and the signature schemes, is defined by three interfaces,
`Scheme`, `PublicKey` and `PrivateKey`:
[nike](https://pkg.go.dev/github.com/katzenpost/hpqc/nike#Scheme),
[kem](https://pkg.go.dev/github.com/katzenpost/hpqc/kem#Scheme) and
[sign](https://pkg.go.dev/github.com/katzenpost/hpqc/sign#Scheme). Code
written against them can switch primitives, or move to a hybrid, without
other changes.

## NIKE to KEM adapter

`kem/adapter` turns any NIKE into a KEM with a hashed ElGamal construction:

```
ENCAPSULATE(pk_recipient):
    pk_eph, sk_eph = GEN_KEYPAIR(RNG)
    ss = DH(sk_eph, pk_recipient)        // rejected if all zero
    return ct = pk_eph, key = PRF(ss, pk_recipient || pk_eph)

DECAPSULATE(sk_recipient, ct = pk_eph):
    ss = DH(sk_recipient, pk_eph)
    return PRF(ss, pk_recipient || pk_eph)
```

The deployed PRF is a BLAKE2b XOF keyed by `ss`, or by BLAKE2b-256 of `ss`
when `ss` is not 32 bytes.

The adapter also implements deterministic encapsulation
(`kem.DeterministicEncapsulator`, 32-byte seed): the ephemeral key pair is
`DeriveKeyPair(seed)`, which runs the NIKE's key generation over a BLAKE2b XOF
seeded with BLAKE2b-256(seed), and the rest is `ENCAPSULATE` unchanged.

## Hybrid NIKE

`nike/hybrid` combines two or more NIKEs into one NIKE by concatenation. A
hybrid public or private key is the component keys in order, and the shared
secret is the component shared secrets in order, with no hashing:

```
pk = pk_1 || ... || pk_n
sk = sk_1 || ... || sk_n
ss = DERIVE_SECRET_1(sk_1, pk_1') || ... || DERIVE_SECRET_n(sk_n, pk_n')
```

If any component secret is all zero, as X25519 and X448 produce for a
low-order peer point, the whole hybrid secret is zeroed so the degenerate
component cannot hide behind the others. The registered CTIDH/X25519 and
CTIDH/X448 hybrids are two-component instances of this construction, and
their wire layout is fixed; `hybrid.New` builds unregistered instances with
any number of components, such as a hybrid of several classical curves or
one whose legs live on different hardware. Each component key must have
its leg's concrete key type and each component secret its leg's public key
size; otherwise `DeriveSecret` returns nil rather than a mis-sized secret.
A variant that hashes the concatenated secret would be a different scheme
with different outputs.

## KEM combiner

The [KEM Combiners paper](https://eprint.iacr.org/2018/024.pdf) observes that
a hybrid built with a combiner that is not security preserving loses IND-CCA2
security if one of its KEMs lacks it. With a security-preserving combiner, the
hybrid is IND-CCA2 secure as long as one of its KEMs is.

`kem/combiner` combines any number of KEMs with the split-PRF construction of
that paper (Lemma 8), using BLAKE2b-256 in keyed mode as the PRF:

```
key_i  = BLAKE2b-256(ss_i)
hash_i = BLAKE2b-256(key = key_i,
                     msg = "splitprf-v1" || u32be(n) ||
                           u32be(len(ct_1)) || ct_1 || ... || u32be(len(ct_n)) || ct_n)
return hash_1 XOR ... XOR hash_n
```

This is why hpqc registers its own `MLKEM768-X25519` alongside `XWING`, which
pre-combines the same two primitives.

A combined KEM encapsulates deterministically when every leg does: its seed
is the legs' encapsulation seeds concatenated in leg order, as its
`DeriveKeyPair` seed is, and each leg encapsulates from its slice. If any leg
lacks deterministic encapsulation the hybrid reports a seed size of 0 and
`EncapsulateDeterministically` fails naming that leg.

## Deterministic encapsulation

`kem.Scheme.Encapsulate` draws from the system RNG. Schemes that can instead
be driven from a seed implement the optional interface

```go
type DeterministicEncapsulator interface {
	EncapsulationSeedSizer // EncapsulationSeedSize() int
	EncapsulateDeterministically(pk PublicKey, seed []byte) (ct, ss []byte, err error)
}
```

`kem.EncapsulationSeedSizer` is the one-method interface for the seed size, so
a consumer can probe for it alone (as nyquist does, falling back to
`SeedSize`), and `kem.EncapsulateDeterministically(scheme, pk, seed)` dispatches to it or
returns `kem.ErrNoDeterministicEncapsulation` naming the scheme. A seed size
of 0 is the unsupported sentinel: a KEM combiner implements the interface for
every combination but reports 0 when any leg lacks deterministic
encapsulation, and `kem.EncapsulationSeedSize(scheme)` turns that 0 into
`kem.ErrNoDeterministicEncapsulation` rather than returning it as a size. The
output is what `Encapsulate` would produce had its RNG returned the seed
(for the NIKE adapter, the stream it derives from the seed; Classic McEliece
is the exception, as circl expands its seed through the NIST DRBG), so the
randomized path is unchanged and a ciphertext from either decapsulates the
same; tests check the two paths byte for byte. The purpose is reproducible
test vectors and protocol transcripts. A seed replaces the encapsulation's
randomness, so one used for real traffic must be uniformly random, secret
and never reused: a reused or predictable seed breaks IND-CCA security.
[docs/schemes.md](schemes.md) lists which schemes support it and what their
seed is. `testvectors/kem/deterministic_encaps.json` has vectors.

## MKEM

[`protocols/mkem`](https://pkg.go.dev/github.com/katzenpost/hpqc/protocols/mkem)
encrypts one message to many recipients over any NIKE. Each recipient gets
its own wrapping of the message key, so the ciphertext grows by one wrapping
per recipient.

## Multi-recipient hybrid

[`kem/mrhybrid`](https://pkg.go.dev/github.com/katzenpost/hpqc/kem/mrhybrid)
is the same idea over any KEM (ML-KEM-768, MLKEM768-X25519 and the other
post-quantum KEMs), since MKEM needs a NIKE. Each recipient gets its own KEM
ciphertext and DEK, the payload is sealed once, and the derived key each side
ends up with seals replies. It uses HKDF-SHA-256 and ChaCha20-Poly1305, binds
each DEK to the envelope and commits to the message key, so recipients cannot
rewrite what another reads and always agree on the payload. Its construction,
which Cryptlib has yet to implement, and its security properties are in
[kem/mrhybrid/README.md](../kem/mrhybrid/README.md).

## Sealed box

[`protocols/sealedbox`](https://pkg.go.dev/github.com/katzenpost/hpqc/protocols/sealedbox)
is anonymous public-key encryption to one recipient over any NIKE, in the
sense of libsodium's `crypto_box_seal`. The sender is not authenticated. The
key derivation differs from libsodium's, so the two do not interoperate even
over X25519. With a hybrid NIKE such as `X25519-CTIDH1024` it is
post-quantum. A sealed box adds the NIKE public key size plus 16 bytes to its
plaintext; for one recipient that is smaller than MKEM.

## KEM double ratchet

The Rust crate's `protocols::kdr` (the `kdr` feature) is a double ratchet
whose ratchet steps are KEM encapsulations, over any KEM; the default is the
`MLKEM768-X25519` combiner. Both parties start from a shared secret, and the
initiator from the responder's first KEM public key, all from a handshake of
the caller's. Every header carries the sender's current KEM public key and
the ciphertext of its last ratchet step. A party that receives a new public
key decapsulates that ciphertext for its new receiving chain, then
encapsulates to the new key, from a fresh key pair of its own, for its new
sending chain. Each message has its own key from a symmetric chain, and the
keys of skipped messages are kept within configurable limits, so messages
may arrive out of order or not at all. Headers can be encrypted too. A
message adds 2361 bytes to its plaintext with the default KEM. It has no Go
implementation yet; its vectors are in `testvectors/kdr/`, and its design is
in [kdr.md](kdr.md).
