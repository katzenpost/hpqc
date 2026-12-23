# kem/mrhybrid

Multi-recipient hybrid encryption over any `kem.Scheme`: one payload,
sealed once, to up to 64 recipients, each with its own KEM ciphertext, and
replies between the sender and each recipient.

This is construction **MultiRecipientHybrid-v2**. It replaces the
construction #126 merged (v1, byte-compatible with Cryptlib's
`MultiRecipientHybrid` at katzenpost/cryptlib `a2abbed`), which the #138
review showed unsafe whenever one recipient can reach another. v2 is not
wire-compatible with v1, nor with Cryptlib until Cryptlib implements the
construction below ([Interoperability](#interoperability-with-cryptlib)).

## Using it

```go
s := mrhybrid.NewScheme(schemes.ByName("MLKEM768-X25519"))
derivedKeys, ct, err := s.Encapsulate(recipientPublicKeys, payload)
```

The sender keeps `derivedKeys[i]` to exchange replies with recipient `i`.
A recipient opens the ciphertext in one of three ways:

| Call | KEM decapsulations | Use it when |
|---|---|---|
| `Decapsulate(sk, ct.ForRecipient(i))` | 1 | the transport hands each recipient only its own pair |
| `DecapsulateIndex(sk, ct, i)` | 1 | the recipient knows its index |
| `TrialDecapsulate(sk, ct, maxPairs)` | every pair, at most `maxPairs` | the recipient does not know its index |

`Decapsulate` takes a ciphertext of exactly one pair and rejects one of more
with `ErrTrialLimit` before any KEM work. `TrialDecapsulate` rejects a
ciphertext of more than `maxPairs` pairs the same way; choose `maxPairs` for
what one decapsulation of your KEM costs and what you will spend on input
from an unauthenticated source.

Each call returns the recipient's derived key and the payload. Replies go
either way under that key:

```go
reply, err := s.SealReply(derivedKey, mrhybrid.Recipient, plaintext, ad)
plaintext, err := s.OpenReply(derivedKeys[i], mrhybrid.Recipient, reply, ad)
```

`from` is the role of the party that sealed: `Recipient` for a reply to the
sender, `Sender` for a message from the sender to recipient `i`. `ad` is
authenticated, not encrypted, and must be the same on both sides.

A ciphertext or reply that does not open fails with `ErrDecryptFailed`,
whatever the reason. `ErrMalformedCiphertext`, `ErrTrialLimit`,
`ErrInvalidIndex`, `ErrKeyMismatch` and the nil-input errors come from checks
on the public ciphertext bytes and the caller's arguments, made before any
secret-dependent work, so they say nothing about who the recipients are.

## Construction

This section is the specification, for Cryptlib and any other
implementation. `testvectors/cmd/generate` transcribes it independently over
`golang.org/x/crypto` and checks every byte of this package against it.

### Notation and primitives

- `‖` is concatenation. `u16(n)` and `u32(n)` are `n` as 2- and 4-byte
  big-endian integers. A string stands for its ASCII bytes.
- `fields(x_1, …, x_k) = u32(len x_1) ‖ x_1 ‖ … ‖ u32(len x_k) ‖ x_k`.
  Every KDF input and associated data string is built with it, so no two
  lists of fields encode the same.
- `HKDF-Extract` and `HKDF-Expand` are RFC 5869 over HMAC-SHA-256. The salt
  is always empty, which RFC 5869 reads as 32 zero bytes.
- `Seal(k, ad, m)` is ChaCha20-Poly1305 (RFC 8439) under the 32-byte key
  `k`, with the 12-byte all-zero nonce `N0` and associated data `ad`; its
  output is the ciphertext followed by the 16-byte tag. `Open` is its
  inverse, and fails on a bad tag.
- `SHA-256` is FIPS 180-4.
- `KEM` is the underlying scheme. `KEM.name` is its hpqc name, for example
  `MLKEM768-X25519`; `enc(pk)` is its public key encoding (hpqc's
  `MarshalBinary`, Cryptlib's `encodePublicKey`); `ct` and `ss` are the KEM
  ciphertext and shared secret as bytes.

Labelled KDF, after RFC 9180's `LabeledExtract` and `LabeledExpand`:

```
suite                     = fields("MultiRecipientHybrid-v2", KEM.name)
L(label, x...)            = suite ‖ fields(label, x...)
Extract(label, x...)      = HKDF-Extract(salt = "", ikm = L(label, x...))
Expand(prk, n, label, x...) = HKDF-Expand(prk, info = u16(n) ‖ L(label, x...), n)
```

Every key and every associated data string has its own label:

| Label | Used for |
|---|---|
| `message` | extracting from the message key |
| `envelope key` | the envelope's AEAD key |
| `key commitment` | the commitment to the message key |
| `envelope` | the envelope's associated data |
| `recipient` | extracting from a recipient's KEM output |
| `dek key` | a recipient's DEK AEAD key |
| `reply secret` | a recipient's derived key |
| `dek` | every DEK's associated data |
| `recipient to sender` | replies sealed by the recipient: key and associated data |
| `sender to recipient` | replies sealed by the sender: key and associated data |

### Encapsulation

Input: the payload `P` and public keys `pk_1 … pk_n`, `1 ≤ n ≤ 64`, all of
`KEM`.

```
msgKey     ← 32 random bytes
prk_m      = Extract("message", msgKey)
k_env      = Expand(prk_m, 32, "envelope key")
commitment = Expand(prk_m, 32, "key commitment")
envelope   = commitment ‖ Seal(k_env, L("envelope"), P)
h          = SHA-256(envelope)

for i in 1..n:
  ct_i, ss_i = KEM.Encapsulate(pk_i)
  prk_i      = Extract("recipient", ss_i, ct_i, enc(pk_i))
  k_dek_i    = Expand(prk_i, 32, "dek key")
  derived_i  = Expand(prk_i, 32, "reply secret")
  dek_i      = Seal(k_dek_i, L("dek", h), msgKey)
```

The ciphertext is `([ct_1 … ct_n], [dek_1 … dek_n], envelope)`, its pairs in
the order of the keys. The sender keeps `derived_1 … derived_n`.

### Decapsulation of one pair

Input: the private key `sk`, with `pk = sk.Public()`; one pair `(ct, dek)`;
the envelope.

1. Check the shape (see [Wire format](#wire-format)).
2. `h = SHA-256(envelope)`.
3. `ss = KEM.Decapsulate(sk, ct)`.
4. `prk = Extract("recipient", ss, ct, enc(pk))`,
   `k_dek = Expand(prk, 32, "dek key")`,
   `derived = Expand(prk, 32, "reply secret")`.
5. `msgKey = Open(k_dek, L("dek", h), dek)`.
6. `prk_m = Extract("message", msgKey)`; check
   `Expand(prk_m, 32, "key commitment")` equals the envelope's first 32
   bytes, in constant time.
7. `P = Open(Expand(prk_m, 32, "envelope key"), L("envelope"), envelope[32:])`.
8. Output `(derived, P)`.

A failure at step 3, 5, 6 or 7 is the one error `ErrDecryptFailed`.
`DecapsulateIndex` runs these steps on pair `i`.

### Trial decapsulation

`TrialDecapsulate` runs steps 3 to 6 on every pair, to the end, whichever
pairs pass: a step 3 failure carries on with an all-zero shared secret of
the KEM's size and a step 5 failure with an all-zero message key, the pair
marked failed. It takes the first pair that passed steps 3, 5 and 6,
selected in constant time, and runs step 7 once on it. No pair passing is
`ErrDecryptFailed`.

### Replies

Between the sender and recipient `i`, under `derived_i`. `dir` is
`recipient to sender` for a reply the recipient seals and
`sender to recipient` for one the sender seals; `ad` is the caller's
associated data.

```
salt  ← 32 random bytes
k     = Expand(derived_i, 32, dir, salt)
reply = salt ‖ Seal(k, L(dir, ad), plaintext)
```

To open, take `salt = reply[0:32]`, derive `k` the same way, and
`Open(k, L(dir, ad), reply[32:])`. Any failure, including a reply shorter
than 48 bytes, is `ErrDecryptFailed`.

### Wire format

The ciphertext is a CBOR map of three text keys:

```
{ "Envelope": bstr, "DEKCiphertexts": [* bstr], "KEMCiphertexts": [* bstr] }
```

encoded canonically (RFC 7049 section 3.9; RFC 8949 section 4.2.3, the
length-first ordering): keys in the order `Envelope`, `DEKCiphertexts`,
`KEMCiphertexts`, definite lengths, the shortest head for every length, and
no tags. A decoder accepts only that encoding: it rejects trailing bytes,
missing, duplicate, unknown or case-folded keys, and any non-canonical form,
by decoding and re-encoding and comparing. The shape check then requires
`1 ≤ n ≤ 64` KEM ciphertexts, as many DEKs, every KEM ciphertext of
`KEM.CiphertextSize` bytes, every DEK of 48 bytes, and an envelope of at
least 48 bytes. Every one of these failures is `ErrMalformedCiphertext`.

| Part | Size |
|---|---|
| message key, AEAD key, derived key, commitment, reply salt | 32 |
| tag | 16 |
| DEK (`DEKSize`) | 48 |
| envelope (`EnvelopeOverhead` + payload) | 48 + payload |
| reply (`ReplyOverhead` + plaintext) | 48 + plaintext |

### Deterministic entropy

`EncapsulateWithEntropy` reads the message key (32 bytes) and then, for
each recipient in order, a seed of `kem.EncapsulationSeedSize` bytes for the
KEM's deterministic encapsulation. `SealReplyWithEntropy` reads the salt.
They exist for test vectors. The entropy must be uniformly random, secret
and never reused: anyone who knows it can open the ciphertext.

## Design choices

Each heading answers the #138 review finding of the same number.

### 1. Envelope binding and key derivation

A recipient learns the message key, so it can seal any envelope under it.
Each DEK's associated data carries `SHA-256(envelope)`, so another
recipient's DEK opens only with the envelope the sender made: a recipient
that hands another recipient its own KEM ciphertext and DEK with a new
envelope is rejected. The recipient's keys are derived from the shared
secret, the KEM ciphertext, the recipient's public key and a label, all
bound to the KEM's name, rather than from the shared secret alone. This is
the KEM-output binding X-Wing and HPKE's DHKEM use, and the labelled
extract-then-expand is RFC 9180's.

### 2. Key separation, associated data and replay

The DEK key, the derived key and each reply direction's keys are separate
HKDF outputs under separate labels, and every AEAD call has its own
non-empty associated data. A DEK does not open as a reply, a reply does not
open in the other direction (so it cannot be reflected back to the party
that sealed it), and the derived key is never itself an AEAD key.

mrhybrid is stateless and does not detect replays. A ciphertext replayed
decapsulates again, and a reply replayed opens again. **The caller handles
replay**: keep the digests of ciphertexts already accepted, or carry a
message identifier in the payload, and for replies put a sequence number in
`ad` and reject repeats.

### 3. Key commitment

Neither AES-GCM-SIV nor ChaCha20-Poly1305 commits to its key: a sender can
make one envelope body that opens under two message keys to two payloads,
and give recipient A one key and recipient B the other.
`TestReview3OneEnvelopeOnePayload` builds such a body for ChaCha20-Poly1305.
The envelope therefore starts with a 32-byte commitment to the message key,
a separately labelled HKDF output, which every recipient checks before
opening the body. Two message keys with the same commitment would be an
HMAC-SHA-256 collision, about 2^128 work, so recipients who open one
ciphertext agree on the message key and therefore on the payload. This is
the commitment Albertini et al. recommend ("How to Abuse and Fix
Authenticated Encryption Without Key Commitment", USENIX Security 2022) and
the AWS Encryption SDK's committing suites use. It commits to the key only,
which is enough here: the nonce and associated data are fixed, so the key
determines the plaintext.

### 4. Decapsulation cost

A KEM ciphertext cannot be tested without decapsulating it, so a hint that
lets a recipient find its pair cheaply would have to be computable from its
public key, which lets anyone tell who the recipients are. mrhybrid
therefore offers both of the review's options. `Decapsulate` and
`DecapsulateIndex` decapsulate exactly one pair, whatever the ciphertext
holds. `TrialDecapsulate` is the only path that tries more than one, and only
up to a limit the caller passes, checked before any KEM work. The limit is
the caller's rather than a table in mrhybrid because one decapsulation costs
from microseconds (ML-KEM) to seconds (CTIDH2048), and the right budget
depends on the machine and on the input's source. `MaxRecipients` (64) still
bounds every ciphertext.

### 5. Errors, timing, panics, encoding, AEAD and vectors

- One error, `ErrDecryptFailed`, for every case that does not open:
  non-recipient, KEM error, changed DEK, commitment or envelope.
- `TrialDecapsulate` has a constant shape: every pair gets one KEM
  decapsulation, one key derivation, one DEK open and one commitment check,
  and the matching pair is selected with `subtle.ConstantTimeCopy`, so the
  work does not depend on the recipient's position. It is constant shape,
  not constant time: a failed tag skips decrypting 32 bytes, the KEM-error
  branch swaps in a zero secret, and the KEM's own decapsulation time is the
  KEM's. Each is small next to one KEM decapsulation.
- No `recover()`. A key of another KEM is rejected by name before the KEM
  sees it (`ErrKeyMismatch`), which is what the `recover()` was for; a panic
  inside the KEM is a bug in that KEM and propagates. No registered KEM
  panics on a well-sized ciphertext of zeros, `0xff` or random bytes.
- Canonical CBOR only, enforced on decode by re-encoding and comparing.
- The AEAD is ChaCha20-Poly1305, not AES-256-GCM-SIV. `agl/gcmsiv` is a
  reference implementation: its POLYVAL multiplies bit by bit, branching on
  the hash key and the data, and it keeps the key with no way to wipe it.
  Neither the standard library nor `golang.org/x/crypto` has a constant-time
  AES-GCM-SIV, and Go's AES-GCM is constant-time only with hardware AES and
  carry-less multiply. AES-GCM-SIV's nonce-misuse resistance buys nothing
  here, because every AEAD key seals exactly one message: a fresh message
  key per ciphertext, a fresh DEK key per KEM encapsulation, and a fresh
  reply key per 32-byte random salt. So the fixed nonce never repeats under
  a key, as in HPKE's single-shot mode. ChaCha20-Poly1305 is constant-time
  in software on every platform. The implementation,
  `github.com/katzenpost/chacha20poly1305`, which `protocols/mkem` already
  uses, wipes its key with `Reset`, and mrhybrid calls it after every use.
  The tests check it against `golang.org/x/crypto/chacha20poly1305` byte for
  byte, and check that every instance is wiped.
- The vector generator is deterministic: every random input comes from a
  fixed label, encapsulation uses the KEM's deterministic encapsulation, and
  `TestMultiRecipientHybridVectorsReproducible` requires the committed file
  byte for byte. Cryptlib vectors must name the Cryptlib commit that made
  them (`cryptlib_commit`), which `TestCryptlibVectors` checks.

Memory is wiped on a best-effort basis: mrhybrid zeroes the message key, the
DEK keys, the KDF outputs it holds and every AEAD instance after use. The Go
runtime may copy memory, `crypto/hkdf`'s HMAC state cannot be wiped, and the
derived keys mrhybrid returns are the caller's to wipe.

### 6. Vectors and dead branches

`testdata/multirecipient_hybrid.json` is a symlink to
`testvectors/kem/multirecipient_hybrid.json`. The special case for a
ciphertext with no pairs and the `decapErr` branch are gone: zero pairs
fails the shape check like any other bad count, and a KEM error is
`ErrDecryptFailed` like any other failure.

## Security properties and limits

- **Confidentiality** of the payload against anyone who is not a recipient,
  assuming the KEM is IND-CCA secure, HKDF-SHA-256 is a PRF and
  ChaCha20-Poly1305 is a secure AEAD.
- **Envelope integrity across recipients.** No recipient can change what
  another recipient of the same ciphertext reads (finding 1).
- **Payload agreement.** Recipients who open one ciphertext get the same
  payload, even from a dishonest sender (finding 3).
- **No sender authentication.** Anyone with the public keys can encrypt to
  them, and a recipient can always send another recipient a whole new
  ciphertext of its own. A reply under a derived key comes from the sender
  or that recipient, the only two who hold it. Authenticate the sender
  (sign the payload, or use an authenticated channel) where it matters.
- **The recipient set is not authenticated.** A recipient learns nothing
  about the other recipients, and anyone can drop pairs, which is how
  `ForRecipient` works.
- **Replay** is the caller's to handle (finding 2).
- **Recipient anonymity.** The wire format carries no recipient identifiers;
  public keys are hashed into the keys, never sent. Whether a KEM ciphertext
  reveals the public key it was made for is the KEM's key privacy, which
  differs between KEMs; check it for the KEM you choose. An index says which
  pair, not whose: telling a recipient its index, or delivering
  `ForRecipient(i)`, tells whoever sees it the recipient's position, not its
  key. Pairs are in the order of the keys, so a sender that wants positions
  to mean nothing shuffles the keys. `TrialDecapsulate` costs every receiver,
  recipient or not, one decapsulation per pair, and its constant shape keeps
  the position out of its timing up to the residual noted under finding 5.
- **Limits.** At most 64 recipients. A payload of at most 2^38 − 64 bytes
  (RFC 8439). Replies under one derived key are effectively unlimited: each
  has its own key, from a 32-byte random salt.

## Interoperability with Cryptlib

Cryptlib's `MultiRecipientHybrid` (Cryptlib/Primitives/MultiRecipientHybrid)
implements v1, which this package no longer speaks. Until Cryptlib
implements the construction above and its vectors are added here, the two
do not interoperate:

- `TestCryptlibVectors` is pending: it skips, saying why, while
  `testdata/lean_multirecipient_hybrid_vectors.json` is absent. The v1 file,
  from Cryptlib `a2abbed0495f06494a55e96d3d4b6bdcc8e1854b`, was removed
  because nothing in it opens under v2.
- `testvectors/kem/multirecipient_hybrid.json` is the v2 vector file for
  Cryptlib to check. Beyond the round trips, it has rejection cases for
  findings 1 to 3, which an implementation must fail.
- When Cryptlib's vectors come back, they go in
  `testdata/lean_multirecipient_hybrid_vectors.json` with a
  `cryptlib_commit` field naming the commit that made them.
