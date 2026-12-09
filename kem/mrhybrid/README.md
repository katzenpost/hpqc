# mrhybrid threat model

`kem/mrhybrid` is multi-recipient hybrid encryption over any `kem.Scheme`.
Its wire format is byte-compatible with CryptWalker's
`MultiRecipientHybrid`, and is kept that way on purpose. Read the conditions
below before using the package.

## Usage condition: no recipient delivers to another

mrhybrid assumes no recipient can deliver a modified envelope to another
recipient. A use that cannot meet this needs a different construction, one
that binds the envelope into each DEK and separates the DEK and reply keys.

Under that condition the following properties are safe:

- every recipient learns the message key, and a DEK is not bound to the
  envelope it came with, so a recipient could seal a different envelope
  under the message key; with no path to deliver it to another recipient,
  that gains nothing;
- the DEK wrap and the reply envelopes share the recipient's derived key,
  AEAD and (empty) associated data. Only the sender and that one recipient
  hold the key, so this never crosses recipients. Replay protection for
  replies, if a protocol needs it, is the caller's job;
- AES-256-GCM-SIV is not key-committing, so the payload is only as
  consistent across recipients as the sender is honest. Authenticate the
  payload end to end (for example, sign it) where recipients must agree
  on what was sent.

`protocols/mkem` has the same first two properties.

## Decapsulation ceiling

A full ciphertext is opened by trial: `Decapsulate` runs one KEM
decapsulation per (KEM ciphertext, DEK) pair until one opens. A ciphertext
carries at most `MaxRecipients` (64) pairs, so a receiver that is not a
recipient, or is handed a hostile ciphertext, may perform up to 64 full KEM
decapsulations. Trial order also leaks the recipient's position through
timing. For fast KEMs (ML-KEM-768, MLKEM768-X25519, X-Wing) that is
milliseconds; for slow ones it is a real denial of service: 64
decapsulations took about 1m21s for CTIDH1024-X448 and 4m50s for
CTIDH2048 in the #138 review.

Guidance:

- prefer fast KEMs (ML-KEM, MLKEM768-X25519, X-Wing) and avoid CTIDH-based
  KEMs for unauthenticated input;
- deliver each recipient only its own pair (`Ciphertext.ForRecipient`), and
  reject a ciphertext with more than one pair where that is the protocol,
  so decapsulation costs one KEM operation;
- authenticate the sender, or rate-limit, before decrypting anything from
  an untrusted source.
