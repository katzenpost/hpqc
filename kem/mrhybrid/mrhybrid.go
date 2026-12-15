// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

// Package mrhybrid provides multi-recipient hybrid encryption over any KEM.
//
// This is not mkem: mkem is built over a NIKE, which lets one ephemeral key
// be combined with every recipient's public key. A KEM has no such combine
// operation, so here each recipient gets its own KEM ciphertext. The payload
// is sealed once, under a random message key, and the message key is
// wrapped for each recipient in a DEK. Encapsulate returns the sender one
// derived key per recipient and decapsulation returns the recipient's, so
// either side can seal a reply to the other with SealReply.
//
// The construction (README.md has it byte for byte) uses HKDF-SHA-256 and
// ChaCha20-Poly1305:
//
//	commitment ‖ k_env := KDF(msgKey)
//	envelope           := commitment ‖ AEAD(k_env, payload)
//	k_dek_i ‖ reply_i  := KDF(ss_i, ct_i, pk_i)       for ct_i, ss_i := Encapsulate(pk_i)
//	dek_i              := AEAD(k_dek_i, msgKey, ad = SHA-256(envelope))
//
// Every KDF output and associated data string is labelled and bound to the
// KEM's name. The commitment binds every recipient to one message key, and
// so to one payload; the envelope digest in each DEK's associated data
// stops a recipient from handing another recipient a different envelope.
//
// Decapsulation costs one KEM decapsulation per pair it tries.
// Decapsulate and DecapsulateIndex try exactly one; TrialDecapsulate tries
// every pair of a full ciphertext, up to a limit the caller sets.
package mrhybrid

import (
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"io"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/util"
)

const (
	// KeySize is the size of a message key, of every AEAD key, and of a
	// derived key.
	KeySize = 32

	// TagSize is the ChaCha20-Poly1305 tag size.
	TagSize = 16

	// CommitmentSize is the size of the commitment to the message key that
	// starts every envelope.
	CommitmentSize = 32

	// DEKSize is the size of one DEK: the wrapped message key and its tag.
	DEKSize = KeySize + TagSize

	// EnvelopeOverhead is how much longer an envelope is than its payload:
	// the commitment and the tag.
	EnvelopeOverhead = CommitmentSize + TagSize

	// ReplySaltSize is the size of the random salt that starts every reply.
	ReplySaltSize = 32

	// ReplyOverhead is how much longer a reply is than its plaintext: the
	// salt and the tag.
	ReplyOverhead = ReplySaltSize + TagSize

	// MaxRecipients bounds the recipients of one ciphertext.
	MaxRecipients = 64
)

var (
	// ErrDecryptFailed is the one error for a ciphertext or reply that does
	// not open: the key is not a recipient's, or a KEM ciphertext, DEK,
	// commitment or envelope was changed. Decapsulation does not say which.
	ErrDecryptFailed = errors.New("mrhybrid: decryption failed")

	// ErrMalformedCiphertext reports a ciphertext whose parts are
	// inconsistent with each other or with the scheme, or whose encoding is
	// not canonical. It depends only on the ciphertext's public bytes, never
	// on the key, so it tells a receiver nothing about who the recipients
	// are.
	ErrMalformedCiphertext = errors.New("mrhybrid: malformed ciphertext")

	// ErrTrialLimit reports a ciphertext with more (KEM ciphertext, DEK)
	// pairs than the caller allowed decapsulation to try.
	ErrTrialLimit = errors.New("mrhybrid: more pairs than the trial limit")

	// ErrInvalidIndex reports a pair index outside the ciphertext.
	ErrInvalidIndex = errors.New("mrhybrid: pair index out of range")

	// ErrInvalidKeySize reports a derived key that is not KeySize bytes.
	ErrInvalidKeySize = errors.New("mrhybrid: invalid derived key size")

	// ErrInvalidRole reports a Role other than Sender or Recipient.
	ErrInvalidRole = errors.New("mrhybrid: invalid role")

	// ErrNoRecipients reports an Encapsulate call with no recipients.
	ErrNoRecipients = errors.New("mrhybrid: no recipients")

	// ErrTooManyRecipients reports more than MaxRecipients recipients.
	ErrTooManyRecipients = errors.New("mrhybrid: too many recipients")

	// ErrInvalidScheme reports a nil Scheme, or one over a nil KEM.
	ErrInvalidScheme = errors.New("mrhybrid: invalid scheme")

	// ErrNilKey reports a nil public or private key.
	ErrNilKey = errors.New("mrhybrid: nil key")

	// ErrKeyMismatch reports a public or private key of another KEM.
	ErrKeyMismatch = errors.New("mrhybrid: key is not of the scheme's KEM")

	// ErrNilCiphertext reports a nil ciphertext.
	ErrNilCiphertext = errors.New("mrhybrid: nil ciphertext")

	// ErrEncapFailed reports the underlying KEM's encapsulation failing or
	// returning a ciphertext of the wrong size or an empty shared secret.
	ErrEncapFailed = errors.New("mrhybrid: KEM encapsulation failed")
)

// Role is the party that seals a reply: the original sender, or the
// recipient the derived key belongs to. Each direction has its own key, so
// a reply never opens as a message in the other direction.
type Role int

const (
	// Sender is the party that called Encapsulate.
	Sender Role = iota + 1

	// Recipient is the party that decapsulated.
	Recipient
)

// direction returns the KDF label of replies sealed by r.
func (r Role) direction() (string, error) {
	switch r {
	case Sender:
		return labelSenderToRecipient, nil
	case Recipient:
		return labelRecipientToSender, nil
	}
	return "", ErrInvalidRole
}

// Scheme is multi-recipient hybrid encryption over a KEM.
type Scheme struct {
	kem kem.Scheme
}

// NewScheme returns the multi-recipient hybrid scheme over k.
func NewScheme(k kem.Scheme) *Scheme {
	return &Scheme{kem: k}
}

func (s *Scheme) valid() bool {
	return s != nil && s.kem != nil
}

// Name returns the scheme's name.
func (s *Scheme) Name() string {
	if !s.valid() {
		return ""
	}
	return "MultiRecipientHybrid-v2-" + s.kem.Name() + "-HKDF-SHA256-ChaCha20-Poly1305"
}

// KEM returns the underlying KEM.
func (s *Scheme) KEM() kem.Scheme {
	if s == nil {
		return nil
	}
	return s.kem
}

// GenerateKeyPair returns a fresh key pair of the underlying KEM.
func (s *Scheme) GenerateKeyPair() (kem.PublicKey, kem.PrivateKey, error) {
	if !s.valid() {
		return nil, nil, ErrInvalidScheme
	}
	return s.kem.GenerateKeyPair()
}

// ofKEM reports whether a key's scheme is the underlying KEM. A key of
// another KEM is rejected here rather than handed to the KEM, several of
// which panic on a key of another type.
func (s *Scheme) ofKEM(ks kem.Scheme) bool {
	return ks != nil && ks.Name() == s.kem.Name()
}

func (s *Scheme) checkPublicKeys(keys []kem.PublicKey) error {
	if len(keys) == 0 {
		return ErrNoRecipients
	}
	if len(keys) > MaxRecipients {
		return ErrTooManyRecipients
	}
	for _, pk := range keys {
		if pk == nil {
			return ErrNilKey
		}
		if !s.ofKEM(pk.Scheme()) {
			return ErrKeyMismatch
		}
	}
	return nil
}

// Encapsulate seals payload to every recipient in keys. It returns the
// derived key of each recipient, in the order of keys; the sender keeps
// derivedKeys[i] to exchange replies with recipient i. The pairs of the
// ciphertext are in the order of keys too.
func (s *Scheme) Encapsulate(keys []kem.PublicKey, payload []byte) (derivedKeys [][]byte, ct *Ciphertext, err error) {
	if !s.valid() {
		return nil, nil, ErrInvalidScheme
	}
	if err := s.checkPublicKeys(keys); err != nil {
		return nil, nil, err
	}
	msgKey := make([]byte, KeySize)
	defer util.ExplicitBzero(msgKey)
	if _, err := rand.Read(msgKey); err != nil {
		return nil, nil, err
	}
	return s.encapsulate(keys, payload, msgKey, func(pk kem.PublicKey) ([]byte, []byte, error) {
		return s.kem.Encapsulate(pk)
	})
}

// EncapsulateWithEntropy is Encapsulate with every random input read from
// rng: the message key (KeySize bytes) first, then one seed per recipient,
// in the order of keys, for the KEM's deterministic encapsulation. It is
// for test vectors and reproducible transcripts. rng must be uniformly
// random, secret and never reused: anyone who knows its output can open
// the ciphertext. It fails with an error wrapping
// kem.ErrNoDeterministicEncapsulation if the KEM cannot encapsulate
// deterministically.
func (s *Scheme) EncapsulateWithEntropy(keys []kem.PublicKey, payload []byte, rng io.Reader) (derivedKeys [][]byte, ct *Ciphertext, err error) {
	if !s.valid() {
		return nil, nil, ErrInvalidScheme
	}
	if err := s.checkPublicKeys(keys); err != nil {
		return nil, nil, err
	}
	seedSize, err := kem.EncapsulationSeedSize(s.kem)
	if err != nil {
		return nil, nil, err
	}
	msgKey := make([]byte, KeySize)
	defer util.ExplicitBzero(msgKey)
	if _, err := io.ReadFull(rng, msgKey); err != nil {
		return nil, nil, err
	}
	seed := make([]byte, seedSize)
	defer util.ExplicitBzero(seed)
	return s.encapsulate(keys, payload, msgKey, func(pk kem.PublicKey) ([]byte, []byte, error) {
		if _, err := io.ReadFull(rng, seed); err != nil {
			return nil, nil, err
		}
		return kem.EncapsulateDeterministically(s.kem, pk, seed)
	})
}

func (s *Scheme) encapsulate(keys []kem.PublicKey, payload, msgKey []byte, encap func(kem.PublicKey) ([]byte, []byte, error)) ([][]byte, *Ciphertext, error) {
	envelopeKey, commitment := s.messageKeys(msgKey)
	envelope := sealOnce(envelopeKey, s.envelopeAD(), payload)
	util.ExplicitBzero(envelopeKey)
	envelope = append(commitment, envelope...)
	dekAD := s.dekAD(envelope)

	kemCts := make([][]byte, len(keys))
	deks := make([][]byte, len(keys))
	derivedKeys := make([][]byte, len(keys))
	for i, pk := range keys {
		ct, ss, err := encap(pk)
		if err == nil && (len(ct) != s.kem.CiphertextSize() || len(ss) == 0) {
			err = ErrEncapFailed
		}
		if err != nil {
			util.ExplicitBzero(ss)
			wipe(derivedKeys)
			return nil, nil, err
		}
		pkBytes, err := pk.MarshalBinary()
		if err != nil {
			util.ExplicitBzero(ss)
			wipe(derivedKeys)
			return nil, nil, err
		}
		dekKey, replySecret := s.recipientKeys(ss, ct, pkBytes)
		util.ExplicitBzero(ss)
		kemCts[i] = ct
		deks[i] = sealOnce(dekKey, dekAD, msgKey)
		util.ExplicitBzero(dekKey)
		derivedKeys[i] = replySecret
	}
	return derivedKeys, &Ciphertext{
		KEMCiphertexts: kemCts,
		DEKCiphertexts: deks,
		Envelope:       envelope,
	}, nil
}

// Decapsulate opens a ciphertext of exactly one (KEM ciphertext, DEK)
// pair, such as one reduced by ForRecipient, returning the recipient's
// derived key and the payload. It costs one KEM decapsulation. A
// ciphertext of more pairs is rejected with ErrTrialLimit before any KEM
// work: open it with DecapsulateIndex or TrialDecapsulate. Every
// ciphertext that does not open fails with ErrDecryptFailed.
func (s *Scheme) Decapsulate(sk kem.PrivateKey, ct *Ciphertext) (derivedKey, payload []byte, err error) {
	return s.TrialDecapsulate(sk, ct, 1)
}

// DecapsulateIndex opens pair i of a ciphertext, for a recipient that
// knows its index. It costs one KEM decapsulation however many pairs the
// ciphertext has. Every ciphertext that does not open fails with
// ErrDecryptFailed.
func (s *Scheme) DecapsulateIndex(sk kem.PrivateKey, ct *Ciphertext, i int) (derivedKey, payload []byte, err error) {
	pkBytes, err := s.checkDecapsulate(sk, ct)
	if err != nil {
		return nil, nil, err
	}
	if i < 0 || i >= len(ct.KEMCiphertexts) {
		return nil, nil, ErrInvalidIndex
	}
	dekAD := s.dekAD(ct.Envelope)
	msgKey, replySecret, ok := s.openPair(sk, pkBytes, ct.KEMCiphertexts[i], ct.DEKCiphertexts[i], dekAD, ct.Envelope[:CommitmentSize])
	return s.finish(ct, msgKey, replySecret, ok)
}

// TrialDecapsulate opens a ciphertext without knowing which pair is the
// recipient's, by trying every pair. It costs one KEM decapsulation per
// pair, for recipients and non-recipients alike, so it rejects a
// ciphertext of more than maxPairs pairs with ErrTrialLimit before any KEM
// work; choose maxPairs for what the KEM's decapsulation costs. It runs
// every pair to the end whichever one opens, so its running time does not
// depend on the recipient's position. Every ciphertext that does not open
// fails with ErrDecryptFailed.
func (s *Scheme) TrialDecapsulate(sk kem.PrivateKey, ct *Ciphertext, maxPairs int) (derivedKey, payload []byte, err error) {
	pkBytes, err := s.checkDecapsulate(sk, ct)
	if err != nil {
		return nil, nil, err
	}
	if len(ct.KEMCiphertexts) > maxPairs {
		return nil, nil, ErrTrialLimit
	}
	dekAD := s.dekAD(ct.Envelope)
	commitment := ct.Envelope[:CommitmentSize]
	msgKey := make([]byte, KeySize)
	replySecret := make([]byte, KeySize)
	found := 0
	for i := range ct.KEMCiphertexts {
		m, r, ok := s.openPair(sk, pkBytes, ct.KEMCiphertexts[i], ct.DEKCiphertexts[i], dekAD, commitment)
		take := ok &^ found
		subtle.ConstantTimeCopy(take, msgKey, m)
		subtle.ConstantTimeCopy(take, replySecret, r)
		found |= ok
		util.ExplicitBzero(m)
		util.ExplicitBzero(r)
	}
	return s.finish(ct, msgKey, replySecret, found)
}

// checkDecapsulate checks the inputs of a decapsulation, none of which
// depends on the key being a recipient's, and returns the encoded public
// key.
func (s *Scheme) checkDecapsulate(sk kem.PrivateKey, ct *Ciphertext) ([]byte, error) {
	if !s.valid() {
		return nil, ErrInvalidScheme
	}
	if sk == nil {
		return nil, ErrNilKey
	}
	if !s.ofKEM(sk.Scheme()) {
		return nil, ErrKeyMismatch
	}
	if ct == nil {
		return nil, ErrNilCiphertext
	}
	if err := s.checkShape(ct); err != nil {
		return nil, err
	}
	pk := sk.Public()
	if pk == nil {
		return nil, ErrNilKey
	}
	return pk.MarshalBinary()
}

// openPair decapsulates one pair, derives its keys, opens its DEK and
// checks the message key against the envelope's commitment. It returns the
// message key, the reply secret, and 1 if all of that succeeded or 0 if
// not, and does the same work either way.
func (s *Scheme) openPair(sk kem.PrivateKey, pkBytes, kemCt, dek, dekAD, commitment []byte) (msgKey, replySecret []byte, ok int) {
	ok = 1
	ss, err := s.kem.Decapsulate(sk, kemCt)
	if err != nil || len(ss) == 0 {
		ss, ok = make([]byte, s.kem.SharedKeySize()), 0
	}
	dekKey, replySecret := s.recipientKeys(ss, kemCt, pkBytes)
	util.ExplicitBzero(ss)
	msgKey, opened := openOnce(dekKey, dekAD, dek)
	util.ExplicitBzero(dekKey)
	if opened == 0 {
		msgKey = make([]byte, KeySize)
	}
	envelopeKey, c := s.messageKeys(msgKey)
	util.ExplicitBzero(envelopeKey)
	ok &= opened & subtle.ConstantTimeCompare(c, commitment)
	return msgKey, replySecret, ok
}

// finish opens the envelope under the message key a pair yielded, if one
// did.
func (s *Scheme) finish(ct *Ciphertext, msgKey, replySecret []byte, ok int) ([]byte, []byte, error) {
	defer util.ExplicitBzero(msgKey)
	if ok != 1 {
		util.ExplicitBzero(replySecret)
		return nil, nil, ErrDecryptFailed
	}
	envelopeKey, _ := s.messageKeys(msgKey)
	payload, opened := openOnce(envelopeKey, s.envelopeAD(), ct.Envelope[CommitmentSize:])
	util.ExplicitBzero(envelopeKey)
	if opened != 1 {
		util.ExplicitBzero(replySecret)
		return nil, nil, ErrDecryptFailed
	}
	return replySecret, payload, nil
}

// SealReply seals plaintext under a derived key, from the party in role
// from to the other: a recipient replying to the sender passes Recipient,
// and the sender writing to recipient i passes Sender and derivedKeys[i].
// ad is authenticated but not encrypted, and must be passed to OpenReply
// unchanged. mrhybrid does not detect replayed replies; a protocol that
// must, puts a sequence number or message identifier in ad and rejects
// repeats.
func (s *Scheme) SealReply(derivedKey []byte, from Role, plaintext, ad []byte) ([]byte, error) {
	return s.SealReplyWithEntropy(derivedKey, from, plaintext, ad, rand.Reader)
}

// SealReplyWithEntropy is SealReply with the reply's salt read from rng.
// It is for test vectors; rng must be uniformly random and never reused.
func (s *Scheme) SealReplyWithEntropy(derivedKey []byte, from Role, plaintext, ad []byte, rng io.Reader) ([]byte, error) {
	if !s.valid() {
		return nil, ErrInvalidScheme
	}
	if len(derivedKey) != KeySize {
		return nil, ErrInvalidKeySize
	}
	direction, err := from.direction()
	if err != nil {
		return nil, err
	}
	salt := make([]byte, ReplySaltSize, ReplySaltSize+len(plaintext)+TagSize)
	if _, err := io.ReadFull(rng, salt); err != nil {
		return nil, err
	}
	key := s.replyKey(derivedKey, direction, salt)
	defer util.ExplicitBzero(key)
	return append(salt, sealOnce(key, s.labeled(direction, ad), plaintext)...), nil
}

// OpenReply opens a reply sealed by SealReply under the same derived key,
// role and ad. from is the role of the party that sealed it. A reply that
// does not open fails with ErrDecryptFailed.
func (s *Scheme) OpenReply(derivedKey []byte, from Role, reply, ad []byte) ([]byte, error) {
	if !s.valid() {
		return nil, ErrInvalidScheme
	}
	if len(derivedKey) != KeySize {
		return nil, ErrInvalidKeySize
	}
	direction, err := from.direction()
	if err != nil {
		return nil, err
	}
	if len(reply) < ReplyOverhead {
		return nil, ErrDecryptFailed
	}
	key := s.replyKey(derivedKey, direction, reply[:ReplySaltSize])
	defer util.ExplicitBzero(key)
	plaintext, opened := openOnce(key, s.labeled(direction, ad), reply[ReplySaltSize:])
	if opened != 1 {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

func wipe(keys [][]byte) {
	for _, k := range keys {
		util.ExplicitBzero(k)
	}
}
