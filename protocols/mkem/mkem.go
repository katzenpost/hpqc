// SPDX-FileCopyrightText: Copyright (C) 2024 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

// Package mkem provides multiparty KEM construction.
package mkem

import (
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"

	"github.com/katzenpost/chacha20poly1305"
	"github.com/katzenpost/hpqc/hash"
	"github.com/katzenpost/hpqc/nike"
	coreUtil "github.com/katzenpost/hpqc/util"
)

var (
	// ErrDegenerateSharedSecret reports an all-zero shared secret.
	ErrDegenerateSharedSecret = errors.New("mkem: degenerate all-zero shared secret")

	// ErrCiphertextTooShort reports a ciphertext shorter than the AEAD nonce.
	ErrCiphertextTooShort = errors.New("mkem: ciphertext shorter than the nonce")

	// ErrInvalidKeySize reports an AEAD key that is not the required length.
	ErrInvalidKeySize = errors.New("mkem: invalid AEAD key size")
)

// DEKSize is the byte length of one DEK ciphertext under the AEAD used
// here (ChaCha20-Poly1305 over a 32-byte msg_key): 12-byte nonce +
// 32-byte ciphertext + 16-byte tag = 60. The constant is kept for
// documentation and for sanity checks at the wire boundary; the in-
// memory representation is a plain []byte.
const DEKSize = 60

// Scheme is an MKEM scheme.
type Scheme struct {
	nike nike.Scheme
}

func NewScheme(scheme nike.Scheme) *Scheme {
	return &Scheme{
		nike: scheme,
	}
}

func (s *Scheme) GenerateKeyPair() (nike.PublicKey, nike.PrivateKey, error) {
	pubkey, privkey, err := s.nike.GenerateKeyPair()
	if err != nil {
		return nil, nil, err
	}
	return pubkey, privkey, nil
}

func (s *Scheme) createCipher(key []byte) cipher.AEAD {
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		panic(err)
	}
	return aead
}

func (s *Scheme) encrypt(key []byte, plaintext []byte) []byte {
	aead := s.createCipher(key)
	nonce := make([]byte, aead.NonceSize())
	_, err := rand.Reader.Read(nonce)
	if err != nil {
		panic(err)
	}
	return aead.Seal(nonce, nonce, plaintext, nil)
}

// encryptWithRNG is encrypt with the AEAD nonce drawn from rng rather than
// crypto/rand, so a deterministic rng yields a reproducible ciphertext.
func (s *Scheme) encryptWithRNG(key []byte, plaintext []byte, rng io.Reader) []byte {
	aead := s.createCipher(key)
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rng, nonce); err != nil {
		panic(err)
	}
	return aead.Seal(nonce, nonce, plaintext, nil)
}

func (s *Scheme) decrypt(key []byte, ciphertext []byte) ([]byte, error) {
	if len(key) != chacha20poly1305.KeySize {
		return nil, ErrInvalidKeySize
	}
	aead := s.createCipher(key)
	if len(ciphertext) < aead.NonceSize() {
		return nil, ErrCiphertextTooShort
	}
	nonce := ciphertext[:aead.NonceSize()]
	ciphertext = ciphertext[aead.NonceSize():]
	return aead.Open(nil, nonce, ciphertext, nil)
}

func (s *Scheme) deriveSecret(privkey nike.PrivateKey, pubkey nike.PublicKey) ([hash.HashSize]byte, error) {
	raw := s.nike.DeriveSecret(privkey, pubkey)
	if coreUtil.CtIsZero(raw) {
		return [hash.HashSize]byte{}, ErrDegenerateSharedSecret
	}
	secret := hash.Sum256(raw)
	coreUtil.ExplicitBzero(raw)
	return secret, nil
}

// RecipientSecret is the hashed per-recipient shared secret derived during
// Encapsulate or Decapsulate. Callers that retain it to avoid a second DH on
// the reply path must call Reset once done.
type RecipientSecret [hash.HashSize]byte

// Reset overwrites the secret bytes in place.
func (r *RecipientSecret) Reset() {
	if r != nil {
		coreUtil.ExplicitBzero(r[:])
	}
}

func (s *Scheme) EnvelopeReply(privkey nike.PrivateKey, pubkey nike.PublicKey, plaintext []byte) (*Ciphertext, error) {
	secret, err := s.deriveSecret(privkey, pubkey)
	if err != nil {
		return nil, err
	}
	rs := RecipientSecret(secret)
	defer rs.Reset()
	return s.EnvelopeReplyWithSecret(pubkey, &rs, plaintext)
}

// EnvelopeReplyWithSecret seals a reply using a RecipientSecret previously
// returned by DecapsulateWithSecret, avoiding a redundant NIKE derivation.
// Wire bytes are identical to EnvelopeReply.
func (s *Scheme) EnvelopeReplyWithSecret(pubkey nike.PublicKey, secret *RecipientSecret, plaintext []byte) (*Ciphertext, error) {
	if secret == nil || coreUtil.CtIsZero(secret[:]) {
		return nil, ErrDegenerateSharedSecret
	}
	ciphertext := s.encrypt(secret[:], plaintext)
	c := &Ciphertext{
		EphemeralPublicKey: pubkey,
		DEKCiphertexts:     nil,
		Envelope:           ciphertext,
	}
	return c, nil
}

func (s *Scheme) DecryptEnvelope(privkey nike.PrivateKey, pubkey nike.PublicKey, envelope []byte) ([]byte, error) {
	secret, err := s.deriveSecret(privkey, pubkey)
	if err != nil {
		return nil, err
	}
	rs := RecipientSecret(secret)
	defer rs.Reset()
	return s.DecryptEnvelopeWithSecret(&rs, envelope)
}

// DecryptEnvelopeWithSecret opens a reply envelope using a RecipientSecret
// previously returned by EncapsulateWithSecrets, avoiding a redundant NIKE
// derivation. Wire bytes are identical to DecryptEnvelope.
func (s *Scheme) DecryptEnvelopeWithSecret(secret *RecipientSecret, envelope []byte) ([]byte, error) {
	if secret == nil || coreUtil.CtIsZero(secret[:]) {
		return nil, ErrDegenerateSharedSecret
	}
	plaintext, err := s.decrypt(secret[:], envelope)
	if err != nil {
		return nil, err
	}
	return plaintext, nil
}

func (s *Scheme) Encapsulate(keys []nike.PublicKey, payload []byte) (nike.PrivateKey, *Ciphertext, error) {
	ephPriv, ct, secrets, err := s.EncapsulateWithSecrets(keys, payload)
	for i := range secrets {
		secrets[i].Reset()
	}
	if err != nil {
		return nil, nil, err
	}
	return ephPriv, ct, nil
}

// EncapsulateWithSecrets is Encapsulate, also returning the per-recipient
// secrets (in the same order as keys) so the caller can later open replies
// with DecryptEnvelopeWithSecret without repeating the NIKE derivation.
// Callers must Reset each returned RecipientSecret when finished.
func (s *Scheme) EncapsulateWithSecrets(keys []nike.PublicKey, payload []byte) (nike.PrivateKey, *Ciphertext, []RecipientSecret, error) {
	ephPub, ephPriv, err := s.nike.GenerateKeyPair()
	if err != nil {
		panic(err)
	}

	secrets := make([]RecipientSecret, len(keys))
	for i := 0; i < len(keys); i++ {
		sec, err := s.deriveSecret(ephPriv, keys[i])
		if err != nil {
			for j := 0; j < i; j++ {
				secrets[j].Reset()
			}
			ephPriv.Reset()
			return nil, nil, nil, err
		}
		secrets[i] = RecipientSecret(sec)
	}

	msgKey := make([]byte, 32)
	defer coreUtil.ExplicitBzero(msgKey)
	_, err = rand.Reader.Read(msgKey)
	if err != nil {
		panic(err)
	}
	ciphertext := s.encrypt(msgKey, payload)

	outCiphertexts := make([][]byte, len(secrets))
	for i := 0; i < len(secrets); i++ {
		outCiphertexts[i] = s.encrypt(secrets[i][:], msgKey)
	}

	c := &Ciphertext{
		EphemeralPublicKey: ephPub,
		DEKCiphertexts:     outCiphertexts,
		Envelope:           ciphertext,
	}
	return ephPriv, c, secrets, nil
}

// EncapsulateWithEntropy is Encapsulate with all randomness drawn from rng:
// the ephemeral keypair, the 32-byte message key, the envelope nonce, then
// one nonce per recipient DEK, in that fixed order. With a deterministic rng
// (e.g. a SHAKE256 stream) the whole ciphertext is reproducible, which is how
// the contact-voucher seal and the cross-language test vectors are built. The
// Python MKEMScheme.encapsulate(..., entropy=...) consumes in the same order.
func (s *Scheme) EncapsulateWithEntropy(keys []nike.PublicKey, payload []byte, rng io.Reader) (nike.PrivateKey, *Ciphertext, error) {
	ephPub, ephPriv, err := s.nike.GenerateKeyPairFromEntropy(rng)
	if err != nil {
		panic(err)
	}

	secrets := make([][hash.HashSize]byte, len(keys))
	defer func() {
		for i := range secrets {
			coreUtil.ExplicitBzero(secrets[i][:])
		}
	}()
	for i := 0; i < len(keys); i++ {
		secrets[i], err = s.deriveSecret(ephPriv, keys[i])
		if err != nil {
			ephPriv.Reset()
			return nil, nil, err
		}
	}

	msgKey := make([]byte, 32)
	defer coreUtil.ExplicitBzero(msgKey)
	if _, err := io.ReadFull(rng, msgKey); err != nil {
		panic(err)
	}
	ciphertext := s.encryptWithRNG(msgKey, payload, rng)

	outCiphertexts := make([][]byte, len(secrets))
	for i := 0; i < len(secrets); i++ {
		outCiphertexts[i] = s.encryptWithRNG(secrets[i][:], msgKey, rng)
	}

	c := &Ciphertext{
		EphemeralPublicKey: ephPub,
		DEKCiphertexts:     outCiphertexts,
		Envelope:           ciphertext,
	}
	return ephPriv, c, nil
}

func (s *Scheme) Decapsulate(privkey nike.PrivateKey, ciphertext *Ciphertext) ([]byte, error) {
	pt, secret, err := s.DecapsulateWithSecret(privkey, ciphertext)
	secret.Reset()
	return pt, err
}

// DecapsulateWithSecret is Decapsulate, also returning the derived
// RecipientSecret on success so the recipient can seal a reply with
// EnvelopeReplyWithSecret without repeating the NIKE derivation.
// Callers must Reset the returned RecipientSecret when finished.
func (s *Scheme) DecapsulateWithSecret(privkey nike.PrivateKey, ciphertext *Ciphertext) ([]byte, RecipientSecret, error) {
	ephSecret, err := s.deriveSecret(privkey, ciphertext.EphemeralPublicKey)
	if err != nil {
		return nil, RecipientSecret{}, err
	}
	rs := RecipientSecret(ephSecret)
	for i := 0; i < len(ciphertext.DEKCiphertexts); i++ {
		msgKey, err := s.decrypt(rs[:], ciphertext.DEKCiphertexts[i])
		if err != nil {
			continue
		}
		defer coreUtil.ExplicitBzero(msgKey)
		pt, err := s.decrypt(msgKey, ciphertext.Envelope)
		if err != nil {
			rs.Reset()
			return nil, RecipientSecret{}, err
		}
		return pt, rs, nil
	}
	rs.Reset()
	return nil, RecipientSecret{}, errors.New("failed to trial decrypt")
}
