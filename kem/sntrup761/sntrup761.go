// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

// Package sntrup761 wraps github.com/katzenpost/sntrup761, the Streamlined
// NTRU Prime KEM sntrup761 with implicit rejection, as a kem.Scheme.
//
// sntrup761 replaces the round-1 sntrup4591761 in kem/sntrup. The two are
// not compatible: sizes, hashing and wire format differ.
//
// Decapsulate never reports an invalid ciphertext: sntrup761 uses implicit
// rejection, so a ciphertext that does not re-encrypt to itself yields a
// pseudorandom key derived from a secret in the private key.
package sntrup761

import (
	"crypto/hmac"
	"errors"
	"io"

	"golang.org/x/crypto/blake2b"

	sntrup "github.com/katzenpost/sntrup761"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/rand"
)

const (
	// PublicKeySize is the public key size in bytes.
	PublicKeySize = sntrup.PublicKeySize

	// PrivateKeySize is the private key size in bytes.
	PrivateKeySize = sntrup.PrivateKeySize

	// CiphertextSize is the ciphertext size in bytes.
	CiphertextSize = sntrup.CiphertextSize

	// SharedKeySize is the shared key size in bytes.
	SharedKeySize = sntrup.SharedKeySize

	// KeySeedSize is the size of the seed DeriveKeyPair takes.
	KeySeedSize = 32

	// EncapsulationSeedSize is the size of the seed
	// EncapsulateDeterministically takes.
	EncapsulationSeedSize = 32
)

var (
	errInvalidPrivateKey = errors.New("sntrup761: private key does not match the public key it holds")

	keyGenDomain = []byte("katzenpost-hpqc-sntrup761-keygen")
	encapDomain  = []byte("katzenpost-hpqc-sntrup761-encap")
)

var (
	_ kem.Scheme     = (*scheme)(nil)
	_ kem.PublicKey  = (*PublicKey)(nil)
	_ kem.PrivateKey = (*PrivateKey)(nil)
)

// seededReader expands seed into the byte stream the KEM reads its
// randomness from: BLAKE2b XOF of domain || seed, unbounded in length,
// since key generation reads a variable amount.
func seededReader(domain, seed []byte) io.Reader {
	h, err := blake2b.NewXOF(blake2b.OutputLengthUnknown, nil)
	if err != nil {
		panic(err)
	}
	h.Write(domain)
	h.Write(seed)
	return h
}

// PublicKey is an sntrup761 public key.
type PublicKey struct {
	scheme *scheme
	key    *sntrup.PublicKey
}

// PrivateKey is an sntrup761 private key.
type PrivateKey struct {
	scheme *scheme
	key    *sntrup.PrivateKey
}

type scheme struct{}

var sch = &scheme{}

// Scheme returns the sntrup761 KEM.
func Scheme() kem.Scheme { return sch }

func (*scheme) Name() string               { return "sntrup761" }
func (*scheme) PublicKeySize() int         { return PublicKeySize }
func (*scheme) PrivateKeySize() int        { return PrivateKeySize }
func (*scheme) SeedSize() int              { return KeySeedSize }
func (*scheme) SharedKeySize() int         { return SharedKeySize }
func (*scheme) CiphertextSize() int        { return CiphertextSize }
func (*scheme) EncapsulationSeedSize() int { return EncapsulationSeedSize }

func (s *scheme) generate(rng io.Reader) (*PublicKey, *PrivateKey, error) {
	pk, sk, err := sntrup.GenerateKey(rng)
	if err != nil {
		return nil, nil, err
	}
	return &PublicKey{scheme: s, key: pk}, &PrivateKey{scheme: s, key: sk}, nil
}

func (s *scheme) GenerateKeyPair() (kem.PublicKey, kem.PrivateKey, error) {
	return s.generate(rand.Reader)
}

// DeriveKeyPair derives a key pair from seed: key generation reads its
// randomness from BLAKE2b-XOF("katzenpost-hpqc-sntrup761-keygen" || seed).
func (s *scheme) DeriveKeyPair(seed []byte) (kem.PublicKey, kem.PrivateKey) {
	if len(seed) != KeySeedSize {
		panic(kem.ErrSeedSize)
	}
	pk, sk, err := s.generate(seededReader(keyGenDomain, seed))
	if err != nil {
		panic(err)
	}
	return pk, sk
}

func (s *scheme) encapsulate(pk kem.PublicKey, rng io.Reader) ([]byte, []byte, error) {
	pub, ok := pk.(*PublicKey)
	if !ok || pub.key == nil {
		return nil, nil, kem.ErrTypeMismatch
	}
	ct, ss, err := sntrup.Encapsulate(rng, pub.key)
	if err != nil {
		return nil, nil, err
	}
	return ct[:], ss[:], nil
}

func (s *scheme) Encapsulate(pk kem.PublicKey) (ct, ss []byte, err error) {
	return s.encapsulate(pk, rand.Reader)
}

// EncapsulateDeterministically encapsulates with randomness read from
// BLAKE2b-XOF("katzenpost-hpqc-sntrup761-encap" || seed).
func (s *scheme) EncapsulateDeterministically(pk kem.PublicKey, seed []byte) (ct, ss []byte, err error) {
	if len(seed) != EncapsulationSeedSize {
		return nil, nil, kem.ErrSeedSize
	}
	return s.encapsulate(pk, seededReader(encapDomain, seed))
}

// Decapsulate returns the shared key in ct. It fails only on a wrong key
// type or ciphertext size; an invalid ciphertext yields an implicit
// rejection key, not an error.
func (s *scheme) Decapsulate(sk kem.PrivateKey, ct []byte) ([]byte, error) {
	priv, ok := sk.(*PrivateKey)
	if !ok || priv.key == nil {
		return nil, kem.ErrTypeMismatch
	}
	if len(ct) != CiphertextSize {
		return nil, kem.ErrCiphertextSize
	}
	c := new(sntrup.Ciphertext)
	copy(c[:], ct)
	ss := sntrup.Decapsulate(c, priv.key)
	return ss[:], nil
}

func (s *scheme) UnmarshalBinaryPublicKey(buf []byte) (kem.PublicKey, error) {
	if len(buf) != PublicKeySize {
		return nil, kem.ErrPubKeySize
	}
	pk := new(sntrup.PublicKey)
	copy(pk[:], buf)
	return &PublicKey{scheme: s, key: pk}, nil
}

// UnmarshalBinaryPrivateKey rejects a private key whose stored public key
// hash does not match the public key it carries.
func (s *scheme) UnmarshalBinaryPrivateKey(buf []byte) (kem.PrivateKey, error) {
	if len(buf) != PrivateKeySize {
		return nil, kem.ErrPrivKeySize
	}
	sk := new(sntrup.PrivateKey)
	copy(sk[:], buf)
	if !sk.Check() {
		clear(sk[:])
		return nil, errInvalidPrivateKey
	}
	return &PrivateKey{scheme: s, key: sk}, nil
}

func (pk *PublicKey) Scheme() kem.Scheme { return pk.scheme }

func (pk *PublicKey) MarshalBinary() ([]byte, error) {
	out := make([]byte, PublicKeySize)
	copy(out, pk.key[:])
	return out, nil
}

func (pk *PublicKey) Equal(other kem.PublicKey) bool {
	o, ok := other.(*PublicKey)
	if !ok || pk.key == nil || o.key == nil {
		return false
	}
	return hmac.Equal(pk.key[:], o.key[:])
}

func (sk *PrivateKey) Scheme() kem.Scheme { return sk.scheme }

func (sk *PrivateKey) MarshalBinary() ([]byte, error) {
	out := make([]byte, PrivateKeySize)
	copy(out, sk.key[:])
	return out, nil
}

func (sk *PrivateKey) Equal(other kem.PrivateKey) bool {
	o, ok := other.(*PrivateKey)
	if !ok || sk.key == nil || o.key == nil {
		return false
	}
	return hmac.Equal(sk.key[:], o.key[:])
}

func (sk *PrivateKey) Public() kem.PublicKey {
	return &PublicKey{scheme: sk.scheme, key: sk.key.Public()}
}
