// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

// Package mlkem provides ML-KEM-512 and ML-KEM-1024 through our KEM
// interfaces. ML-KEM-768 is in kem/mlkem768.
//
// Encapsulation pre-hashes m with SHA3-256 as round-3 Kyber did; FIPS 203
// omits that step. Keys, ciphertexts and decapsulation are FIPS 203.
//
// A private key encodes as the encapsulation key followed by the 64-byte
// seed d || z, as in kem/mlkem768.
package mlkem

import (
	"crypto/hmac"
	"crypto/rand"
	"errors"
	"fmt"

	"github.com/katzenpost/hpqc/kem"
)

const (
	SeedSize      = 64
	SharedKeySize = 32

	// EncapsulationSeedSize is the length of the message m that
	// EncapsulateDeterministically takes.
	EncapsulationSeedSize = 32
)

var (
	_ kem.Scheme                    = (*scheme)(nil)
	_ kem.DeterministicEncapsulator = (*scheme)(nil)
	_ kem.PublicKey                 = (*PublicKey)(nil)
	_ kem.PrivateKey                = (*PrivateKey)(nil)
)

var errKeyMismatch = errors.New("mlkem: encapsulation key does not match seed")

// params is one FIPS 203 parameter set.
type params struct {
	name                          string
	publicKeySize, ciphertextSize int

	// keyGen is ML-KEM.KeyGen_internal on the seed d || z, returning the
	// encapsulation key and Decaps_internal with the decapsulation key.
	keyGen func(seed []byte) (ek []byte, decaps func(ct []byte) []byte)

	// encaps is ML-KEM.Encaps_internal(ek, m), failing if ek does not pass
	// the FIPS 203 modulus check.
	encaps func(ek, m []byte) (ct, ss []byte, err error)
}

var (
	sch512  = &scheme{params: params512}
	sch1024 = &scheme{params: params1024}
)

// Scheme512 returns the ML-KEM-512 KEM interface.
func Scheme512() kem.Scheme { return sch512 }

// Scheme1024 returns the ML-KEM-1024 KEM interface.
func Scheme1024() kem.Scheme { return sch1024 }

type PublicKey struct {
	scheme   *scheme
	encapKey []byte
}

func (p *PublicKey) Scheme() kem.Scheme { return p.scheme }

func (p *PublicKey) MarshalBinary() ([]byte, error) {
	return append([]byte(nil), p.encapKey...), nil
}

func (p *PublicKey) Equal(other kem.PublicKey) bool {
	o, ok := other.(*PublicKey)
	if !ok || o.scheme != p.scheme {
		return false
	}
	return hmac.Equal(o.encapKey, p.encapKey)
}

type PrivateKey struct {
	scheme   *scheme
	encapKey []byte
	seed     []byte
	decaps   func(ct []byte) []byte
}

func (p *PrivateKey) Scheme() kem.Scheme { return p.scheme }

func (p *PrivateKey) MarshalBinary() ([]byte, error) {
	return append(append([]byte(nil), p.encapKey...), p.seed...), nil
}

func (p *PrivateKey) Equal(other kem.PrivateKey) bool {
	o, ok := other.(*PrivateKey)
	if !ok || o.scheme != p.scheme {
		return false
	}
	return hmac.Equal(o.seed, p.seed)
}

func (p *PrivateKey) Public() kem.PublicKey {
	return &PublicKey{scheme: p.scheme, encapKey: p.encapKey}
}

type scheme struct {
	*params
}

func (s *scheme) Name() string { return s.name }

func (s *scheme) newPrivateKey(seed []byte) *PrivateKey {
	seed = append([]byte(nil), seed...)
	ek, decaps := s.keyGen(seed)
	return &PrivateKey{scheme: s, encapKey: ek, seed: seed, decaps: decaps}
}

func (s *scheme) GenerateKeyPair() (kem.PublicKey, kem.PrivateKey, error) {
	var seed [SeedSize]byte
	if _, err := rand.Read(seed[:]); err != nil {
		return nil, nil, err
	}
	sk := s.newPrivateKey(seed[:])
	return sk.Public(), sk, nil
}

func (s *scheme) DeriveKeyPair(seed []byte) (kem.PublicKey, kem.PrivateKey) {
	if len(seed) != SeedSize {
		panic(kem.ErrSeedSize)
	}
	sk := s.newPrivateKey(seed)
	return sk.Public(), sk
}

func (s *scheme) Encapsulate(pk kem.PublicKey) (ct, ss []byte, err error) {
	pub, ok := pk.(*PublicKey)
	if !ok || pub.scheme != s {
		return nil, nil, kem.ErrTypeMismatch
	}
	return s.encapsulate(pub.encapKey)
}

func (s *scheme) Decapsulate(sk kem.PrivateKey, ct []byte) ([]byte, error) {
	priv, ok := sk.(*PrivateKey)
	if !ok || priv.scheme != s {
		return nil, kem.ErrTypeMismatch
	}
	if len(ct) != s.ciphertextSize {
		return nil, kem.ErrCiphertextSize
	}
	return priv.decaps(ct), nil
}

// UnmarshalBinaryPublicKey rejects keys that fail the FIPS 203 modulus check.
func (s *scheme) UnmarshalBinaryPublicKey(b []byte) (kem.PublicKey, error) {
	if len(b) != s.publicKeySize {
		return nil, kem.ErrPubKeySize
	}
	if _, _, err := s.encaps(b, make([]byte, 32)); err != nil {
		return nil, kem.ErrPubKey
	}
	return &PublicKey{scheme: s, encapKey: append([]byte(nil), b...)}, nil
}

// UnmarshalBinaryPrivateKey rebuilds the key from its seed and rejects it if
// the encoded encapsulation key does not match.
func (s *scheme) UnmarshalBinaryPrivateKey(b []byte) (kem.PrivateKey, error) {
	if len(b) != s.PrivateKeySize() {
		return nil, kem.ErrPrivKeySize
	}
	sk := s.newPrivateKey(b[s.publicKeySize:])
	if !hmac.Equal(sk.encapKey, b[:s.publicKeySize]) {
		return nil, errKeyMismatch
	}
	return sk, nil
}

func (s *scheme) CiphertextSize() int { return s.ciphertextSize }
func (s *scheme) SharedKeySize() int  { return SharedKeySize }
func (s *scheme) PrivateKeySize() int { return s.publicKeySize + SeedSize }
func (s *scheme) PublicKeySize() int  { return s.publicKeySize }
func (s *scheme) SeedSize() int       { return SeedSize }

// EncapsulationSeedSize is the seed length EncapsulateDeterministically
// takes: the 32-byte message m, before the SHA3-256 pre-hash.
func (s *scheme) EncapsulationSeedSize() int { return EncapsulationSeedSize }

// EncapsulateDeterministically encapsulates to pk with the fixed message
// seed in place of a random m. As in Encapsulate, m is pre-hashed with
// SHA3-256 before FIPS 203 Encaps_internal, so the output equals that of
// Encapsulate when its RNG returned seed.
func (s *scheme) EncapsulateDeterministically(pk kem.PublicKey, seed []byte) (ct, ss []byte, err error) {
	pub, ok := pk.(*PublicKey)
	if !ok || pub.scheme != s {
		return nil, nil, kem.ErrTypeMismatch
	}
	if len(seed) != EncapsulationSeedSize {
		return nil, nil, fmt.Errorf("%s: %w: len(seed) %d != %d",
			s.name, kem.ErrSeedSize, len(seed), EncapsulationSeedSize)
	}
	return s.encapsulateDerand(pub.encapKey, seed)
}
