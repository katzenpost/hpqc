// SPDX-FileCopyrightText: © 2024 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

// Package mlkem768 provides ML-KEM-768 through our KEM interfaces.
//
// Encapsulation pre-hashes m with SHA3-256 as round-3 Kyber did; FIPS 203
// omits that step. Keys, ciphertexts and decapsulation are FIPS 203.
package mlkem768

import (
	"crypto/hmac"
	"errors"
	"fmt"

	"filippo.io/mlkem768"

	"github.com/katzenpost/hpqc/kem"
)

const (
	SeedSize       = mlkem768.SeedSize
	SharedKeySize  = mlkem768.SharedKeySize
	CiphertextSize = mlkem768.CiphertextSize
	PublicKeySize  = mlkem768.EncapsulationKeySize
	PrivateKeySize = PublicKeySize + SeedSize // encap key + seed (d || z)

	// EncapsulationSeedSize is the length of the message m that
	// EncapsulateDeterministically takes.
	EncapsulationSeedSize = 32
)

// tell the type checker that we obey these interfaces
var _ kem.Scheme = (*scheme)(nil)
var _ kem.DeterministicEncapsulator = (*scheme)(nil)
var _ kem.PublicKey = (*PublicKey)(nil)
var _ kem.PrivateKey = (*PrivateKey)(nil)

var sch kem.Scheme = &scheme{name: "MLKEM768"}

// Scheme returns a KEM interface.
func Scheme() kem.Scheme { return sch }

type PublicKey struct {
	scheme   *scheme
	encapKey []byte
}

func (p *PublicKey) Scheme() kem.Scheme {
	return p.scheme
}

func (p *PublicKey) MarshalBinary() ([]byte, error) {
	return p.encapKey, nil
}

func (p *PublicKey) Equal(pubkey kem.PublicKey) bool {
	o, ok := pubkey.(*PublicKey)
	if !ok || o.scheme != p.scheme {
		return false
	}
	return hmac.Equal(o.encapKey, p.encapKey)
}

type PrivateKey struct {
	scheme   *scheme
	decapKey []byte
	encapKey []byte
}

func (p *PrivateKey) Scheme() kem.Scheme {
	return p.scheme
}

func (p *PrivateKey) MarshalBinary() ([]byte, error) {
	return append(p.encapKey, p.decapKey...), nil
}

func (p *PrivateKey) Equal(privkey kem.PrivateKey) bool {
	o, ok := privkey.(*PrivateKey)
	if !ok || o.scheme != p.scheme {
		return false
	}
	return hmac.Equal(o.decapKey, p.decapKey)
}

func (p *PrivateKey) Public() kem.PublicKey {
	return &PublicKey{
		encapKey: p.encapKey,
		scheme:   p.scheme,
	}
}

type scheme struct {
	name string
}

func (s *scheme) Name() string {
	return s.name
}

func (a *scheme) GenerateKeyPair() (kem.PublicKey, kem.PrivateKey, error) {
	dk, err := mlkem768.GenerateKey()
	if err != nil {
		return nil, nil, err
	}
	return &PublicKey{
		scheme:   a,
		encapKey: dk.EncapsulationKey(),
	}, &PrivateKey{
		scheme:   a,
		encapKey: dk.EncapsulationKey(),
		decapKey: dk.Bytes(),
	}, nil
}

func (s *scheme) Encapsulate(pk kem.PublicKey) (ct, ss []byte, err error) {
	pub, ok := pk.(*PublicKey)
	if !ok {
		return nil, nil, kem.ErrTypeMismatch
	}
	return encapsulate(pub.encapKey)
}

func (s *scheme) Decapsulate(myPrivkey kem.PrivateKey, ct []byte) ([]byte, error) {
	dk, err := mlkem768.NewKeyFromSeed(myPrivkey.(*PrivateKey).decapKey)
	if err != nil {
		return nil, err
	}
	return mlkem768.Decapsulate(dk, ct)
}

func (s *scheme) UnmarshalBinaryPublicKey(b []byte) (kem.PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, errors.New("wrong key size")
	}
	return &PublicKey{
		scheme:   s,
		encapKey: b,
	}, nil
}

func (s *scheme) UnmarshalBinaryPrivateKey(b []byte) (kem.PrivateKey, error) {
	if len(b) != PrivateKeySize {
		return nil, errors.New("wrong key size")
	}
	return &PrivateKey{
		scheme:   s,
		encapKey: b[:PublicKeySize],
		decapKey: b[PublicKeySize:],
	}, nil
}

func (s *scheme) CiphertextSize() int {
	return CiphertextSize
}

func (s *scheme) SharedKeySize() int {
	return SharedKeySize
}

func (s *scheme) PrivateKeySize() int {
	return PrivateKeySize
}

func (s *scheme) PublicKeySize() int {
	return PublicKeySize
}

func (s *scheme) DeriveKeyPair(seed []byte) (kem.PublicKey, kem.PrivateKey) {
	if len(seed) != SeedSize {
		panic(kem.ErrSeedSize)
	}
	dk, err := mlkem768.NewKeyFromSeed(seed)
	if err != nil {
		panic(err)
	}
	return &PublicKey{
		scheme:   s,
		encapKey: dk.EncapsulationKey(),
	}, &PrivateKey{
		scheme:   s,
		encapKey: dk.EncapsulationKey(),
		decapKey: dk.Bytes(),
	}
}

func (s *scheme) SeedSize() int {
	return SeedSize
}

// EncapsulationSeedSize is the seed length EncapsulateDeterministically
// takes: the 32-byte message m, before the SHA3-256 pre-hash.
func (s *scheme) EncapsulationSeedSize() int {
	return EncapsulationSeedSize
}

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
		return nil, nil, fmt.Errorf("mlkem768: %w: len(seed) %d != %d",
			kem.ErrSeedSize, len(seed), EncapsulationSeedSize)
	}
	return encapsulateDerand(pub.encapKey, seed)
}
