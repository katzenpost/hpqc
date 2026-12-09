// SPDX-FileCopyrightText: (c) 2024 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

// Package hybrid combines two or more NIKEs into one NIKE.
//
// Keys are the byte concatenation of the component keys in scheme order,
// and the shared secret is the byte concatenation of the component shared
// secrets in the same order, with no hashing. If any component secret is
// degenerate (all zero, as X25519 and X448 yield for a low-order peer
// point) the whole hybrid secret is zeroed so a caller's all-zero check
// cannot be fooled by the other components. This is the wire format used
// by the registered CTIDH/X25519 and CTIDH/X448 hybrids and must not
// change.
package hybrid

import (
	"encoding/base64"
	"errors"
	"io"

	"github.com/katzenpost/hpqc/nike"
	"github.com/katzenpost/hpqc/util"
)

var (
	errPublicKeySize  = errors.New("hybrid: wrong size for public key")
	errPrivateKeySize = errors.New("hybrid: wrong size for private key")
	errBlindingFactor = errors.New("hybrid: blinding factor is not a private key of this scheme")

	// ErrNilScheme indicates a nil sub-scheme was supplied to New.
	ErrNilScheme = errors.New("hybrid: NIKE sub-scheme cannot be nil")

	// ErrTooFewSchemes indicates fewer than two sub-schemes were supplied
	// to New. A hybrid of one NIKE is just that NIKE with a different
	// name; use it directly.
	ErrTooFewSchemes = errors.New("hybrid: at least two NIKE sub-schemes are required")

	// ErrEmptyName indicates an empty scheme name was supplied to New.
	ErrEmptyName = errors.New("hybrid: scheme name cannot be empty")
)

var _ nike.PrivateKey = (*privateKey)(nil)
var _ nike.PublicKey = (*publicKey)(nil)
var _ nike.Scheme = (*Scheme)(nil)

type publicKey struct {
	scheme *Scheme
	keys   []nike.PublicKey
}

type privateKey struct {
	scheme *Scheme
	keys   []nike.PrivateKey
}

// Scheme is a NIKE made of two or more component NIKEs.
type Scheme struct {
	name    string
	schemes []nike.Scheme
}

// New returns a hybrid NIKE named name over the given component schemes,
// in order. It requires a non-empty name and at least two non-nil
// schemes.
//
// The same component scheme may appear more than once. A repeated leg
// adds cost but no weakness, since every leg must be broken to recover
// the hybrid secret, and NIKE scheme values carry no identity beyond their
// name, so rejecting repeats would mean guessing from names.
func New(name string, schemes ...nike.Scheme) (*Scheme, error) {
	if name == "" {
		return nil, ErrEmptyName
	}
	if len(schemes) < 2 {
		return nil, ErrTooFewSchemes
	}
	for _, s := range schemes {
		if s == nil {
			return nil, ErrNilScheme
		}
	}
	return &Scheme{
		name:    name,
		schemes: append([]nike.Scheme(nil), schemes...),
	}, nil
}

// mustNew is New for the package-level instances, whose arguments are
// constants.
func mustNew(name string, schemes ...nike.Scheme) *Scheme {
	s, err := New(name, schemes...)
	if err != nil {
		panic(err)
	}
	return s
}

// Schemes returns a copy of the component schemes in wire order.
func (s *Scheme) Schemes() []nike.Scheme {
	return append([]nike.Scheme(nil), s.schemes...)
}

// First returns the first component scheme.
func (s *Scheme) First() nike.Scheme {
	return s.schemes[0]
}

// Second returns the second component scheme.
func (s *Scheme) Second() nike.Scheme {
	return s.schemes[1]
}

func (s *Scheme) Name() string {
	return s.name
}

func (s *Scheme) PublicKeySize() int {
	n := 0
	for _, sub := range s.schemes {
		n += sub.PublicKeySize()
	}
	return n
}

func (s *Scheme) PrivateKeySize() int {
	n := 0
	for _, sub := range s.schemes {
		n += sub.PrivateKeySize()
	}
	return n
}

// PrivateKeyFromKeys assembles a hybrid private key from one component
// private key per scheme, in order. It returns nil if the count does not
// match the number of component schemes.
func (s *Scheme) PrivateKeyFromKeys(keys ...nike.PrivateKey) nike.PrivateKey {
	if len(keys) != len(s.schemes) {
		return nil
	}
	return &privateKey{
		scheme: s,
		keys:   append([]nike.PrivateKey(nil), keys...),
	}
}

// PublicKeyFromKeys assembles a hybrid public key from one component
// public key per scheme, in order. It returns nil if the count does not
// match the number of component schemes.
func (s *Scheme) PublicKeyFromKeys(keys ...nike.PublicKey) nike.PublicKey {
	if len(keys) != len(s.schemes) {
		return nil
	}
	return &publicKey{
		scheme: s,
		keys:   append([]nike.PublicKey(nil), keys...),
	}
}

func (s *Scheme) GeneratePrivateKey(rng io.Reader) nike.PrivateKey {
	keys := make([]nike.PrivateKey, len(s.schemes))
	for i, sub := range s.schemes {
		keys[i] = sub.GeneratePrivateKey(rng)
	}
	return &privateKey{scheme: s, keys: keys}
}

func (s *Scheme) GenerateKeyPairFromEntropy(rng io.Reader) (nike.PublicKey, nike.PrivateKey, error) {
	pubs := make([]nike.PublicKey, len(s.schemes))
	privs := make([]nike.PrivateKey, len(s.schemes))
	for i, sub := range s.schemes {
		pub, priv, err := sub.GenerateKeyPairFromEntropy(rng)
		if err != nil {
			return nil, nil, err
		}
		pubs[i], privs[i] = pub, priv
	}
	return &publicKey{scheme: s, keys: pubs}, &privateKey{scheme: s, keys: privs}, nil
}

func (s *Scheme) GenerateKeyPair() (nike.PublicKey, nike.PrivateKey, error) {
	pubs := make([]nike.PublicKey, len(s.schemes))
	privs := make([]nike.PrivateKey, len(s.schemes))
	for i, sub := range s.schemes {
		pub, priv, err := sub.GenerateKeyPair()
		if err != nil {
			return nil, nil, err
		}
		pubs[i], privs[i] = pub, priv
	}
	return &publicKey{scheme: s, keys: pubs}, &privateKey{scheme: s, keys: privs}, nil
}

// DeriveSecret returns the concatenation of the component shared secrets
// in scheme order. If any component secret is degenerate (all zero) the
// whole result is zeroed.
func (s *Scheme) DeriveSecret(privKey nike.PrivateKey, pubKey nike.PublicKey) []byte {
	priv, ok1 := privKey.(*privateKey)
	pub, ok2 := pubKey.(*publicKey)
	if !ok1 || !ok2 || len(priv.keys) != len(s.schemes) || len(pub.keys) != len(s.schemes) {
		return nil
	}
	parts := make([][]byte, len(s.schemes))
	total := 0
	degenerate := false
	for i, sub := range s.schemes {
		parts[i] = sub.DeriveSecret(priv.keys[i], pub.keys[i])
		if util.CtIsZero(parts[i]) {
			degenerate = true
		}
		total += len(parts[i])
	}
	secret := make([]byte, total)
	off := 0
	for _, part := range parts {
		off += copy(secret[off:], part)
		util.ExplicitBzero(part)
	}
	if degenerate {
		util.ExplicitBzero(secret)
	}
	return secret
}

func (s *Scheme) DerivePublicKey(privKey nike.PrivateKey) nike.PublicKey {
	priv, ok := privKey.(*privateKey)
	if !ok || len(priv.keys) != len(s.schemes) {
		return nil
	}
	pubs := make([]nike.PublicKey, len(s.schemes))
	for i, sub := range s.schemes {
		pubs[i] = sub.DerivePublicKey(priv.keys[i])
	}
	return &publicKey{scheme: s, keys: pubs}
}

// Blind blinds every component of groupMember with the matching component
// of blindingFactor. It returns nil if any component scheme refuses.
func (s *Scheme) Blind(groupMember nike.PublicKey, blindingFactor nike.PrivateKey) nike.PublicKey {
	pub, ok1 := groupMember.(*publicKey)
	bf, ok2 := blindingFactor.(*privateKey)
	if !ok1 || !ok2 || len(pub.keys) != len(s.schemes) || len(bf.keys) != len(s.schemes) {
		return nil
	}
	pubs := make([]nike.PublicKey, len(s.schemes))
	for i, sub := range s.schemes {
		pubs[i] = sub.Blind(pub.keys[i], bf.keys[i])
		if pubs[i] == nil {
			return nil
		}
	}
	return &publicKey{scheme: s, keys: pubs}
}

func (s *Scheme) NewEmptyPublicKey() nike.PublicKey {
	keys := make([]nike.PublicKey, len(s.schemes))
	for i, sub := range s.schemes {
		keys[i] = sub.NewEmptyPublicKey()
	}
	return &publicKey{scheme: s, keys: keys}
}

func (s *Scheme) NewEmptyPrivateKey() nike.PrivateKey {
	keys := make([]nike.PrivateKey, len(s.schemes))
	for i, sub := range s.schemes {
		keys[i] = sub.NewEmptyPrivateKey()
	}
	return &privateKey{scheme: s, keys: keys}
}

func (s *Scheme) UnmarshalBinaryPublicKey(b []byte) (nike.PublicKey, error) {
	pubkey := s.NewEmptyPublicKey()
	err := pubkey.FromBytes(b)
	if err != nil {
		return nil, err
	}
	return pubkey, nil
}

func (s *Scheme) UnmarshalBinaryPrivateKey(b []byte) (nike.PrivateKey, error) {
	privkey := s.NewEmptyPrivateKey()
	err := privkey.FromBytes(b)
	if err != nil {
		return nil, err
	}
	return privkey, nil
}

func (p *privateKey) Public() nike.PublicKey {
	pubs := make([]nike.PublicKey, len(p.keys))
	for i, k := range p.keys {
		pubs[i] = k.Public()
	}
	return &publicKey{scheme: p.scheme, keys: pubs}
}

func (p *privateKey) Reset() {
	for _, k := range p.keys {
		k.Reset()
	}
}

func (p *privateKey) Bytes() []byte {
	out := make([]byte, 0, p.scheme.PrivateKeySize())
	for _, k := range p.keys {
		out = append(out, k.Bytes()...)
	}
	return out
}

func (p *privateKey) FromBytes(b []byte) error {
	if len(b) != p.scheme.PrivateKeySize() {
		return errPrivateKeySize
	}
	off := 0
	for i, sub := range p.scheme.schemes {
		n := sub.PrivateKeySize()
		if err := p.keys[i].FromBytes(b[off : off+n]); err != nil {
			return err
		}
		off += n
	}
	return nil
}

// MarshalBinary is an implementation of a method on the
// BinaryMarshaler interface defined in https://golang.org/pkg/encoding/
func (p *privateKey) MarshalBinary() ([]byte, error) {
	return p.Bytes(), nil
}

// UnmarshalBinary is an implementation of a method on the
// BinaryUnmarshaler interface defined in https://golang.org/pkg/encoding/
func (p *privateKey) UnmarshalBinary(data []byte) error {
	return p.FromBytes(data)
}

// MarshalText is an implementation of a method on the
// TextMarshaler interface defined in https://golang.org/pkg/encoding/
func (p *privateKey) MarshalText() ([]byte, error) {
	return []byte(base64.StdEncoding.EncodeToString(p.Bytes())), nil
}

// UnmarshalText is an implementation of a method on the
// TextUnmarshaler interface defined in https://golang.org/pkg/encoding/
func (p *privateKey) UnmarshalText(data []byte) error {
	raw, err := base64.StdEncoding.DecodeString(string(data))
	if err != nil {
		return err
	}
	return p.FromBytes(raw)
}

// Blind blinds every component in place. On any component error the whole
// key is reset so no half-blinded key survives.
func (p *publicKey) Blind(blindingFactor nike.PrivateKey) error {
	bf, ok := blindingFactor.(*privateKey)
	if !ok || len(bf.keys) != len(p.keys) {
		return errBlindingFactor
	}
	for i, k := range p.keys {
		if err := k.Blind(bf.keys[i]); err != nil {
			p.Reset()
			return err
		}
	}
	return nil
}

func (p *publicKey) Reset() {
	for _, k := range p.keys {
		k.Reset()
	}
}

func (p *publicKey) Bytes() []byte {
	out := make([]byte, 0, p.scheme.PublicKeySize())
	for _, k := range p.keys {
		out = append(out, k.Bytes()...)
	}
	return out
}

func (p *publicKey) FromBytes(b []byte) error {
	if len(b) != p.scheme.PublicKeySize() {
		return errPublicKeySize
	}
	off := 0
	for i, sub := range p.scheme.schemes {
		n := sub.PublicKeySize()
		if err := p.keys[i].FromBytes(b[off : off+n]); err != nil {
			return err
		}
		off += n
	}
	return nil
}

// MarshalBinary is an implementation of a method on the
// BinaryMarshaler interface defined in https://golang.org/pkg/encoding/
func (p *publicKey) MarshalBinary() ([]byte, error) {
	return p.Bytes(), nil
}

// UnmarshalBinary is an implementation of a method on the
// BinaryUnmarshaler interface defined in https://golang.org/pkg/encoding/
func (p *publicKey) UnmarshalBinary(data []byte) error {
	return p.FromBytes(data)
}

// MarshalText is an implementation of a method on the
// TextMarshaler interface defined in https://golang.org/pkg/encoding/
func (p *publicKey) MarshalText() ([]byte, error) {
	return []byte(base64.StdEncoding.EncodeToString(p.Bytes())), nil
}

// UnmarshalText is an implementation of a method on the
// TextUnmarshaler interface defined in https://golang.org/pkg/encoding/
func (p *publicKey) UnmarshalText(data []byte) error {
	raw, err := base64.StdEncoding.DecodeString(string(data))
	if err != nil {
		return err
	}
	return p.FromBytes(raw)
}
