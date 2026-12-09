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
	"reflect"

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

	// pubTypes and privTypes are the concrete key types of each leg, taken
	// from the leg's NewEmptyPublicKey and NewEmptyPrivateKey. A component
	// key is accepted for leg i only if it has exactly that type, as the
	// component NIKEs themselves require of the keys they are given.
	pubTypes  []reflect.Type
	privTypes []reflect.Type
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
	s := &Scheme{
		name:      name,
		schemes:   append([]nike.Scheme(nil), schemes...),
		pubTypes:  make([]reflect.Type, len(schemes)),
		privTypes: make([]reflect.Type, len(schemes)),
	}
	for i, sub := range s.schemes {
		s.pubTypes[i] = reflect.TypeOf(sub.NewEmptyPublicKey())
		s.privTypes[i] = reflect.TypeOf(sub.NewEmptyPrivateKey())
	}
	return s, nil
}

// validPublicKeys reports whether keys holds exactly one key per leg, each
// of that leg's concrete public key type.
func (s *Scheme) validPublicKeys(keys []nike.PublicKey) bool {
	if len(keys) != len(s.schemes) {
		return false
	}
	for i, k := range keys {
		if k == nil || reflect.TypeOf(k) != s.pubTypes[i] {
			return false
		}
	}
	return true
}

// validPrivateKeys is validPublicKeys for private keys.
func (s *Scheme) validPrivateKeys(keys []nike.PrivateKey) bool {
	if len(keys) != len(s.schemes) {
		return false
	}
	for i, k := range keys {
		if k == nil || reflect.TypeOf(k) != s.privTypes[i] {
			return false
		}
	}
	return true
}

// publicKeyOf returns k as a hybrid public key whose components match this
// scheme's legs, or nil if it is anything else: another NIKE's key, or a
// hybrid key of another scheme.
func (s *Scheme) publicKeyOf(k nike.PublicKey) *publicKey {
	pub, ok := k.(*publicKey)
	if !ok || pub == nil || !s.validPublicKeys(pub.keys) {
		return nil
	}
	return pub
}

// privateKeyOf is publicKeyOf for private keys.
func (s *Scheme) privateKeyOf(k nike.PrivateKey) *privateKey {
	priv, ok := k.(*privateKey)
	if !ok || priv == nil || !s.validPrivateKeys(priv.keys) {
		return nil
	}
	return priv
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
// match the number of component schemes or any key is not of its
// scheme's concrete private key type.
func (s *Scheme) PrivateKeyFromKeys(keys ...nike.PrivateKey) nike.PrivateKey {
	if !s.validPrivateKeys(keys) {
		return nil
	}
	return &privateKey{
		scheme: s,
		keys:   append([]nike.PrivateKey(nil), keys...),
	}
}

// PublicKeyFromKeys assembles a hybrid public key from one component
// public key per scheme, in order. It returns nil if the count does not
// match the number of component schemes or any key is not of its
// scheme's concrete public key type.
func (s *Scheme) PublicKeyFromKeys(keys ...nike.PublicKey) nike.PublicKey {
	if !s.validPublicKeys(keys) {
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
// whole result is zeroed. It returns nil if either key is not a key of
// this scheme.
//
// A NIKE's shared secret is as long as its public key: that holds for
// every hpqc NIKE, and nike.Scheme exposes no other size. DeriveSecret
// therefore also returns nil, after wiping the component secrets, if any
// component returns a secret whose length is not its PublicKeySize, so a
// non-nil result is always exactly s.PublicKeySize() bytes. A nil result
// is all zero to util.CtIsZero, so callers that reject degenerate secrets
// with CtIsZero reject it as well.
func (s *Scheme) DeriveSecret(privKey nike.PrivateKey, pubKey nike.PublicKey) []byte {
	priv, pub := s.privateKeyOf(privKey), s.publicKeyOf(pubKey)
	if priv == nil || pub == nil {
		return nil
	}
	parts := make([][]byte, len(s.schemes))
	degenerate := false
	for i, sub := range s.schemes {
		parts[i] = sub.DeriveSecret(priv.keys[i], pub.keys[i])
		if len(parts[i]) != sub.PublicKeySize() {
			for _, part := range parts[:i+1] {
				util.ExplicitBzero(part)
			}
			return nil
		}
		if util.CtIsZero(parts[i]) {
			degenerate = true
		}
	}
	secret := make([]byte, s.PublicKeySize())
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
	priv := s.privateKeyOf(privKey)
	if priv == nil {
		return nil
	}
	pubs := make([]nike.PublicKey, len(s.schemes))
	for i, sub := range s.schemes {
		pubs[i] = sub.DerivePublicKey(priv.keys[i])
		if pubs[i] == nil {
			return nil
		}
	}
	return &publicKey{scheme: s, keys: pubs}
}

// Blind blinds every component of groupMember with the matching component
// of blindingFactor. It returns nil if either key is not a key of this
// scheme or any component scheme refuses; the components already blinded
// are then reset, so no partially blinded key is left behind.
func (s *Scheme) Blind(groupMember nike.PublicKey, blindingFactor nike.PrivateKey) nike.PublicKey {
	pub, bf := s.publicKeyOf(groupMember), s.privateKeyOf(blindingFactor)
	if pub == nil || bf == nil {
		return nil
	}
	pubs := make([]nike.PublicKey, len(s.schemes))
	for i, sub := range s.schemes {
		pubs[i] = sub.Blind(pub.keys[i], bf.keys[i])
		if pubs[i] == nil {
			for _, done := range pubs[:i] {
				done.Reset()
			}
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
// key is reset so no half-blinded key survives. A blinding factor that is
// not a private key of this key's scheme is refused before any component
// is touched.
func (p *publicKey) Blind(blindingFactor nike.PrivateKey) error {
	bf := p.scheme.privateKeyOf(blindingFactor)
	if bf == nil {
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
