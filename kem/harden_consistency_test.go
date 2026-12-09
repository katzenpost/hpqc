// SPDX-License-Identifier: AGPL-3.0-only

package kem_test

import (
	"crypto/rand"
	"errors"
	"strings"
	"testing"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/adapter"
	"github.com/katzenpost/hpqc/kem/mlkem768"
	"github.com/katzenpost/hpqc/kem/sntrup761"
	"github.com/katzenpost/hpqc/kem/xwing"
	"github.com/katzenpost/hpqc/nike/x25519"
)

func mustPub(t *testing.T, s kem.Scheme) kem.PublicKey {
	t.Helper()
	pk, _, err := s.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func TestEncapsulateWrongTypeReturnsError(t *testing.T) {
	xwingPub := mustPub(t, xwing.Scheme())
	mlkemPub := mustPub(t, mlkem768.Scheme())

	if _, _, err := xwing.Scheme().Encapsulate(mlkemPub); err == nil {
		t.Fatal("xwing Encapsulate: expected error on wrong-type key")
	}
	if _, _, err := mlkem768.Scheme().Encapsulate(xwingPub); err == nil {
		t.Fatal("mlkem768 Encapsulate: expected error on wrong-type key")
	}
	if _, _, err := sntrup761.Scheme().Encapsulate(mlkemPub); err == nil {
		t.Fatal("sntrup761 Encapsulate: expected error on wrong-type key")
	}
	if mustPub(t, sntrup761.Scheme()).Equal(mlkemPub) {
		t.Fatal("sntrup761 Equal: expected false on wrong-type key")
	}
}

func TestEqualWrongTypeReturnsFalse(t *testing.T) {
	xwingPub := mustPub(t, xwing.Scheme())
	mlkemPub := mustPub(t, mlkem768.Scheme())
	adapterPub := mustPub(t, adapter.FromNIKE(x25519.Scheme(rand.Reader)))

	if xwingPub.Equal(mlkemPub) {
		t.Fatal("xwing Equal: expected false on wrong-type key")
	}
	if mlkemPub.Equal(xwingPub) {
		t.Fatal("mlkem768 Equal: expected false on wrong-type key")
	}
	if adapterPub.Equal(xwingPub) {
		t.Fatal("adapter Equal: expected false on wrong-type key")
	}
}

func TestEncapsulateDeterministicallyWrongSeedSizeReturnsError(t *testing.T) {
	s := adapter.FromNIKE(x25519.Scheme(rand.Reader))
	pub := mustPub(t, s)
	d, ok := s.(kem.DeterministicEncapsulator)
	if !ok {
		t.Fatal("adapter: expected kem.DeterministicEncapsulator")
	}
	if _, _, err := d.EncapsulateDeterministically(pub, make([]byte, d.EncapsulationSeedSize()+1)); !errors.Is(err, kem.ErrSeedSize) {
		t.Fatalf("adapter EncapsulateDeterministically: expected ErrSeedSize, got %v", err)
	}
	if _, _, err := d.EncapsulateDeterministically(pub, make([]byte, d.EncapsulationSeedSize())); err != nil {
		t.Fatalf("adapter EncapsulateDeterministically: %v", err)
	}
}

func TestEncapsulateDeterministicallyUnsupported(t *testing.T) {
	s := xwing.Scheme()
	if _, ok := s.(kem.DeterministicEncapsulator); ok {
		t.Fatal("xwing: unexpectedly implements kem.DeterministicEncapsulator")
	}
	if _, err := kem.EncapsulationSeedSize(s); !errors.Is(err, kem.ErrNoDeterministicEncapsulation) {
		t.Fatalf("expected ErrNoDeterministicEncapsulation, got %v", err)
	}
	_, _, err := kem.EncapsulateDeterministically(s, mustPub(t, s), nil)
	if !errors.Is(err, kem.ErrNoDeterministicEncapsulation) || !strings.Contains(err.Error(), s.Name()) {
		t.Fatalf("expected ErrNoDeterministicEncapsulation naming %s, got %v", s.Name(), err)
	}
}
