// SPDX-FileCopyrightText: Copyright (C) 2024 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package schemes

import (
	"io/ioutil"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/pem"
	"github.com/katzenpost/hpqc/rand"
)

func TestKEMMarshal(t *testing.T) {
	todo := All()

	dir, err := ioutil.TempDir("", "example")
	require.NoError(t, err)

	testkem := func(s kem.Scheme) {

		pubkey, privkey, err := s.GenerateKeyPair()
		require.NoError(t, err)

		seed := make([]byte, s.SeedSize())
		_, err = rand.Reader.Read(seed)
		require.NoError(t, err)
		pubkey, privkey = s.DeriveKeyPair(seed)

		blob1, err := pubkey.MarshalBinary()
		require.NoError(t, err)
		require.Equal(t, s.PublicKeySize(), len(blob1))

		testpubkey2, err := s.UnmarshalBinaryPublicKey(blob1)
		require.NoError(t, err)

		blob2, err := testpubkey2.MarshalBinary()
		require.NoError(t, err)

		require.Equal(t, blob1, blob2)

		// test private key marshaling/unmarshaling via PEM files
		privfile := filepath.Join(dir, "privkey.pem")
		err = pem.PrivateKeyToFile(privfile, privkey)
		require.NoError(t, err)

		privkey2, err := pem.FromPrivatePEMFile(privfile, s)
		require.NoError(t, err)

		blob1, err = privkey.MarshalBinary()
		require.NoError(t, err)
		require.Equal(t, s.PrivateKeySize(), len(blob1))

		blob2, err = privkey2.MarshalBinary()
		require.NoError(t, err)
		require.Equal(t, s.PrivateKeySize(), len(blob2))

		require.Equal(t, blob1, blob2)
		require.True(t, privkey2.Equal(privkey))

		err = os.Remove(privfile)
		require.NoError(t, err)
	}

	for _, scheme := range todo {
		if scheme.Name() == "DH4096_RFC3526" {
			t.Logf("skipping %s", scheme.Name())
			continue
		}
		// Skip ctidh on macOS due to memory corruption issues
		if runtime.GOOS == "darwin" && strings.HasPrefix(strings.ToLower(scheme.Name()), "ctidh") {
			t.Logf("skipping %s on macOS", scheme.Name())
			continue
		}
		t.Logf("testing KEM Scheme: %s", scheme.Name())
		t.Logf("PublicKeySize %d PrivateKeySize %d CiphertextSize %d", scheme.PublicKeySize(), scheme.PrivateKeySize(), scheme.CiphertextSize())
		testkem(scheme)
		t.Log("OK")
	}
}

func TestKEMEncapDecap(t *testing.T) {
	todo := All()

	testkem := func(s kem.Scheme) {
		pubkey1, privkey1, err := s.GenerateKeyPair()
		require.NoError(t, err)

		ct1, ss1, err := s.Encapsulate(pubkey1)
		require.NoError(t, err)
		require.Equal(t, s.CiphertextSize(), len(ct1))
		require.Equal(t, s.SharedKeySize(), len(ss1))

		ss2, err := s.Decapsulate(privkey1, ct1)
		require.NoError(t, err)

		require.Equal(t, ss1, ss2)
	}

	for _, scheme := range todo {
		t.Logf("testing KEM Scheme: %s", scheme.Name())
		t.Logf("PublicKeySize %d PrivateKeySize %d CiphertextSize %d", scheme.PublicKeySize(), scheme.PrivateKeySize(), scheme.CiphertextSize())
		testkem(scheme)
		t.Log("OK")
	}
}

// The sizes pin the v5.0 HQC wire format; they are the sum of the three legs.
func TestMLKEM768X25519HQCSizes(t *testing.T) {
	s := ByName("MLKEM768-X25519-HQC")
	require.NotNil(t, s)
	require.Equal(t, 1184+32+2241, s.PublicKeySize())
	require.Equal(t, 1088+32+4433, s.CiphertextSize())
	require.Equal(t, 32, s.SharedKeySize())
}

// The X448 multi-leg hybrids: sizes are the sum of the legs, in name order.
func TestX448MultiLegSizes(t *testing.T) {
	for _, c := range []struct {
		name   string
		legs   []string
		shared int
	}{
		{"MLKEM768-X448-HQC", []string{"MLKEM768", "x448", "HQC-192"}, 32},
		{"MLKEM1024-X448-HQC", []string{"MLKEM1024", "x448", "HQC-256"}, 32},
		{"MLKEM768-X448-mceliece348864", []string{"MLKEM768", "x448", "mceliece348864"}, 32},
		{"MLKEM1024-X448-mceliece348864", []string{"MLKEM1024", "x448", "mceliece348864"}, 32},
		{"MLKEM1024-X448-CTIDH1024-mceliece348864", []string{"MLKEM1024", "x448", "ctidh1024", "mceliece348864"}, 32},
	} {
		s := ByName(c.name)
		require.NotNil(t, s, c.name)
		pk, ct := 0, 0
		for _, l := range c.legs {
			leg := ByName(l)
			require.NotNil(t, leg, l)
			pk += leg.PublicKeySize()
			ct += leg.CiphertextSize()
		}
		require.Equal(t, pk, s.PublicKeySize(), c.name)
		require.Equal(t, ct, s.CiphertextSize(), c.name)
		require.Equal(t, c.shared, s.SharedKeySize(), c.name)
	}
}

// sntrup761 and its hybrids; the hybrids are the sum of their legs.
func TestSntrup761Sizes(t *testing.T) {
	s := ByName("sntrup761")
	require.NotNil(t, s)
	require.Equal(t, 1158, s.PublicKeySize())
	require.Equal(t, 1763, s.PrivateKeySize())
	require.Equal(t, 1039, s.CiphertextSize())
	require.Equal(t, 32, s.SharedKeySize())

	x := ByName("sntrup761-X25519")
	require.NotNil(t, x)
	require.Equal(t, 32+1158, x.PublicKeySize())
	require.Equal(t, 32+1039, x.CiphertextSize())

	y := ByName("sntrup761-X448")
	require.NotNil(t, y)
	require.Equal(t, 56+1158, y.PublicKeySize())
	require.Equal(t, 56+1039, y.CiphertextSize())

	// The round-1 schemes stay registered for existing deployments.
	require.NotNil(t, ByName("sntrup4591761"))
	require.NotNil(t, ByName("sntrup4591761-X448"))
}

// X448-CTIDH1024-sntrup761-HQC-{128,192,256}: one per HQC level; sizes
// are the sum of the legs, in name order. The name always states the
// HQC level.
func TestX448CTIDH1024Sntrup761HQCSizes(t *testing.T) {
	for _, level := range []string{"HQC-128", "HQC-192", "HQC-256"} {
		name := "X448-CTIDH1024-sntrup761-" + level
		s := ByName(name)
		require.NotNil(t, s, name)
		pk, ct := 0, 0
		for _, l := range []string{"x448", "ctidh1024", "sntrup761", level} {
			leg := ByName(l)
			require.NotNil(t, leg, l)
			pk += leg.PublicKeySize()
			ct += leg.CiphertextSize()
		}
		require.Equal(t, pk, s.PublicKeySize(), name)
		require.Equal(t, ct, s.CiphertextSize(), name)
		require.Equal(t, 32, s.SharedKeySize(), name)
	}
	require.Nil(t, ByName("X448-CTIDH1024-sntrup761-HQC"), "the HQC level is part of the name")
}
