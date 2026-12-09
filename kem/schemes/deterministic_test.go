// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package schemes

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/rand"
)

// TestDeterministicEncapsulationAllSchemes checks every registered scheme:
// those implementing kem.DeterministicEncapsulator must be deterministic,
// seed-sensitive and decapsulate correctly; the rest must fail with
// kem.ErrNoDeterministicEncapsulation through the helper.
func TestDeterministicEncapsulationAllSchemes(t *testing.T) {
	for _, s := range All() {
		s := s
		t.Run(s.Name(), func(t *testing.T) {
			if strings.Contains(strings.ToLower(s.Name()), "ctidh") && testing.Short() {
				t.Skip("CTIDH is slow; skipped under -short")
			}
			pk, sk, err := s.GenerateKeyPair()
			require.NoError(t, err)

			d, ok := s.(kem.DeterministicEncapsulator)
			if !ok {
				_, err := kem.EncapsulationSeedSize(s)
				require.ErrorIs(t, err, kem.ErrNoDeterministicEncapsulation)
				_, _, err = kem.EncapsulateDeterministically(s, pk, nil)
				require.ErrorIs(t, err, kem.ErrNoDeterministicEncapsulation)
				require.Contains(t, err.Error(), s.Name())
				return
			}
			require.Positive(t, d.EncapsulationSeedSize())

			seed1 := make([]byte, d.EncapsulationSeedSize())
			seed2 := make([]byte, d.EncapsulationSeedSize())
			_, err = rand.Reader.Read(seed1)
			require.NoError(t, err)
			_, err = rand.Reader.Read(seed2)
			require.NoError(t, err)

			ct1, ss1, err := d.EncapsulateDeterministically(pk, seed1)
			require.NoError(t, err)
			require.Len(t, ct1, s.CiphertextSize())
			require.Len(t, ss1, s.SharedKeySize())

			ct1b, ss1b, err := kem.EncapsulateDeterministically(s, pk, seed1)
			require.NoError(t, err)
			require.Equal(t, ct1, ct1b)
			require.Equal(t, ss1, ss1b)

			ct2, ss2, err := d.EncapsulateDeterministically(pk, seed2)
			require.NoError(t, err)
			require.NotEqual(t, ct1, ct2)
			require.NotEqual(t, ss1, ss2)

			ssDec, err := s.Decapsulate(sk, ct1)
			require.NoError(t, err)
			require.Equal(t, ss1, ssDec)

			_, _, err = d.EncapsulateDeterministically(pk, seed1[1:])
			require.ErrorIs(t, err, kem.ErrSeedSize)
		})
	}
}

type deterministicVector struct {
	Name                 string `json:"name"`
	Scheme               string `json:"scheme"`
	KeySeedHex           string `json:"key_seed_hex"`
	PublicKeyHex         string `json:"public_key_hex"`
	PrivateKeyHex        string `json:"private_key_hex"`
	EncapsulationSeedHex string `json:"encapsulation_seed_hex"`
	CiphertextHex        string `json:"ciphertext_hex"`
	SharedSecretHex      string `json:"shared_secret_hex"`
}

// TestDeterministicEncapsulationVectors checks the committed
// testvectors/kem/deterministic_encaps.json against the registered schemes.
func TestDeterministicEncapsulationVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/deterministic_encaps.json")
	require.NoError(t, err)
	var f struct {
		Primitive string                `json:"primitive"`
		Vectors   []deterministicVector `json:"vectors"`
	}
	require.NoError(t, json.Unmarshal(raw, &f))
	require.Equal(t, "kem_deterministic_encaps", f.Primitive)
	require.NotEmpty(t, f.Vectors)

	unhex := func(s string) []byte {
		b, err := hex.DecodeString(s)
		require.NoError(t, err)
		return b
	}
	covered := map[string]bool{}
	for _, v := range f.Vectors {
		s := ByName(v.Scheme)
		require.NotNil(t, s, v.Name)
		covered[v.Scheme] = true
		d, ok := s.(kem.DeterministicEncapsulator)
		require.True(t, ok, v.Name)

		pk, sk := s.DeriveKeyPair(unhex(v.KeySeedHex))
		pkb, err := pk.MarshalBinary()
		require.NoError(t, err)
		require.Equal(t, unhex(v.PublicKeyHex), pkb, v.Name)
		skb, err := sk.MarshalBinary()
		require.NoError(t, err)
		require.Equal(t, unhex(v.PrivateKeyHex), skb, v.Name)

		encSeed := unhex(v.EncapsulationSeedHex)
		require.Len(t, encSeed, d.EncapsulationSeedSize(), v.Name)
		ct, ss, err := d.EncapsulateDeterministically(pk, encSeed)
		require.NoError(t, err, v.Name)
		require.Equal(t, unhex(v.CiphertextHex), ct, v.Name)
		require.Equal(t, unhex(v.SharedSecretHex), ss, v.Name)

		// Keys loaded from their encodings behave the same.
		pk2, err := s.UnmarshalBinaryPublicKey(pkb)
		require.NoError(t, err)
		ct2, ss2, err := d.EncapsulateDeterministically(pk2, encSeed)
		require.NoError(t, err, v.Name)
		require.Equal(t, ct, ct2, v.Name)
		require.Equal(t, ss, ss2, v.Name)
		sk2, err := s.UnmarshalBinaryPrivateKey(skb)
		require.NoError(t, err)
		ssDec, err := s.Decapsulate(sk2, unhex(v.CiphertextHex))
		require.NoError(t, err, v.Name)
		require.Equal(t, unhex(v.SharedSecretHex), ssDec, v.Name)
	}
	require.True(t, covered["MLKEM768-X25519"], "MLKEM768-X25519 must have vectors")
}

// TestAdapterDeterministicEncapsulationDoesNotPanic covers every
// adapter-backed scheme in the registry (x25519, x448, the CTIDH sets):
// the adapter's EncapsulateDeterministically once failed by panicking, and
// consumers had to wrap it in recover. It must now return, with an error on
// a bad seed and a decapsulable ciphertext on a good one.
func TestAdapterDeterministicEncapsulationDoesNotPanic(t *testing.T) {
	names := []string{"x25519", "x448", "ctidh511", "ctidh512", "ctidh1024", "ctidh2048"}
	for _, name := range names {
		s := ByName(name)
		if s == nil {
			t.Logf("%s not registered on this build; skipping", name)
			continue
		}
		t.Run(name, func(t *testing.T) {
			if strings.Contains(name, "ctidh") && testing.Short() {
				t.Skip("CTIDH is slow; skipped under -short")
			}
			sizer, ok := s.(kem.EncapsulationSeedSizer)
			require.True(t, ok, "%s must implement kem.EncapsulationSeedSizer", name)
			d, ok := s.(kem.DeterministicEncapsulator)
			require.True(t, ok, "%s must implement kem.DeterministicEncapsulator", name)
			require.Equal(t, s.SeedSize(), sizer.EncapsulationSeedSize())

			pk, sk, err := s.GenerateKeyPair()
			require.NoError(t, err)
			seed := make([]byte, sizer.EncapsulationSeedSize())
			_, err = rand.Reader.Read(seed)
			require.NoError(t, err)

			var ct, ss []byte
			require.NotPanics(t, func() {
				ct, ss, err = d.EncapsulateDeterministically(pk, seed)
			})
			require.NoError(t, err)
			ssDec, err := s.Decapsulate(sk, ct)
			require.NoError(t, err)
			require.Equal(t, ss, ssDec)

			for _, bad := range [][]byte{nil, seed[1:], append(append([]byte{}, seed...), 0)} {
				require.NotPanics(t, func() {
					_, _, err = d.EncapsulateDeterministically(pk, bad)
				})
				require.ErrorIs(t, err, kem.ErrSeedSize)
			}
		})
	}
}
