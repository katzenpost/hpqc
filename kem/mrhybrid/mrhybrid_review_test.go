// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

// Regression tests for the findings of the #138 review. Each one checks a
// property the reviewed code lacked; README.md says how each is met.

package mrhybrid

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"go/parser"
	"go/token"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/katzenpost/chacha20poly1305"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/chacha20"
	xchacha20poly1305 "golang.org/x/crypto/chacha20poly1305"

	"github.com/katzenpost/hpqc/hash"
	"github.com/katzenpost/hpqc/kem"
	"github.com/katzenpost/hpqc/kem/schemes"
)

// countingKEM wraps a KEM, counting its decapsulations, and optionally
// failing or panicking in them. It keeps the wrapped KEM's name, so the
// wrapped KEM's keys are accepted.
type countingKEM struct {
	kem.Scheme
	decaps int
	fail   bool
	panics bool
}

func (c *countingKEM) Decapsulate(sk kem.PrivateKey, ct []byte) ([]byte, error) {
	c.decaps++
	if c.panics {
		panic("a bug in the KEM")
	}
	if c.fail {
		return nil, kem.ErrCipherText
	}
	return c.Scheme.Decapsulate(sk, ct)
}

func publicKeyBytes(t *testing.T, pk kem.PublicKey) []byte {
	b, err := pk.MarshalBinary()
	require.NoError(t, err)
	return b
}

// openMessageKey is what any recipient can do: open its own DEK and learn
// the message key.
func openMessageKey(t *testing.T, s *Scheme, sk kem.PrivateKey, ct *Ciphertext, i int) []byte {
	ss, err := s.kem.Decapsulate(sk, ct.KEMCiphertexts[i])
	require.NoError(t, err)
	dekKey, _ := s.recipientKeys(ss, ct.KEMCiphertexts[i], publicKeyBytes(t, sk.Public()))
	msgKey, ok := openOnce(dekKey, s.dekAD(ct.Envelope), ct.DEKCiphertexts[i])
	require.Equal(t, 1, ok)
	return msgKey
}

// sealEnvelope seals payload under msgKey exactly as Encapsulate does.
func sealEnvelope(s *Scheme, msgKey, payload []byte) []byte {
	envelopeKey, commitment := s.messageKeys(msgKey)
	return append(commitment, sealOnce(envelopeKey, s.envelopeAD(), payload)...)
}

// Finding 1: recipient A opens its DEK, seals a new envelope under the
// message key, and hands B its own KEM ciphertext and DEK with the new
// envelope. B must reject it: B's DEK is bound to the envelope it was made
// with.
func TestReview1RecipientCannotRewriteEnvelope(t *testing.T) {
	forEachKEM(t, func(t *testing.T, s *Scheme) {
		pks, sks := keys(t, s, 2)
		_, ct, err := s.Encapsulate(pks, []byte("the sender's payload"))
		require.NoError(t, err)

		msgKey := openMessageKey(t, s, sks[0], ct, 0)
		forged := sealEnvelope(s, msgKey, []byte("A's forged payload"))
		toB := &Ciphertext{
			KEMCiphertexts: [][]byte{ct.KEMCiphertexts[1]},
			DEKCiphertexts: [][]byte{ct.DEKCiphertexts[1]},
			Envelope:       forged,
		}
		_, _, err = s.Decapsulate(sks[1], toB)
		require.Equal(t, ErrDecryptFailed, err)

		// The forged envelope is otherwise sound: it opens under the
		// message key, which B's DEK still yields over the original
		// envelope. Only the binding stops it.
		envelopeKey, _ := s.messageKeys(msgKey)
		_, ok := openOnce(envelopeKey, s.envelopeAD(), forged[CommitmentSize:])
		require.Equal(t, 1, ok)
		require.Equal(t, msgKey, openMessageKey(t, s, sks[1], ct, 1))
	})
}

// Finding 1: the recipient's keys are derived from the shared secret, the
// KEM ciphertext, the public key and a label, not from the shared secret
// alone.
func TestReview1KeysBindCiphertextAndPublicKey(t *testing.T) {
	s := NewScheme(schemes.ByName("MLKEM768-X25519"))
	ss := bytes.Repeat([]byte{1}, 32)
	ct := bytes.Repeat([]byte{2}, s.KEM().CiphertextSize())
	pk := bytes.Repeat([]byte{3}, s.KEM().PublicKeySize())
	dek, reply := s.recipientKeys(ss, ct, pk)

	flip := func(b []byte) []byte {
		b = bytes.Clone(b)
		b[len(b)-1] ^= 1
		return b
	}
	for name, keys := range map[string][2][]byte{
		"ciphertext": func() [2][]byte { d, r := s.recipientKeys(ss, flip(ct), pk); return [2][]byte{d, r} }(),
		"public key": func() [2][]byte { d, r := s.recipientKeys(ss, ct, flip(pk)); return [2][]byte{d, r} }(),
		"secret":     func() [2][]byte { d, r := s.recipientKeys(flip(ss), ct, pk); return [2][]byte{d, r} }(),
		"kem name": func() [2][]byte {
			d, r := NewScheme(schemes.ByName("MLKEM768")).recipientKeys(ss, ct, pk)
			return [2][]byte{d, r}
		}(),
	} {
		require.NotEqual(t, dek, keys[0], name)
		require.NotEqual(t, reply, keys[1], name)
	}
	old := hash.Sum256(ss)
	require.NotEqual(t, old[:], dek)
	require.NotEqual(t, old[:], reply)
}

// Finding 2: the DEK key, the reply secret, each direction's reply key, the
// envelope key and the commitment are all distinct.
func TestReview2KeysAreSeparate(t *testing.T) {
	s := NewScheme(schemes.ByName("X25519"))
	dek, reply := s.recipientKeys(bytes.Repeat([]byte{1}, 32), make([]byte, 32), make([]byte, 32))
	salt := make([]byte, ReplySaltSize)
	envelopeKey, commitment := s.messageKeys(bytes.Repeat([]byte{1}, 32))
	all := [][]byte{dek, reply, s.replyKey(reply, labelSenderToRecipient, salt), s.replyKey(reply, labelRecipientToSender, salt), envelopeKey, commitment}
	for i := range all {
		for j := range i {
			require.NotEqual(t, all[i], all[j], "%d and %d", i, j)
		}
	}
	require.NotEqual(t, s.replyKey(reply, labelSenderToRecipient, salt),
		s.replyKey(reply, labelSenderToRecipient, bytes.Repeat([]byte{1}, ReplySaltSize)))
}

// Finding 2: a DEK does not open as a reply, in either direction, nor under
// the derived key directly.
func TestReview2DEKIsNotAReply(t *testing.T) {
	forEachKEM(t, func(t *testing.T, s *Scheme) {
		pks, _ := keys(t, s, 2)
		derived, ct, err := s.Encapsulate(pks, []byte("payload"))
		require.NoError(t, err)
		for i, dek := range ct.DEKCiphertexts {
			for _, from := range []Role{Sender, Recipient} {
				_, err := s.OpenReply(derived[i], from, dek, nil)
				require.Equal(t, ErrDecryptFailed, err)
			}
			for _, ad := range [][]byte{nil, s.dekAD(ct.Envelope)} {
				_, ok := openOnce(derived[i], ad, dek)
				require.Equal(t, 0, ok)
			}
		}
	})
}

// Finding 2: a reply does not open as a message in the other direction, so
// it cannot be reflected back to the party that sealed it.
func TestReview2RepliesDoNotReflect(t *testing.T) {
	forEachKEM(t, func(t *testing.T, s *Scheme) {
		pks, sks := keys(t, s, 1)
		derived, ct, err := s.Encapsulate(pks, []byte("payload"))
		require.NoError(t, err)
		k, _, err := s.Decapsulate(sks[0], ct)
		require.NoError(t, err)

		fromRecipient, err := s.SealReply(k, Recipient, []byte("reply"), nil)
		require.NoError(t, err)
		_, err = s.OpenReply(k, Sender, fromRecipient, nil)
		require.Equal(t, ErrDecryptFailed, err)
		_, err = s.OpenReply(derived[0], Recipient, fromRecipient, nil)
		require.NoError(t, err)

		fromSender, err := s.SealReply(derived[0], Sender, []byte("message"), nil)
		require.NoError(t, err)
		_, err = s.OpenReply(derived[0], Recipient, fromSender, nil)
		require.Equal(t, ErrDecryptFailed, err)
		_, err = s.OpenReply(k, Sender, fromSender, nil)
		require.NoError(t, err)
	})
}

// Finding 2: mrhybrid is stateless and does not detect a replayed reply;
// the caller does, by binding a sequence number or message identifier into
// ad. A reply opens only under the ad it was sealed with.
func TestReview2ReplayIsTheCallersJob(t *testing.T) {
	s := NewScheme(schemes.ByName("X25519"))
	key := bytes.Repeat([]byte{7}, KeySize)
	reply, err := s.SealReply(key, Recipient, []byte("reply"), []byte("seq=1"))
	require.NoError(t, err)

	for range 2 {
		got, err := s.OpenReply(key, Recipient, reply, []byte("seq=1"))
		require.NoError(t, err)
		require.Equal(t, []byte("reply"), got)
	}
	for _, ad := range [][]byte{nil, []byte("seq=2"), []byte("seq=10")} {
		_, err := s.OpenReply(key, Recipient, reply, ad)
		require.Equal(t, ErrDecryptFailed, err)
	}
}

// poly1305Key returns the r and s halves of the Poly1305 one-time key of
// ChaCha20-Poly1305 (RFC 8439, section 2.6), r clamped.
func poly1305Key(t *testing.T, key, nonce []byte) (r, s *big.Int) {
	c, err := chacha20.NewUnauthenticatedCipher(key, nonce)
	require.NoError(t, err)
	var otk [32]byte
	c.XORKeyStream(otk[:], otk[:])
	clamp := new(big.Int).SetBytes([]byte{0x0f, 0xff, 0xff, 0xfc, 0x0f, 0xff, 0xff, 0xfc, 0x0f, 0xff, 0xff, 0xfc, 0x0f, 0xff, 0xff, 0xff})
	return new(big.Int).And(leInt(otk[:16]), clamp), leInt(otk[16:])
}

func leInt(b []byte) *big.Int {
	be := bytes.Clone(b)
	for i, j := 0, len(be)-1; i < j; i, j = i+1, j-1 {
		be[i], be[j] = be[j], be[i]
	}
	return new(big.Int).SetBytes(be)
}

func leBytes(x *big.Int, n int) []byte {
	be := x.FillBytes(make([]byte, n))
	for i, j := 0, n-1; i < j; i, j = i+1, j-1 {
		be[i], be[j] = be[j], be[i]
	}
	return be
}

// twoKeyCiphertext returns a ChaCha20-Poly1305 ciphertext of two blocks
// whose tag is valid under both keys, with the zero nonce and associated
// data ad. Poly1305 is linear in each message block, so one free block can
// be solved for to make the two tags equal.
func twoKeyCiphertext(t *testing.T, keyA, keyB, ad []byte) []byte {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 130), big.NewInt(5))
	two128 := new(big.Int).Lsh(big.NewInt(1), 128)
	rA, sA := poly1305Key(t, keyA, zeroNonce[:])
	rB, sB := poly1305Key(t, keyB, zeroNonce[:])

	// The MAC input is ad, padded, then the ciphertext blocks c1 and x,
	// then the lengths. acc = sum n_j r^(M-j+1) mod p, with x's block
	// second to last, so x enters as (x + 2^128) r^2.
	padded := append(bytes.Clone(ad), make([]byte, (16-len(ad)%16)%16)...)
	lengths := binary.LittleEndian.AppendUint64(binary.LittleEndian.AppendUint64(nil, uint64(len(ad))), 32)
	polyval := func(r *big.Int, blocks [][]byte) *big.Int {
		acc := new(big.Int)
		for _, b := range blocks {
			acc.Add(acc, new(big.Int).Add(leInt(b), two128))
			acc.Mul(acc, r).Mod(acc, p)
		}
		return acc
	}
	for range 1000 {
		c1 := make([]byte, 16)
		_, err := rand.Read(c1)
		require.NoError(t, err)
		var blocks [][]byte
		for i := 0; i < len(padded); i += 16 {
			blocks = append(blocks, padded[i:i+16])
		}
		zero := make([]byte, 16)
		withZero := append(append(blocks, c1, zero), lengths)
		// The accumulator with x = 0, and x's coefficient r^2.
		baseA, baseB := polyval(rA, withZero), polyval(rB, withZero)
		cA, cB := new(big.Int).Exp(rA, big.NewInt(2), p), new(big.Int).Exp(rB, big.NewInt(2), p)
		inv := new(big.Int).ModInverse(new(big.Int).Sub(cA, cB), p)
		if inv == nil {
			continue
		}
		// Find x with accA + sA = accB + sB + k 2^128, k small.
		for k := int64(-6); k <= 6; k++ {
			delta := new(big.Int).Sub(sB, sA)
			delta.Add(delta, new(big.Int).Mul(big.NewInt(k), two128))
			x := new(big.Int).Sub(delta, new(big.Int).Sub(baseA, baseB))
			x.Mul(x, inv).Mod(x, p)
			if x.Cmp(two128) >= 0 {
				continue
			}
			accA := new(big.Int).Add(baseA, new(big.Int).Mul(x, cA))
			accA.Mod(accA, p)
			accB := new(big.Int).Add(baseB, new(big.Int).Mul(x, cB))
			accB.Mod(accB, p)
			tagA := new(big.Int).Add(accA, sA)
			tagA.Mod(tagA, two128)
			tagB := new(big.Int).Add(accB, sB)
			tagB.Mod(tagB, two128)
			if tagA.Cmp(tagB) != 0 {
				continue
			}
			return append(append(c1, leBytes(x, 16)...), leBytes(tagA, 16)...)
		}
	}
	t.Fatal("no two-key ciphertext found")
	return nil
}

// Finding 3: ChaCha20-Poly1305, like AES-GCM-SIV, is not key-committing: a
// sender can build one envelope body that opens under two message keys, to
// two payloads. The commitment at the start of the envelope binds every
// recipient to one message key, so at most one of the two opens.
func TestReview3OneEnvelopeOnePayload(t *testing.T) {
	s := NewScheme(schemes.ByName("X25519"))
	pks, sks := keys(t, s, 2)
	msgKeyA, msgKeyB := bytes.Repeat([]byte{0xa}, KeySize), bytes.Repeat([]byte{0xb}, KeySize)
	envKeyA, commitA := s.messageKeys(msgKeyA)
	envKeyB, commitB := s.messageKeys(msgKeyB)
	body := twoKeyCiphertext(t, envKeyA, envKeyB, s.envelopeAD())

	// Without the commitment, A and B would read different payloads.
	payloadA, ok := openOnce(envKeyA, s.envelopeAD(), body)
	require.Equal(t, 1, ok)
	payloadB, ok := openOnce(envKeyB, s.envelopeAD(), body)
	require.Equal(t, 1, ok)
	require.NotEqual(t, payloadA, payloadB)

	for _, commitment := range [][]byte{commitA, commitB} {
		envelope := append(bytes.Clone(commitment), body...)
		ct := &Ciphertext{Envelope: envelope}
		for i, msgKey := range [][]byte{msgKeyA, msgKeyB} {
			kemCt, ss, err := s.kem.Encapsulate(pks[i])
			require.NoError(t, err)
			dekKey, _ := s.recipientKeys(ss, kemCt, publicKeyBytes(t, pks[i]))
			ct.KEMCiphertexts = append(ct.KEMCiphertexts, kemCt)
			ct.DEKCiphertexts = append(ct.DEKCiphertexts, sealOnce(dekKey, s.dekAD(envelope), msgKey))
		}
		opened := map[int][]byte{}
		for i := range 2 {
			_, payload, err := s.DecapsulateIndex(sks[i], ct, i)
			if err == nil {
				opened[i] = payload
			} else {
				require.Equal(t, ErrDecryptFailed, err)
			}
		}
		require.Len(t, opened, 1)
		if bytes.Equal(commitment, commitA) {
			require.Equal(t, payloadA, opened[0])
		} else {
			require.Equal(t, payloadB, opened[1])
		}
	}
}

// Finding 4: a non-recipient handed 64 copies of one pair pays one KEM
// decapsulation through Decapsulate's one-pair form and DecapsulateIndex,
// none when the ciphertext has more pairs than the trial limit, and one
// per pair only when it opts in with TrialDecapsulate.
func TestReview4DecapsulationCostIsBounded(t *testing.T) {
	ck := &countingKEM{Scheme: schemes.ByName("X25519")}
	s := NewScheme(ck)
	pks, _ := keys(t, s, 1)
	_, outsider := keys(t, s, 1)
	_, ct, err := s.Encapsulate(pks, []byte("payload"))
	require.NoError(t, err)
	many := &Ciphertext{Envelope: ct.Envelope}
	for range MaxRecipients {
		many.KEMCiphertexts = append(many.KEMCiphertexts, ct.KEMCiphertexts[0])
		many.DEKCiphertexts = append(many.DEKCiphertexts, ct.DEKCiphertexts[0])
	}

	for name, c := range map[string]struct {
		open   func() error
		err    error
		decaps int
	}{
		"Decapsulate":         {func() error { _, _, err := s.Decapsulate(outsider[0], many); return err }, ErrTrialLimit, 0},
		"DecapsulateIndex":    {func() error { _, _, err := s.DecapsulateIndex(outsider[0], many, 17); return err }, ErrDecryptFailed, 1},
		"TrialDecapsulate 4":  {func() error { _, _, err := s.TrialDecapsulate(outsider[0], many, 4); return err }, ErrTrialLimit, 0},
		"TrialDecapsulate 64": {func() error { _, _, err := s.TrialDecapsulate(outsider[0], many, MaxRecipients); return err }, ErrDecryptFailed, MaxRecipients},
	} {
		ck.decaps = 0
		require.Equal(t, c.err, c.open(), name)
		require.Equal(t, c.decaps, ck.decaps, name)
	}
}

// Finding 5: every ciphertext that does not open fails with the same
// error, whether the key is not a recipient's, a part was changed, or the
// KEM's decapsulation failed.
func TestReview5OneErrorForEveryFailure(t *testing.T) {
	ck := &countingKEM{Scheme: schemes.ByName("MLKEM768-X25519")}
	s := NewScheme(ck)
	pks, sks := keys(t, s, 2)
	_, outsider := keys(t, s, 1)
	_, ct, err := s.Encapsulate(pks, []byte("payload"))
	require.NoError(t, err)

	changed := func(f func(c *Ciphertext)) *Ciphertext {
		c, err := CiphertextFromBytes(s, ct.Marshal())
		require.NoError(t, err)
		f(c)
		return c
	}
	forged := ct.ForRecipient(1)
	forged.Envelope = sealEnvelope(s, openMessageKey(t, s, sks[0], ct, 0), []byte("forged"))

	// A sender can make a DEK and commitment that check out over an
	// envelope body that does not open: the last step's failure.
	msgKey := bytes.Repeat([]byte{9}, KeySize)
	_, commitment := s.messageKeys(msgKey)
	badBody := &Ciphertext{Envelope: append(commitment, make([]byte, TagSize+8)...)}
	kemCt, ss, err := s.kem.Encapsulate(pks[0])
	require.NoError(t, err)
	dekKey, _ := s.recipientKeys(ss, kemCt, publicKeyBytes(t, pks[0]))
	badBody.KEMCiphertexts = [][]byte{kemCt}
	badBody.DEKCiphertexts = [][]byte{sealOnce(dekKey, s.dekAD(badBody.Envelope), msgKey)}

	cases := map[string]func() error{
		"non-recipient, one pair": func() error { _, _, err := s.Decapsulate(outsider[0], ct.ForRecipient(0)); return err },
		"non-recipient, by index": func() error { _, _, err := s.DecapsulateIndex(outsider[0], ct, 1); return err },
		"non-recipient, by trial": func() error { _, _, err := s.TrialDecapsulate(outsider[0], ct, 2); return err },
		"other recipient's pair":  func() error { _, _, err := s.DecapsulateIndex(sks[0], ct, 1); return err },
		"envelope changed": func() error {
			_, _, err := s.DecapsulateIndex(sks[0], changed(func(c *Ciphertext) { c.Envelope[CommitmentSize] ^= 1 }), 0)
			return err
		},
		"commitment changed": func() error {
			_, _, err := s.DecapsulateIndex(sks[0], changed(func(c *Ciphertext) { c.Envelope[0] ^= 1 }), 0)
			return err
		},
		"dek changed": func() error {
			_, _, err := s.DecapsulateIndex(sks[0], changed(func(c *Ciphertext) { c.DEKCiphertexts[0][3] ^= 1 }), 0)
			return err
		},
		"kem ciphertext changed": func() error {
			_, _, err := s.DecapsulateIndex(sks[0], changed(func(c *Ciphertext) { c.KEMCiphertexts[0][3] ^= 1 }), 0)
			return err
		},
		"envelope forged by a recipient": func() error { _, _, err := s.Decapsulate(sks[1], forged); return err },
		"envelope body does not open":    func() error { _, _, err := s.Decapsulate(sks[0], badBody); return err },
		"kem decapsulation error": func() error {
			ck.fail = true
			defer func() { ck.fail = false }()
			_, _, err := s.Decapsulate(sks[0], ct.ForRecipient(0))
			return err
		},
		"kem decapsulation error, by trial": func() error {
			ck.fail = true
			defer func() { ck.fail = false }()
			_, _, err := s.TrialDecapsulate(sks[0], ct, 2)
			return err
		},
	}
	for name, open := range cases {
		require.Equal(t, ErrDecryptFailed, open(), name)
	}
}

// countAEADs counts the AEAD instances mrhybrid creates.
func countAEADs(t *testing.T) *int {
	n := new(int)
	orig := newAEAD
	newAEAD = func(key []byte) (*chacha20poly1305.ChaCha20Poly1305, error) {
		*n++
		return orig(key)
	}
	t.Cleanup(func() { newAEAD = orig })
	return n
}

// Finding 5: TrialDecapsulate runs every pair to the end, so it does the
// same work whichever pair is the recipient's: one KEM decapsulation, one
// key derivation, one DEK open and one commitment check per pair.
func TestReview5TrialLoopHasConstantShape(t *testing.T) {
	ck := &countingKEM{Scheme: schemes.ByName("X25519")}
	s := NewScheme(ck)
	const n = 8
	pks, sks := keys(t, s, n)
	_, ct, err := s.Encapsulate(pks, []byte("payload"))
	require.NoError(t, err)
	aeads := countAEADs(t)

	work := func(sk kem.PrivateKey) [2]int {
		ck.decaps, *aeads = 0, 0
		_, _, err := s.TrialDecapsulate(sk, ct, n)
		require.NoError(t, err)
		return [2]int{ck.decaps, *aeads}
	}
	first := work(sks[0])
	require.Equal(t, [2]int{n, n + 1}, first)
	for i := 1; i < n; i++ {
		require.Equal(t, first, work(sks[i]), "position %d", i)
	}
}

// Finding 5: a panic in the KEM is a bug in the KEM, and propagates rather
// than turning into "not a recipient".
func TestReview5KEMPanicPropagates(t *testing.T) {
	ck := &countingKEM{Scheme: schemes.ByName("X25519")}
	s := NewScheme(ck)
	pks, sks := keys(t, s, 1)
	_, ct, err := s.Encapsulate(pks, []byte("payload"))
	require.NoError(t, err)
	ck.panics = true
	require.PanicsWithValue(t, "a bug in the KEM", func() { _, _, _ = s.Decapsulate(sks[0], ct) })
	require.PanicsWithValue(t, "a bug in the KEM", func() { _, _, _ = s.TrialDecapsulate(sks[0], ct, 1) })
}

// encodeNonCanonical encodes c as CBOR with its keys in the given order,
// and byte string heads at least minHead bytes long.
func encodeNonCanonical(c *Ciphertext, order []string, wideHeads bool) []byte {
	head := func(major byte, n int) []byte {
		if wideHeads || n > 0xffff {
			return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
		}
		switch {
		case n < 24:
			return []byte{major<<5 | byte(n)}
		case n < 256:
			return []byte{major<<5 | 24, byte(n)}
		default:
			return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
		}
	}
	bstr := func(b []byte) []byte { return append(head(2, len(b)), b...) }
	list := func(l [][]byte) []byte {
		out := head(4, len(l))
		for _, b := range l {
			out = append(out, bstr(b)...)
		}
		return out
	}
	values := map[string][]byte{
		"Envelope":       bstr(c.Envelope),
		"DEKCiphertexts": list(c.DEKCiphertexts),
		"KEMCiphertexts": list(c.KEMCiphertexts),
	}
	out := []byte{0xa3}
	for _, k := range order {
		out = append(out, append([]byte{0x60 | byte(len(k))}, k...)...)
		out = append(out, values[k]...)
	}
	return out
}

// Finding 5: a ciphertext has exactly one accepted encoding, the canonical
// one.
func TestReview5NonCanonicalCBORRejected(t *testing.T) {
	s := NewScheme(schemes.ByName("X25519"))
	pks, _ := keys(t, s, 2)
	_, ct, err := s.Encapsulate(pks, []byte("payload"))
	require.NoError(t, err)

	canonical := []string{"Envelope", "DEKCiphertexts", "KEMCiphertexts"}
	require.Equal(t, ct.Marshal(), encodeNonCanonical(ct, canonical, false))
	_, err = CiphertextFromBytes(s, encodeNonCanonical(ct, canonical, false))
	require.NoError(t, err)

	for name, b := range map[string][]byte{
		"field order":        encodeNonCanonical(ct, []string{"KEMCiphertexts", "DEKCiphertexts", "Envelope"}, false),
		"long heads":         encodeNonCanonical(ct, canonical, true),
		"long heads, order":  encodeNonCanonical(ct, []string{"DEKCiphertexts", "Envelope", "KEMCiphertexts"}, true),
		"long map head":      append([]byte{0xb8, 0x03}, ct.Marshal()[1:]...),
		"long key head":      bytes.Replace(ct.Marshal(), []byte("\x68Envelope"), []byte("\x78\x08Envelope"), 1),
		"long array head":    bytes.Replace(ct.Marshal(), []byte("\x6eDEKCiphertexts\x82"), []byte("\x6eDEKCiphertexts\x98\x02"), 1),
		"canonical + suffix": append(ct.Marshal(), 0xf6),
	} {
		require.NotEqual(t, ct.Marshal(), b, name)
		_, err := CiphertextFromBytes(s, b)
		require.ErrorIs(t, err, ErrMalformedCiphertext, name)
	}
}

// Finding 5: the package no longer uses agl/gcmsiv, whose POLYVAL branches
// on the hash key and which keeps its key. Its AEAD is RFC 8439
// ChaCha20-Poly1305, checked here against golang.org/x/crypto byte for
// byte.
func TestReview5AEADIsChaCha20Poly1305(t *testing.T) {
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		parsed, err := parser.ParseFile(token.NewFileSet(), f, nil, parser.ImportsOnly)
		require.NoError(t, err)
		for _, imp := range parsed.Imports {
			path, err := strconv.Unquote(imp.Path.Value)
			require.NoError(t, err)
			require.NotEqual(t, "github.com/agl/gcmsiv", path, f)
		}
	}

	for _, n := range []int{0, 1, 15, 16, 17, 32, 100} {
		key, ad, pt := make([]byte, KeySize), make([]byte, n/2), make([]byte, n)
		for _, b := range [][]byte{key, ad, pt} {
			_, err := rand.Read(b)
			require.NoError(t, err)
		}
		ref, err := xchacha20poly1305.New(key)
		require.NoError(t, err)
		want := ref.Seal(nil, zeroNonce[:], pt, ad)
		require.Equal(t, want, sealOnce(key, ad, pt))
		got, ok := openOnce(key, ad, want)
		require.Equal(t, 1, ok)
		require.True(t, bytes.Equal(pt, got))
	}
}

// Finding 5: every AEAD instance mrhybrid creates has its key wiped before
// it is dropped. A wiped instance seals like one keyed with zeros.
func TestReview5AEADKeysAreWiped(t *testing.T) {
	var made []*chacha20poly1305.ChaCha20Poly1305
	orig := newAEAD
	newAEAD = func(key []byte) (*chacha20poly1305.ChaCha20Poly1305, error) {
		a, err := orig(key)
		made = append(made, a)
		return a, err
	}
	t.Cleanup(func() { newAEAD = orig })

	s := NewScheme(schemes.ByName("X25519"))
	pks, sks := keys(t, s, 3)
	derived, ct, err := s.Encapsulate(pks, []byte("payload"))
	require.NoError(t, err)
	_, _, err = s.TrialDecapsulate(sks[2], ct, 3)
	require.NoError(t, err)
	reply, err := s.SealReply(derived[0], Sender, []byte("reply"), nil)
	require.NoError(t, err)
	_, err = s.OpenReply(derived[0], Sender, reply, nil)
	require.NoError(t, err)

	zero, err := orig(make([]byte, KeySize))
	require.NoError(t, err)
	want := zero.Seal(nil, zeroNonce[:], []byte("probe"), nil)
	require.Len(t, made, 4+4+1+1)
	for i, a := range made {
		require.Equal(t, want, a.Seal(nil, zeroNonce[:], []byte("probe"), nil), "instance %d", i)
	}
}

// fixedReader returns its bytes and then fails.
func fixedReader(b []byte) *bytes.Reader { return bytes.NewReader(b) }

// Finding 5: with its randomness supplied, encapsulation and reply sealing
// are deterministic, which is what lets the vector generator be.
func TestReview5EntropyIsDeterministic(t *testing.T) {
	s := NewScheme(schemes.ByName("MLKEM768-X25519"))
	pks, sks := keys(t, s, 3)
	seedSize, err := kem.EncapsulationSeedSize(s.KEM())
	require.NoError(t, err)
	entropy := bytes.Repeat([]byte{0x42}, KeySize+3*seedSize)

	d1, ct1, err := s.EncapsulateWithEntropy(pks, []byte("payload"), fixedReader(entropy))
	require.NoError(t, err)
	d2, ct2, err := s.EncapsulateWithEntropy(pks, []byte("payload"), fixedReader(entropy))
	require.NoError(t, err)
	require.Equal(t, d1, d2)
	require.Equal(t, ct1.Marshal(), ct2.Marshal())
	for i := range sks {
		k, payload, err := s.DecapsulateIndex(sks[i], ct1, i)
		require.NoError(t, err)
		require.Equal(t, d1[i], k)
		require.Equal(t, []byte("payload"), payload)
	}

	_, _, err = s.EncapsulateWithEntropy(pks, []byte("payload"), fixedReader(entropy[:len(entropy)-1]))
	require.Error(t, err)
	_, _, err = NewScheme(schemes.ByName("XWING")).EncapsulateWithEntropy(nil, nil, fixedReader(entropy))
	require.ErrorIs(t, err, ErrNoRecipients)
	xw := NewScheme(schemes.ByName("XWING"))
	xpks, _ := keys(t, xw, 1)
	_, _, err = xw.EncapsulateWithEntropy(xpks, nil, fixedReader(entropy))
	require.ErrorIs(t, err, kem.ErrNoDeterministicEncapsulation)

	salt := bytes.Repeat([]byte{0x24}, ReplySaltSize)
	r1, err := s.SealReplyWithEntropy(d1[0], Recipient, []byte("reply"), nil, fixedReader(salt))
	require.NoError(t, err)
	r2, err := s.SealReplyWithEntropy(d1[0], Recipient, []byte("reply"), nil, fixedReader(salt))
	require.NoError(t, err)
	require.Equal(t, r1, r2)
	require.Equal(t, salt, r1[:ReplySaltSize])
}

// Finding 6: the hpqc vectors are read through a symlink to the one copy
// under testvectors/, not a duplicate.
func TestReview6VectorsAreASymlink(t *testing.T) {
	path := filepath.Join("testdata", "multirecipient_hybrid.json")
	fi, err := os.Lstat(path)
	require.NoError(t, err)
	require.NotZero(t, fi.Mode()&os.ModeSymlink, "%s must be a symlink", path)
	target, err := os.Readlink(path)
	require.NoError(t, err)
	require.Equal(t, filepath.Join("..", "..", "..", "testvectors", "kem", "multirecipient_hybrid.json"), target)
}
