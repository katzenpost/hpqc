//go:build !thinclient

// SPDX-FileCopyrightText: © 2026 David Stainton
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// The multi-recipient hybrid vectors take every random input from a fixed
// label, so the generator writes the committed file byte for byte, on
// every run.
func TestMultiRecipientHybridVectorsReproducible(t *testing.T) {
	encode := func() []byte {
		b, err := json.MarshalIndent(genMultiRecipientHybrid(), "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		return append(b, '\n')
	}
	first := encode()
	if !bytes.Equal(first, encode()) {
		t.Fatal("two runs of genMultiRecipientHybrid differ")
	}
	committed, err := os.ReadFile(filepath.Join("..", "..", "kem", "multirecipient_hybrid.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(first, committed) {
		t.Fatal("kem/multirecipient_hybrid.json differs from what the generator writes; run go run ./testvectors/cmd/generate")
	}
}
