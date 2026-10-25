// SPDX-License-Identifier: AGPL-3.0-or-later
package kdf

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

// TestArgon2id_BrowserVectors derives every vector the browser produced
// (crate test/fixtures/argon2id-kat.json, copied to testdata) and requires
// the same 32 bytes: the daemon must open a slot the browser sealed.
func TestArgon2id_BrowserVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/browser-argon2id-kat.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Vectors []struct {
			Secret, Salt, Kek string
			M, T, P           int
		} `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) < 3 {
		t.Fatalf("got %d vectors, want ≥ 3", len(f.Vectors))
	}
	for _, v := range f.Vectors {
		salt, _ := hex.DecodeString(v.Salt)
		got, err := Params{Algo: AlgoArgon2id, M: v.M, T: v.T, P: v.P}.Derive([]byte(v.Secret), salt)
		if err != nil {
			t.Fatalf("m=%d t=%d p=%d: %v", v.M, v.T, v.P, err)
		}
		if hex.EncodeToString(got) != v.Kek {
			t.Errorf("m=%d t=%d p=%d: got %x, want %s", v.M, v.T, v.P, got, v.Kek)
		}
	}
}

// The zero Params is the PBKDF2-600k derivation every older slot uses.
func TestParams_ZeroIsPBKDF2(t *testing.T) {
	salt := bytes.Repeat([]byte{7}, SaltLen)
	got, err := Params{}.Derive([]byte("pass"), salt)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, DeriveMasterKey("pass", salt)) {
		t.Error("Params{}.Derive != DeriveMasterKey")
	}
	if (Params{}).Normalized() != (Params{Algo: AlgoPBKDF2, Iter: Iterations}).Normalized() {
		t.Error("zero Params does not normalise to PBKDF2-600k")
	}
}

func TestParams_Refuses(t *testing.T) {
	for name, p := range map[string]Params{
		"unknown algo":   {Algo: "scrypt"},
		"weak pbkdf2":    {Iter: 1000},
		"m below floor":  {Algo: AlgoArgon2id, M: 4096, T: 2, P: 1},
		"m above cap":    {Algo: AlgoArgon2id, M: 4 << 20, T: 2, P: 1},
		"zero passes":    {Algo: AlgoArgon2id, M: 19456, T: 0, P: 1},
		"too many lanes": {Algo: AlgoArgon2id, M: 19456, T: 2, P: 16},
	} {
		if _, err := p.Derive([]byte("x"), make([]byte, SaltLen)); err == nil {
			t.Errorf("%s: Derive accepted %+v", name, p)
		}
	}
}
