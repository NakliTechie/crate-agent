// SPDX-License-Identifier: AGPL-3.0-or-later
// Package kdf wraps PBKDF2-SHA256 (and, for passphrase slots written by
// crate ≥ 1.3, Argon2id — see Params) with the parameters
// crate-pairing-protocol-v1.0.md §"Phase 3" step 7 mandates:
//   600,000 iterations, 32-byte output (matching the browser's
//   Web Crypto derivation so daemon + browser produce the same master
//   key — once the salt is shared).
//
// M2 uses a locally-generated salt (the M3 reconciliation work will
// switch to fetching the canonical salt from the bucket's .crate/crate.json
// via the Hub proxy, per plan/pending.md).

package kdf

import (
	"crypto/sha256"
	"fmt"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/pbkdf2"
)

// Iterations is the spec-mandated PBKDF2 iteration count.
const Iterations = 600_000

// KeyLen is the master-key length in bytes (32 = 256 bits = matches
// AES-256 / XChaCha20-Poly1305 key sizes).
const KeyLen = 32

// SaltLen is the salt length the daemon generates at pair time. The
// browser uses 16 bytes per crate-browser-handoff-v1.0.md §"Encryption
// details"; matching here so the M3 reconciliation drop-in is trivial.
const SaltLen = 16

// DeriveMasterKey runs PBKDF2-SHA256(passphrase, salt, 600k, 32) and
// returns the derived key. Both inputs are zeroed by the caller after
// the returned key is used.
//
// Used by the v1.0 schema path where master key = PBKDF2(passphrase, salt)
// directly. v1.1 separates KEK derivation from the content/master key —
// see DeriveKEK / DerivePassphraseKEK below.
func DeriveMasterKey(passphrase string, salt []byte) []byte {
	return pbkdf2.Key([]byte(passphrase), salt, Iterations, KeyLen, sha256.New)
}

// DeriveKEK runs PBKDF2-SHA256 over arbitrary input bytes and returns 32
// raw bytes. `secret` is the caller's choice of UTF-8(passphrase) or raw
// entropy (e.g. BIP-39 mnemonic-to-entropy output).
//
// `iter` is taken explicitly (not a constant) so the caller can honour
// the iteration count stored in .crate/crate.json's wrap slot — future
// wraps may use a higher count, and v1.1 readers should not silently
// downgrade.
func DeriveKEK(secret, salt []byte, iter int) []byte {
	return pbkdf2.Key(secret, salt, iter, KeyLen, sha256.New)
}

// DerivePassphraseKEK is a convenience wrapper around DeriveKEK for the
// passphrase-KEK case — UTF-8-encodes the passphrase + delegates. Bytes-
// for-bytes equivalent to DeriveMasterKey(passphrase, salt) when iter ==
// Iterations.
func DerivePassphraseKEK(passphrase string, salt []byte, iter int) []byte {
	return DeriveKEK([]byte(passphrase), salt, iter)
}

// --- Argon2id (passphrase slots written by crate ≥ 1.3) -------------------
//
// The browser seals a new passphrase_wrap under Argon2id v1.3 with the
// parameters stored in the slot ({"kdf":"Argon2id","m":KiB,"t":passes,
// "p":lanes}), 32-byte output, no secret or associated data — which is
// exactly argon2.IDKey. The bounds match lib/crypto.js ARGON2ID_LIMITS:
// below the floor is too weak to accept, above it a tampered crate.json
// could make the daemon allocate gigabytes.

const (
	AlgoPBKDF2   = "PBKDF2-SHA256"
	AlgoArgon2id = "Argon2id"

	Argon2idMinM = 8192   // KiB
	Argon2idMaxM = 262144 // KiB (256 MiB)
	Argon2idMinT = 1
	Argon2idMaxT = 10
	Argon2idMinP = 1
	Argon2idMaxP = 4

	pbkdf2MinIter = 100_000
)

// Params names the KDF a key was derived with. The zero value is
// PBKDF2-SHA256 at Iterations — what v1.0 vaults and pre-Argon2id slots use.
type Params struct {
	Algo string // "" means AlgoPBKDF2
	Iter int    // PBKDF2 only; 0 means Iterations
	M    int    // Argon2id memory in KiB
	T    int    // Argon2id passes
	P    int    // Argon2id lanes
}

// Normalized fills the PBKDF2 defaults so two Params that derive the same
// key compare equal.
func (p Params) Normalized() Params {
	if p.Algo == "" {
		p.Algo = AlgoPBKDF2
	}
	if p.Algo == AlgoPBKDF2 {
		if p.Iter == 0 {
			p.Iter = Iterations
		}
		p.M, p.T, p.P = 0, 0, 0
	} else {
		p.Iter = 0
	}
	return p
}

// Validate refuses unknown algorithms and parameters outside the bounds.
func (p Params) Validate() error {
	p = p.Normalized()
	switch p.Algo {
	case AlgoPBKDF2:
		if p.Iter < pbkdf2MinIter {
			return fmt.Errorf("iter %d too low (minimum %d)", p.Iter, pbkdf2MinIter)
		}
	case AlgoArgon2id:
		if p.M < Argon2idMinM || p.M > Argon2idMaxM {
			return fmt.Errorf("argon2id m=%d outside %d..%d KiB", p.M, Argon2idMinM, Argon2idMaxM)
		}
		if p.T < Argon2idMinT || p.T > Argon2idMaxT {
			return fmt.Errorf("argon2id t=%d outside %d..%d", p.T, Argon2idMinT, Argon2idMaxT)
		}
		if p.P < Argon2idMinP || p.P > Argon2idMaxP {
			return fmt.Errorf("argon2id p=%d outside %d..%d", p.P, Argon2idMinP, Argon2idMaxP)
		}
	default:
		return fmt.Errorf("kdf %q not supported (expected %s or %s)", p.Algo, AlgoPBKDF2, AlgoArgon2id)
	}
	return nil
}

// Derive returns the 32-byte key for secret + salt under these parameters.
func (p Params) Derive(secret, salt []byte) ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	p = p.Normalized()
	if p.Algo == AlgoArgon2id {
		return argon2.IDKey(secret, salt, uint32(p.T), uint32(p.M), uint8(p.P), KeyLen), nil
	}
	return DeriveKEK(secret, salt, p.Iter), nil
}
