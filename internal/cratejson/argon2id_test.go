// SPDX-License-Identifier: AGPL-3.0-or-later
package cratejson

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"testing"

	sdkcrypto "github.com/NakliTechie/private-mesh/fabric-sdk-go/crypto"

	"github.com/NakliTechie/crate-agent/internal/config"
	"github.com/NakliTechie/crate-agent/internal/httpc"
	"github.com/NakliTechie/crate-agent/internal/kdf"
)

// browserArgon2idFixture is a crate.json the browser's vault.sealVault
// wrote with an Argon2id passphrase slot (crate test/gen-argon2id-fixture.mjs).
func browserArgon2idFixture(t *testing.T) (pass string, contentKey, crateJSON []byte) {
	t.Helper()
	raw, err := os.ReadFile("testdata/browser-argon2id-crate.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Passphrase string `json:"passphrase"`
		ContentKey string `json:"content_key"`
		CrateJSON  string `json:"crate_json"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	ck, err := base64.StdEncoding.DecodeString(f.ContentKey)
	if err != nil {
		t.Fatal(err)
	}
	return f.Passphrase, ck, []byte(f.CrateJSON)
}

// A daemon paired with PBKDF2 (what `pair` writes) meets a folder whose
// passphrase slot the browser sealed under Argon2id. Reconcile must unwrap
// the content key, re-seal the capability, and record the KDF in the
// config — and the next boot, deriving from the config alone, must open
// that capability. Without the recorded KDF the second start fails.
func TestReconcile_V11_BrowserArgon2idSlot(t *testing.T) {
	pass, contentKey, body := browserArgon2idFixture(t)
	dir := t.TempDir()

	localSalt := bytes.Repeat([]byte{0xAA}, 16)
	localKEK := kdf.DeriveMasterKey(pass, localSalt)
	capability := []byte("CAPABILITY")
	cfgPath, cfg := seedCfg(t, dir, localKEK, localSalt, capability)

	h := newFakeHub(t, "bk_test")
	h.body = body
	in := ReconcileInput{
		CfgPath: cfgPath, Cfg: cfg, Passphrase: pass,
		CurrentMasterKey: localKEK, CapabilityBytes: capability,
		Hub: httpc.New(h.ts.URL), Capability: "x",
	}
	res := Reconcile(context.Background(), in)
	if res.Action != ActionReconciled {
		t.Fatalf("Action = %v, want ActionReconciled", res.Action)
	}
	if !bytes.Equal(res.NewPayloadMasterKey, contentKey) {
		t.Fatal("content key from the Argon2id slot != the key the browser sealed")
	}

	// Boot path: reload the config from disk and derive as cmd/start does.
	reloaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	want := kdf.Params{Algo: kdf.AlgoArgon2id, M: 19456, T: 2, P: 1}
	if got := reloaded.Crate.KDFParams(); got != want {
		t.Fatalf("config KDF = %+v, want %+v", got, want)
	}
	salt, _ := base64.StdEncoding.DecodeString(reloaded.Crate.Salt)
	bootKEK, err := reloaded.Crate.KDFParams().Derive([]byte(pass), salt)
	if err != nil {
		t.Fatal(err)
	}
	nonce, _ := base64.StdEncoding.DecodeString(reloaded.Crate.CapabilityNonce)
	sealed, _ := base64.StdEncoding.DecodeString(reloaded.Crate.PairingToken)
	plain, err := sdkcrypto.Open(bootKEK, nonce, sealed, nil)
	if err != nil {
		t.Fatalf("second boot cannot open the capability: %v", err)
	}
	if !bytes.Equal(plain, capability) {
		t.Error("re-sealed capability != original")
	}

	// A second reconcile with salt and KDF already canonical leaves the
	// sealed capability alone.
	in.Cfg, in.CurrentMasterKey = reloaded, bootKEK
	before := reloaded.Crate.PairingToken
	if res := Reconcile(context.Background(), in); res.Action != ActionReconciled {
		t.Fatalf("second reconcile Action = %v", res.Action)
	}
	if reloaded.Crate.PairingToken != before {
		t.Error("second reconcile re-sealed a capability that was already canonical")
	}
}

// Fetch refuses an Argon2id slot whose parameters fall outside the bounds,
// so a tampered crate.json can neither weaken the slot nor exhaust memory.
func TestFetch_V11_Argon2idOutOfBounds(t *testing.T) {
	_, _, body := browserArgon2idFixture(t)
	for name, patch := range map[string]map[string]any{
		"m too small": {"m": 1024},
		"m too large": {"m": 1 << 22},
		"t zero":      {"t": 0},
		"p too many":  {"p": 9},
		"unknown kdf": {"kdf": "scrypt"},
	} {
		var doc map[string]any
		_ = json.Unmarshal(body, &doc)
		pw := doc["passphrase_wrap"].(map[string]any)
		for k, v := range patch {
			pw[k] = v
		}
		b, _ := json.Marshal(doc)
		h := newFakeHub(t, "bk_test")
		h.body = b
		if _, err := Fetch(context.Background(), httpc.New(h.ts.URL), "bk_test", "x"); err == nil {
			t.Errorf("%s: Fetch accepted %v", name, patch)
		}
	}
}
