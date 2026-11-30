# Changelog

All notable changes to crate-agent. Format loosely follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versioning follows [SemVer](https://semver.org/spec/v2.0.0.html).

## [1.4.4] — 2026-11-30

### Security

- Dependencies upgraded to their latest versions. golang.org/x/crypto moves from 0.51.0 to 0.59.0, which fixes 17 advisories, among them GO-2026-6354 and GO-2026-6355; crate-agent's code never called the affected functions. The Argon2id passphrase-slot tests pass on the new version. modernc.org/sqlite moves from 1.50.1 to 1.63.0. `govulncheck` reports no vulnerabilities. No source change.

## [1.4.3] — 2026-11-29

### Security

- Built with Go 1.27.4, which fixes GO-2026-6859 (a net/http crash). `go.mod` and both workflows now use Go 1.27.4. No source change.

## [1.4.2] — 2026-11-29

### Changed

- macOS binaries are signed with a Developer ID and notarized by Apple. They are built on the maintainer's Mac by `scripts/release-macos.sh`; the Linux binaries are still built by the release workflow.

### Added — Argon2id passphrase slots (pairs with crate 1.3)

- `.crate/crate.json` passphrase slots may now name `"kdf": "Argon2id"` with `m` (KiB), `t` and `p`; the daemon derives them with `golang.org/x/crypto/argon2.IDKey`. PBKDF2 slots work as before. Parameters outside m 8 192–262 144 KiB, t 1–10, p 1–4 are refused, so a tampered `crate.json` can neither weaken a slot nor exhaust memory. Known answers shared with the browser: `internal/kdf/testdata/browser-argon2id-kat.json`; a browser-sealed folder: `internal/cratejson/testdata/browser-argon2id-crate.json`.
- The config records the KDF the capability is sealed under (`kdf`, `kdf_iter`, `kdf_m`, `kdf_t`, `kdf_p` in `[crate]`; empty = PBKDF2-600k, so existing configs are unchanged). Reconciliation re-seals the capability when the folder's salt **or** KDF changes, and `start` derives with the recorded KDF. This also fixes a latent fault: a PBKDF2 slot with a count other than 600 000 re-sealed the capability under that count, and the next `start` derived with 600 000 and failed.

## [1.4.1] — 2026-10-22

### Security

- Rebuilt with Go 1.27.3 after the eMudhra CA compromise. Go 1.27.3 blocks the eight compromised intermediates in its own verifier; the workflows pinned Go 1.22 with `check-latest`, and `go.mod` now requires 1.27.3. No source change.

## [1.4.0] — 2026-09-12

### Added — compressed objects (Crate 1.2)

- Objects the browser deflated before sealing (`compression: "deflate-raw"`, `stored_size` in the manifest) are inflated on pull; the daemon deflates its own uploads by the same rule (not already-compressed types, ≥ 256 bytes, ≥ 10 % saved), so both surfaces write the same format. `payload.SealFile` / `OpenFile`; cross-surface fixtures in both directions (`testdata/*-compressed.json`). A pre-1.4 daemon fails closed on a compressed object.

### Added — re-keyed folders keep syncing

- The manifest rollback anchor records the folder's **re-key generation** (`manifest_anchor.generation`, schema v4, migrated on open). When the browser re-keys a folder (Crate ≥ 1.2, Backup → Re-key folder) the whole chain is re-signed under the new content key, which this daemon used to refuse as a fork; it now accepts the re-signed chain when its `rekey` generation is higher than the anchor's, and re-anchors. The pre-re-key chain (lower generation) is refused, as is any same-generation divergence. On its next start the daemon unwraps the new content key from `passphrase_wrap` as it always has — no re-pair; a daemon running *during* the re-key needs a restart.

## [1.3.1] — 2026-09-10

### Fixed

- **The puller no longer mirrors vault entries the daemon itself ignores.**
  A `.crate/state.db-wal` leaked into a vault by a pre-1.3 daemon was pulled
  back down into `<local>/.crate/` — the directory holding this daemon's own
  live SQLite files. Vault paths matching the built-in ignore list
  (`.crate/`, `*.tmp.*`) are now skipped with a warning.
- The skip added in 1.3.0 for unchanged bytes logged as `uploaded`; it now
  logs `skipped: bytes unchanged since last sync`.

## [1.3.0] — 2026-09-10

### Added — carrier transport (`transport_type = "carrier"`)

- `crate-agent pair --carrier https://<worker>` pairs with a
  [crate-carrier](https://github.com/NakliTechie/crate-carrier) Worker instead
  of redeeming a hub token: the first stdin/prompt line is the Worker's
  `CARRIER_SECRET`, verified with a signed HEAD before anything is written.
  The secret is stored where the hub capability goes — encrypted under the
  passphrase-derived key in `pairing_token` — and never expires (rotate
  `CARRIER_SECRET` on the Worker to revoke).
- `internal/httpc`: the same client signs `x-crate-{ts,nonce,sig}` over
  `METHOD\npath\nsorted-query\nts\nnonce` and routes objects to `/o/<key>`
  when built with `NewCarrier`/`NewFor`. Puller, syncer, reconcile and doctor
  are unchanged. The signature is tested against a vector produced by the
  browser's `lib/bucket.js`.
- Walked end to end against a Deploy-button-provisioned Worker: browser
  upload → daemon mirror (SHA-256 match, ~5 s) → daemon write → browser read
  (appeared via the sync poll, no refresh).

**Doctrine note:** with a carrier the daemon holds the carrier secret. That
is ciphertext-only access to the bucket, not an R2 API token; the README's
"never holds your bucket credentials" wording is updated to say so.

### Fixed — the daemon synced its own state DB into the vault

`.crate/` and `*.tmp.*` are now built-in ignore patterns. The default state
DB path is `<local>/.crate/state.db`, inside the watched folder, so a fresh
pair uploaded `.crate/state.db-wal` as a vault file; the puller's atomic
temp files were queued the same way. Seen on the carrier walk.

### Fixed — pulled files were re-uploaded once (echo)

After the puller landed a file, the watcher saw the rename and the syncer
re-encrypted and re-uploaded identical bytes — one redundant version per
pulled file. `executePut` now compares the file's SHA-256 with what
`manifest_cache` recorded as last synced for that path and skips the
upload when they match, refreshing the cached mtime so the puller's
conflict check stays quiet. A real edit (different bytes) still uploads.

## [1.2.0] — 2026-09-10

### Added — chunked object framing (v2), matching crate browser `b9c5f87`

- `payload.SealObject` / `payload.OpenObject`: files are sealed as
  independent 8 MiB AES-256-GCM chunks, per-chunk AAD
  `uuid:base64(IV_0):index:total`. Binding `IV_0` (the manifest-signed
  `content_iv`) closes the cross-version splice per-chunk framing would
  otherwise open; index and total close reorder and truncation; body
  length is checked against the signed `size` before any decryption.
- Manifest `create`/`update` events accept an optional `chunk_size`
  (`manifest.WithChunkSize`); it is the v1/v2 discriminator, lives inside
  the HMAC-signed event, and is per-version — an update without it
  reverts the entry to v1. v1 events are emitted byte-identically.
- The syncer writes v2. The puller reads both; v1 objects written by
  older browsers or daemons remain readable.
- Cross-surface test: `internal/payload/testdata/browser-v2.json` is an
  object sealed by the browser's `lib/crypto.js`; the daemon must open
  it. Regenerate with `node test/gen-cross-surface-fixture.mjs` in the
  crate repo.

### Fixed — puller now enforces the content_iv rollback anchor

`OpenObject` refuses an object whose leading IV differs from the
manifest-signed `content_iv`. Previously the puller decrypted whatever
body the bucket returned for a UUID, so a bucket-only attacker could
replay an older object and have it mirrored to `~/crate/` as stale
plaintext. The browser closed this in its 2026-05 audit (H1); the daemon
had not.

**Compatibility:** this release is required to sync any file written by
crate browser `b9c5f87` or later. Older daemons fail closed on v2 objects
(auth error, not silent).

## [1.1.0] — 2026-07-27

### Added — v1.1 dual-wrap vault support

- Read and validate the browser's v1.1 `.crate/crate.json` schema, including
  strict `passphrase_wrap` and optional `recovery_wrap` validation.
- Derive a passphrase KEK separately from the random content key, then unwrap
  that content key for payload encryption and manifest signing.
- Reconcile both v1.0 and v1.1 vaults without changing the established v1.0
  path. Existing vaults continue to sync unchanged.
- Re-encrypt the local transport capability when the browser rotates the
  passphrase-wrap salt while keeping the vault's content key stable.
- Cover v1.1 schema parsing, validation, reconciliation, key wrapping,
  wrong-passphrase rejection, and tamper rejection with new tests.

This release is the daemon prerequisite for browser-created v1.1 recovery
vaults. Older crate-agent releases cannot sync those vaults.

### Fixed

- Cap exponential upload backoff before multiplying `time.Duration`, avoiding
  platform-dependent overflow after very large retry counts.

## [1.0.1] — 2026-05-21

### Security — second round (manifest rollback + full scope-subset)

The two architecturally-deferred findings from the 2026-05 audit have now landed in a single follow-up release. Both required real new code, not one-line patches; they're broken out from the v1.0.0 "quick fixes" so the changelog reflects the work.

- **H1 — manifest rollback / truncation detection** ([`<pending>`](https://github.com/NakliTechie/crate-agent/commit/HEAD)). A bucket-only attacker can serve an older valid encrypted manifest — AES-GCM and the prev_sig chain both pass on the prefix, so the daemon previously accepted it silently. Fix: per-bucket `{count, lastSig}` anchor persisted in `state.db` (new migration v3: `manifest_anchor` table). On every puller tick after the AES-GCM + chain verification, the loaded manifest is validated against the anchor — **truncation** (loaded count < anchor count) and **fork** (chain diverges at the anchor point) both fail closed and skip the apply. First-load is TOFU + `slog.Info` log; subsequent loads enforce monotonic growth. 4 puller tests + 2 state tests cover TOFU, accept-extension, reject-truncation, reject-fork.

- **H3 (full) — capability scope-subset validation** ([`<pending>`](https://github.com/NakliTechie/crate-agent/commit/HEAD)). `validateRefreshedCapability` previously only checked the expiry bounds (`now < expires ≤ now + 2×TotalTTL`). Now it imports `fabric-sdk-go/grant.Parse` to decode both the current and refreshed macaroon and enforce: issued_by_principal unchanged, primitive unchanged (`sync`), namespace unchanged (`bucket_id`), operations ⊆ current. Narrowed scope (e.g. drop `write`, keep `read`) is accepted; widening is rejected. 6 new tests in `internal/refresh/refresh_test.go` cover each rejection case + narrowing acceptance.

### Security — patches from the 2026-05 audit (from v1.0.0; recap)

OpenAI Codex (gpt-5.5) reviewed the daemon's encryption, sync, capability-handling, and lifecycle paths under a defined threat model. Four High + one Medium + two Low findings; quick fixes landed:

- **H2 — Path traversal in the puller** ([`73a37d7`](https://github.com/NakliTechie/crate-agent/commit/73a37d7)). The puller joined manifest paths directly to `LocalPath` after only stripping one leading slash. A malicious transport feeding `path: "../../.ssh/authorized_keys"` could escape `~/crate/` and write arbitrary files. New `safeLocalJoin` helper canonicalises + rejects `..`, `.`, absolute paths, and any path escaping root via `filepath.Rel`. Covers `reconcileOne` (folder + file) and `handleRemoteDelete`. 17 unit tests for the attack vectors.
- **H3 — Capability refresh expiry bound** ([`3e20892`](https://github.com/NakliTechie/crate-agent/commit/3e20892)). `doRefresh` was accepting whatever expiry the transport returned. A malicious transport could return "valid for 100 years" and persist an effectively unrevokable credential. New `validateRefreshedCapability` requires the new expiry to be in the future AND ≤ `now + 2*TotalTTL`. Closes the unrevokable-credential attack.
- **H4 — Syncer race with puller** ([`3e20892`](https://github.com/NakliTechie/crate-agent/commit/3e20892)). `executePut` snapshotted `existing` under the manifest mutex, released it for encrypt+upload, then appended an update/create using the stale snapshot. If the puller replaced the manifest in between, the syncer could append for a UUID no longer present or clobber a remote update. Fix: re-check current manifest state under the mutex immediately before append; if the (path → UUID) basis changed, abort + return for re-queue.
- **M1 — CapabilityRef data race** ([`3e20892`](https://github.com/NakliTechie/crate-agent/commit/3e20892)). Refresh wrote, puller + syncer read, no synchronisation. Plain Go data race. New `CapabilityMu *sync.RWMutex` shared across all three Configs, matching the existing `ManifestMu` pattern.
- **L1 — Non-constant-time HMAC compare in `manifest.Verify`** ([`3e20892`](https://github.com/NakliTechie/crate-agent/commit/3e20892)). Replaced `want != sigB64` with `subtle.ConstantTimeCompare`. Small timing-side-channel closed.
- **L2 — Pidfile O_EXCL atomic create** ([`3e20892`](https://github.com/NakliTechie/crate-agent/commit/3e20892)). Old code: read-then-write-then-rename. Two simultaneous starts could both pass stale-detection and run concurrently. New code: `os.OpenFile(O_CREATE|O_EXCL)` with stale-detection retry-once. Only first writer wins; loser observes `ErrAlreadyRunning`.

Full report: [`docs/security-review-2026-05-codex.md`](docs/security-review-2026-05-codex.md).

### Previously deferred — now landed in v1.0.1

H1 (manifest rollback) and the full H3 (scope-subset validation) were both deferred from v1.0.0 with the rationale that they needed real new code (persistent state for H1, macaroon-decoder import for H3). Both landed in v1.0.1 above. No outstanding audit items.

## [1.0.0] — 2026-05-21

First binary release. See [README](README.md) + the corresponding GitHub Release for the full set.
