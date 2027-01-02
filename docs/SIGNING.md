# Cryptographic Evidence Signing & Verification

`ctxproof` (v2.1.0+) separates **integrity** (did bytes change?) from **authenticity**
(did a trusted holder of an Ed25519 private key sign this exact verification
artifact?). SHA-256 digests alone only prove internal consistency and state binding;
optional Ed25519 signatures let CI runners, release maintainers, or trusted
operators attest to produced evidence.

## Design guarantees

- **Zero mandatory dependencies:** Core `ctxproof` runs offline with zero
  third-party packages. Unsigned evidence manifests create and verify without any
  crypto library installed.
- **No custom cryptography:** All Ed25519 key generation, signing, and verification
  delegate strictly to PyCA `cryptography` via the optional extra:

  ```bash
  pip install 'ctxproof[signing]'
  ```

- **Fail-closed verification:** If a manifest contains signatures and
  `--require-signature` is enabled—or even if signatures are present during
  `evidence verify`—while `cryptography` is not installed, `ctxproof` marks
  authenticity `unverifiable_no_crypto`, status `unverifiable`, and exits `2`.
- **Private keys outside source control:** `evidence keygen`, `evidence sign`, and
  `evidence create --sign-key` refuse private key paths inside the inspected git
  repository working tree (`SigningError`, exit `2`). Never commit `.pem` private
  keys or log secrets.
- **Domain separation & canonical serialization:** Ed25519 signs the byte prefix
  `ctxproof-evidence-signature-v1\0` followed by compact sorted-key UTF-8 JSON of the
  manifest (excluding `"signatures"`). Adding detached or embedded signatures does
  not invalidate `digest` or `reproducible_digest`.

---

## Status distinctions

`ctxproof evidence verify` reports orthogonal status fields rather than collapsing
everything into a single boolean:

| Field | Values | Meaning |
|---|---|---|
| `integrity_ok` | `true` / `false` | Canonical SHA-256 digest matches manifest content and `reproducible_digest` |
| `authenticity` | `unsigned`, `valid_trusted`, `valid_untrusted`, `invalid_signature`, `revoked_signer`, `unverifiable_no_crypto` | Outcome of Ed25519 cryptographic and trust-store evaluation |
| `signature_valid` | `true`, `false`, `null` | Whether cryptographic verification succeeded mathematically |
| `signer_trusted` | `true`, `false`, `null` | Whether the signing key is present, unexpired, non-revoked in an explicit trust store or `--public-key` |
| `freshness` | `current`, `stale`, `replay_mismatch`, `inconclusive` | Whether repository HEAD, tree, worktree, submodules, contract, identity, and nonce match |
| `completeness` | `complete`, `partial` | Whether resource budgets permitted full coverage during scan |

**Important:** A valid signature from a trusted key proves *who* produced the
manifest for that state—it does **not** override `status = "stale"`, `verdict = "failed"`,
or make an unverified claim true.

---

## Key generation and signing lifecycle

### 1. Generate an Ed25519 keypair outside the repository

```bash
ctxproof evidence keygen --private ~/.config/ctxproof/ci.priv.pem --public ~/.config/ctxproof/ci.pub.pem
```

Private keys are created with `0o600` permissions (on POSIX systems supporting
mode bits) in PKCS8 PEM format. The 16-hex-character `key_id` is derived from
the SHA-256 digest of the SPKI DER public key.

### 2. Sign while creating evidence (embedded or detached)

```bash
# Embedded signature in .ctxproof/evidence.json
ctxproof evidence create --contract .ctxproof-contract.toml --run-checks \
  --nonce ci-run-42 \
  --sign-key ~/.config/ctxproof/ci.priv.pem \
  --signer "release-ci"

# Or detached sidecar signature (.ctxproof/evidence.json.sig.json)
ctxproof evidence create --contract .ctxproof-contract.toml --run-checks \
  --nonce ci-run-42 \
  --sign-key ~/.config/ctxproof/ci.priv.pem \
  --signer "release-ci" \
  --detached-sig
```

Detached signatures are automatically excluded from `worktree_digest` so signing an
already-written manifest never makes repository state stale.

### 3. Sign an existing schema 2 manifest

```bash
ctxproof evidence sign .ctxproof/evidence.json --key ~/.config/ctxproof/ci.priv.pem --signer "maintainer" --detached
```

Legacy schema 1 manifests cannot carry signatures; upgrade to schema 2 manifests
(the default since v2.1.0).

---

## Trust stores, rotation, and revocation

For teams and CI gates, use an explicit JSON trust store (`schema = 1`):

```json
{
  "schema": 1,
  "trusted_keys": [
    {
      "key_id": "a1b2c3d4e5f60708",
      "signer": "ci-builder-2027",
      "public_key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n",
      "not_after": "2028-01-01",
      "predecessor_key_id": "0011223344556677"
    }
  ],
  "revoked_keys": [
    {
      "key_id": "0011223344556677",
      "reason": "rotated out Q1 2027"
    }
  ]
}
```

Verify with strict authenticity and anti-replay checks:

```bash
ctxproof evidence verify \
  --trust-store /etc/ctxproof/trust-store.json \
  --require-signature \
  --expect-nonce ci-run-42
```

- Revoked keys immediately fail verification with `authenticity = "revoked_signer"`.
- Expired keys (`today > not_after`) fail verification with `authenticity = "invalid_signature"`.
- Verification can also pin a single SPKI public key directly via `--public-key PATH`.
