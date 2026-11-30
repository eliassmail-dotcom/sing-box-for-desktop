# xv Windows GUI B79 — signed review candidate

Core SHA 1e583ac00113f6c0c8dec66ac3564e5ab9aac6e5; desktop 1.14.6; icon from B78 Apple SHA f9dc23e5edbc526038743ca6e2b5a6ab1dd6177e.

## Signing
The workflow accepts a persistent self-signed code-signing PFX through repository secrets XV_SIGN_PFX_B64 and XV_SIGN_PFX_PASSWORD. If neither is set it creates a disposable 30-day review-only identity. A partially configured pair fails closed. Both executables, native module and installer must have the same valid Authenticode signer. The private key is never uploaded or committed. Only public .cer and thumbprint are included. Temporary runner trust is removed with the private material after the run. Do not add CI review certificates to production trust stores.

Create the persistent xv identity on an owner-controlled Windows machine with scripts/create-xv-signing.ps1, keeping the PFX and passphrase offline. Use GitHub CLI with repository secret permissions. Do not print or paste credentials into chat. Re-run the workflow after secrets are configured and verify signing_mode=persistent. Future builds must reuse the same certificate until a reviewed rotation.

## Acceptance
No source changes to Authenticode checks. CI compares the packed daemon to the canonical unsigned daemon before signing, then validates Authenticode, version and ASAR/fuses. Self-signed publisher may still produce SmartScreen warnings. Signature validation inside a trusted CI runner is not evidence of service startup on the owner's machine. GLM must verify canonical service/worker/GUI handshake, installer migration, rollback and all profiles without disabling security verification. Keep existing B79 service intact until explicit GO.
