# xv Windows GUI B80 — signed review candidate

- Desktop branch: `windows/ios-icon-b79`
- Core tag: `v1.14.6-lx.40-b80-windows`
- Core source commit: `132a742bcb1c6f7e489ced94d97e7a31433346d3`
- Desktop version: `1.14.6`
- iOS icon source: Apple repository commit `f9dc23e5edbc526038743ca6e2b5a6ab1dd6177e`
- Build output: `xv-gui-b80-windows-x64-SIGNED-review-only`

## Signing prerequisite

The workflow requires the same persistent xv code-signing identity for the GUI executable, B80 daemon, native Windows module and NSIS installer. It deliberately does not create an ephemeral certificate or fall back to unsigned packaging.

The repository secrets `XV_SIGN_PFX_B64` and `XV_SIGN_PFX_PASSWORD` are currently absent. Create the certificate and configure both secrets on an owner-controlled Windows machine:

```powershell
gh auth refresh -h github.com -s repo
pwsh -NoProfile -File .\scripts\create-xv-signing.ps1 -BackupDirectory "$env:USERPROFILE\Documents\xv-signing-backup"
```

The script creates a three-year self-signed RSA-3072 code-signing certificate, keeps an encrypted PFX backup and uploads the PFX plus its password as repository Actions secrets. Keep the PFX and backup passphrase offline. Do not paste either into chat or commit them.

This is a persistent self-signed publisher identity, not a publicly CA-issued certificate. It provides a consistent Authenticode signature; Windows SmartScreen reputation is separate. The owner should independently inspect the included public `.cer`, thumbprint, manifest and checksums before deciding whether to trust/install the publisher certificate on the target machine.

## Acceptance gates

- Workflow verifies the exact B80 Git tag resolves to the pinned source commit before building.
- Packaged daemon must report `1.14.6-lx.40-b80-windows`.
- Canonical daemon hash is recorded before Authenticode signing; the signed daemon must differ from the unsigned staged source while retaining the same core version.
- GUI, daemon, native module and installer must all have a valid Authenticode signature from the same persistent xv thumbprint.
- iOS-derived icon resources are generated from the pinned Apple source and compared byte-for-byte after packaging.
- ASAR integrity and Electron fuses are verified.
- Artifact is review-only. It is not deployed or installed automatically. Owner independently checks icon, B80 daemon, signature and SHA-256 manifest; installation remains subject to a separate GO.
- CI signature verification does not replace an on-machine service-startup, migration, rollback and GUI/daemon handshake test.
