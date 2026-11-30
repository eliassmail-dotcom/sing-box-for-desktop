# Run locally on owner-controlled Windows. Never run this in CI.
param([Parameter(Mandatory=$true)][string]$BackupDirectory)
$ErrorActionPreference='Stop'
$repo='eliassmail-dotcom/sing-box-for-desktop'
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw 'GitHub CLI is required' }
gh auth status
if ($LASTEXITCODE) { throw 'Authenticate gh with permission to manage repository secrets' }
$existing = gh secret list --repo $repo --json name | ConvertFrom-Json
if ($LASTEXITCODE) { throw 'Cannot inspect repository secrets' }
if (@($existing | Where-Object { $_.name -in @('XV_SIGN_PFX_B64','XV_SIGN_PFX_PASSWORD') }).Count -gt 0) { throw 'Signing secrets already exist: do not rotate automatically' }
New-Item -ItemType Directory -Path $BackupDirectory -Force | Out-Null
$pfx = Join-Path $BackupDirectory 'xv-windows-signing.pfx'
$cer = Join-Path $BackupDirectory 'xv-windows-signing.cer'
if ((Test-Path $pfx) -or (Test-Path $cer)) { throw 'Backup already exists: do not overwrite' }
$password = Read-Host 'Enter a strong unique PFX backup passphrase (save in password manager)' -AsSecureString
$cert=New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=xv' -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy Exportable -KeyAlgorithm RSA -KeyLength 3072 -HashAlgorithm SHA256 -NotAfter (Get-Date).AddYears(3)
$eku = @($cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' } | ForEach-Object {
  $typed = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]::new($_, $_.Critical)
  $typed.EnhancedKeyUsages | ForEach-Object { $_.Value }
})
if (-not $cert.HasPrivateKey -or $eku -notcontains '1.3.6.1.5.5.7.3.3') { throw 'Generated certificate is not a valid private code-signing identity' }
Export-PfxCertificate -Cert $cert -FilePath $pfx -Password $password | Out-Null
Export-Certificate -Cert $cert -FilePath $cer | Out-Null
$plain=[System.Net.NetworkCredential]::new('', $password).Password
try {
  [Convert]::ToBase64String([IO.File]::ReadAllBytes($pfx)) | gh secret set XV_SIGN_PFX_B64 --repo $repo
  if ($LASTEXITCODE) { throw 'PFX secret upload failed' }
  $plain | gh secret set XV_SIGN_PFX_PASSWORD --repo $repo
  if ($LASTEXITCODE) { throw 'Password secret upload failed; complete setup using the same backup, do not rotate' }
} finally {
  $plain=$null
}
Write-Output "Persistent xv public thumbprint: $($cert.Thumbprint)"
Write-Output "Keep backup PFX offline; never commit or upload it as a workflow artifact."
