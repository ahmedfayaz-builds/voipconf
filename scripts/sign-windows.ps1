<#
.SYNOPSIS
  Signs VoIPconf's Windows executable on your own PC with a certificate you hold
  (for example a Certum certificate through SimplySign Desktop, or a USB token),
  adds an RFC 3161 timestamp, then verifies the result.

.DESCRIPTION
  Use this when the SignPath route in the release workflow isn't available.
  The certificate's private key never leaves its store, token or cloud HSM:
  signtool asks Windows for it by thumbprint, and any PIN prompt comes from
  the certificate provider's own software.

  Typical flow for an existing release:
    gh release download v0.3.0 -R ahmedfayaz-builds/voipconf -p "*.exe" -D dist
    ./scripts/sign-windows.ps1 -Thumbprint <cert thumbprint> -Files dist/*.exe
    gh release upload v0.3.0 -R ahmedfayaz-builds/voipconf dist/*.exe --clobber

  The download link on ahmedfayaz.com/apps/voipconf points at
  releases/latest/download/..., so replacing the release asset is all the
  site needs.

.PARAMETER Thumbprint
  SHA-1 thumbprint of the code signing certificate in your CurrentUser\My
  store. List candidates with:
    Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Format-List Subject, Thumbprint, NotAfter

.PARAMETER TimestampUrl
  RFC 3161 timestamp server. Defaults to Certum's; DigiCert's
  (http://timestamp.digicert.com) also works for any certificate.
#>
param(
  [Parameter(Mandatory = $true)] [string] $Thumbprint,
  [Parameter(Mandatory = $true)] [string[]] $Files,
  [string] $TimestampUrl = 'http://time.certum.pl',
  [string] $Description = 'VoIPconf',
  [string] $DescriptionUrl = 'https://ahmedfayaz.com/apps/voipconf'
)

$ErrorActionPreference = 'Stop'

function Find-SignTool {
  $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
  if ($cmd) { return $cmd.Source }
  $kits = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
  $found = Get-ChildItem $kits -Recurse -Filter signtool.exe -ErrorAction SilentlyContinue |
    Where-Object { $_.FullName -match '\\x64\\' } |
    Sort-Object FullName -Descending | Select-Object -First 1
  if ($found) { return $found.FullName }
  throw 'signtool.exe not found. Install the Windows SDK "Signing Tools for Desktop Apps" component.'
}

$cert = Get-ChildItem Cert:\CurrentUser\My | Where-Object { $_.Thumbprint -eq $Thumbprint.ToUpper() }
if (-not $cert) { throw "No certificate with thumbprint $Thumbprint in CurrentUser\My. Is SimplySign Desktop connected or the token plugged in?" }
Write-Host "Signing as: $($cert.Subject) (valid until $($cert.NotAfter))"

$signtool = Find-SignTool
$paths = $Files | ForEach-Object { Resolve-Path $_ } | ForEach-Object { $_.Path }

foreach ($p in $paths) {
  & $signtool sign /sha1 $cert.Thumbprint /fd sha256 /tr $TimestampUrl /td sha256 /d $Description /du $DescriptionUrl $p
  if ($LASTEXITCODE -ne 0) { throw "signtool failed on $p" }
  & $signtool verify /pa /tw $p
  if ($LASTEXITCODE -ne 0) { throw "Signature check failed on $p" }
}

& (Join-Path $PSScriptRoot 'verify-windows-signature.ps1') -Files $paths -RequireTrusted
