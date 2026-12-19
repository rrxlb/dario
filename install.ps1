# Installer for dario (claude-rust native Rust build) on Windows.
#
# Usage:
#   .\install.ps1 -Local .\target\release\claude.exe -NoAliasClaude
#
# Parameters (or env vars):
#   -Dir <path>         Install directory (default: $env:LOCALAPPDATA\dario\bin; env: DARIO_INSTALL_DIR)
#   -AliasClaude        Also launch dario when running 'claude' without prompting (env: DARIO_ALIAS_CLAUDE=1)
#   -NoAliasClaude      Install 'dario' only; skip the 'claude' prompt (env: DARIO_ALIAS_CLAUDE=0)
#   -Local <path>       Install a trusted local .exe (required unless uninstalling)
#   -NoPathUpdate       Leave the user and process PATH unchanged
#   -Uninstall          Remove dario and restore any backed-up claude.exe

[CmdletBinding()]
param(
  [string]$Dir = $(if ($env:DARIO_INSTALL_DIR) { $env:DARIO_INSTALL_DIR } else { Join-Path $env:LOCALAPPDATA "dario\bin" }),
  [switch]$AliasClaude,
  [switch]$NoAliasClaude,
  [ValidateNotNullOrEmpty()]
  [string]$Local,
  [switch]$NoPathUpdate,
  [switch]$Uninstall
)

$ErrorActionPreference = "Stop"

$BinName = "dario.exe"
$AliasName = "claude.exe"
$BackupName = "claude.claude-code.bak.exe"
$Dir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Dir)
$Dest = Join-Path $Dir $BinName
$AliasDest = Join-Path $Dir $AliasName
$BackupDest = Join-Path $Dir $BackupName
$MarkerPath = Join-Path $Dir ".claude-managed-by-dario"

if ($Uninstall) {
  if (Test-Path -LiteralPath $Dest) {
    Remove-Item -Force -LiteralPath $Dest
    Write-Host "Removed $Dest"
  } else {
    Write-Host "$Dest is not installed."
  }
  if (Test-Path -LiteralPath $MarkerPath) {
    if (Test-Path -LiteralPath $AliasDest) { Remove-Item -Force -LiteralPath $AliasDest }
    Remove-Item -Force -LiteralPath $MarkerPath
    Write-Host "Removed $AliasDest"
    if (Test-Path -LiteralPath $BackupDest) {
      Move-Item -Force -LiteralPath $BackupDest -Destination $AliasDest
      Write-Host "Restored original claude.exe from $BackupDest"
    }
  }
  return
}

if (-not $Local) { throw "Remote installation is disabled. Build from source and use -Local <binary>." }
$Source = Get-Item -LiteralPath $Local -ErrorAction Stop
if ($Source -isnot [System.IO.FileInfo] -or $Source.Length -eq 0) { throw "Local binary missing or empty: $Local" }

New-Item -ItemType Directory -Force -Path $Dir | Out-Null
$Stage = Join-Path $Dir (".dario.tmp." + [Guid]::NewGuid().ToString("N") + ".exe")

function Install-StagedBinary {
  if ([System.IO.File]::Exists($Dest)) {
    # PowerShell converts $null to an empty backup path for string parameters.
    [System.IO.File]::Replace($Stage, $Dest, [NullString]::Value)
  } else {
    [System.IO.File]::Move($Stage, $Dest)
  }
}

try {
  [System.IO.File]::Copy($Source.FullName, $Stage)
  Install-StagedBinary
} finally {
  [System.IO.File]::Delete($Stage)
}
Write-Host "Installed dario from $Local -> $Dest"

# Ensure $Dir is in the user's PATH.
$UserPath = [Environment]::GetEnvironmentVariable("Path", "User")
$Parts = if ($UserPath) { $UserPath -split ";" | Where-Object { $_ } } else { @() }
if (-not $NoPathUpdate -and $Parts -notcontains $Dir) {
  $NewPath = (@($Dir) + $Parts) -join ";"
  [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")
  $env:Path = "$Dir;$env:Path"
  Write-Host "Added $Dir to your user PATH."
}

# Optional: also launch dario when running 'claude' (replaces Claude Code).
$WantAlias = $false
$EnvAlias = $env:DARIO_ALIAS_CLAUDE
if ($NoAliasClaude) {
  $WantAlias = $false
} elseif ($AliasClaude -or $EnvAlias -in @("1", "true", "yes", "y")) {
  $WantAlias = $true
} elseif ($EnvAlias -in @("0", "false", "no", "n")) {
  $WantAlias = $false
} elseif ([Environment]::UserInteractive -and -not [Console]::IsInputRedirected) {
  $Existing = Get-Command claude -ErrorAction SilentlyContinue
  if ($Existing -and $Existing.Source -ne $AliasDest) {
    Write-Host ""
    Write-Host "Existing 'claude' found at: $($Existing.Source)"
  }
  $Answer = Read-Host "Also launch dario when you run 'claude'? (replaces Claude Code) [y/N]"
  if ($Answer -match '^(y|yes)$') {
    $WantAlias = $true
  }
} else {
  Write-Host "Tip: pass -AliasClaude if you also want 'claude' to launch dario."
}

if ($WantAlias) {
  if ((Test-Path -LiteralPath $AliasDest) -and -not (Test-Path -LiteralPath $MarkerPath)) {
    Move-Item -Force -LiteralPath $AliasDest -Destination $BackupDest
    Write-Host "Backed up existing $AliasDest -> $BackupDest"
  }
  try {
    New-Item -ItemType HardLink -Path $AliasDest -Target $Dest -Force | Out-Null
  } catch {
    Copy-Item -Force -LiteralPath $Dest -Destination $AliasDest
  }
  Set-Content -LiteralPath $MarkerPath -Value "dario" -NoNewline
  Write-Host "Installed $AliasDest -> dario (running 'claude' now launches dario)"

  $Resolved = Get-Command claude -ErrorAction SilentlyContinue
  if ($Resolved -and $Resolved.Source -ne $AliasDest) {
    Write-Host "Note: '$($Resolved.Source)' appears before '$Dir' in PATH; place '$Dir' first so 'claude' resolves to dario."
  }
  Write-Host "Undo anytime: .\install.ps1 -Uninstall"
}

Write-Host ""
Write-Host "Done. Run 'dario' to start."
