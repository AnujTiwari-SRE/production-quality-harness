<#
.SYNOPSIS
  Install production-quality-harness skills into an agent's skills folder.
  Idempotent; never deletes user files. Copies skills/ from this repo.
.EXAMPLE
  scripts\install.ps1 -Agent claude
  scripts\install.ps1 -Agent auto -Target C:\path\to\project
#>
[CmdletBinding()]
param(
    [ValidateSet('claude', 'codex', 'gemini', 'cursor', 'copilot', 'generic', 'auto')]
    [string]$Agent = 'auto',
    [string]$Target = '.'
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$SrcSkills = Join-Path $PSScriptRoot '..\skills'
if (-not (Test-Path $SrcSkills -PathType Container)) {
    Write-Error "skills/ not found next to this script ($SrcSkills)"
    exit 1
}
if (-not (Test-Path $Target -PathType Container)) {
    Write-Error "target directory does not exist: $Target"
    exit 1
}
$Target = (Resolve-Path $Target).Path

function Get-DestRel([string]$Name) {
    switch ($Name) {
        'claude'  { '.claude\skills' }
        'codex'   { '.agents\skills' }
        'gemini'  { '.agents\skills' }
        'generic' { '.agents\skills' }
        'cursor'  { '.cursor\skills' }
        'copilot' { '.github\skills' }
    }
}

function Install-Into([string]$Rel) {
    $dest = Join-Path $Target $Rel
    New-Item -ItemType Directory -Force -Path $dest | Out-Null
    Get-ChildItem -Path $SrcSkills -Directory | ForEach-Object {
        if (Test-Path (Join-Path $_.FullName 'SKILL.md')) {
            $skillDest = Join-Path $dest $_.Name
            New-Item -ItemType Directory -Force -Path $skillDest | Out-Null
            Copy-Item -Path (Join-Path $_.FullName '*') -Destination $skillDest -Recurse -Force
            Write-Host "installed: $($_.Name) -> $Rel\$($_.Name)"
        }
    }
}

if ($Agent -eq 'auto') {
    $found = $false
    foreach ($pair in @(
        @{ Agent = 'claude';  Dir = '.claude' },
        @{ Agent = 'codex';   Dir = '.agents' },
        @{ Agent = 'cursor';  Dir = '.cursor' },
        @{ Agent = 'copilot'; Dir = '.github' }
    )) {
        if (Test-Path (Join-Path $Target $pair.Dir) -PathType Container) {
            Write-Host "detected: $($pair.Dir) (agent: $($pair.Agent))"
            Install-Into (Get-DestRel $pair.Agent)
            $found = $true
        }
    }
    if (-not $found) {
        Write-Host 'no existing agent folder detected; falling back to generic (.agents\skills)'
        Install-Into (Get-DestRel 'generic')
    }
} else {
    Install-Into (Get-DestRel $Agent)
}

Write-Host 'done. Ask your agent to "run the production gate" before shipping.'
