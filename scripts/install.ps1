<#
.SYNOPSIS
  Install production-quality-harness skills into an agent's skills folder.
  Idempotent; never deletes user files. Copies skills/ from this repo.

  Safety: refuses to install through symlinked / reparse-point
  destination components (a junctioned .claude\skills etc. could
  redirect writes outside the target project), and backs up any
  existing file that differs from the one being installed
  (<file>.bak) instead of silently overwriting. Copilot auto-detect
  requires .github\skills or .github\muse-instructions.md; a plain
  .github folder is not a Copilot signal.
.EXAMPLE
  scripts\install.ps1 -Agent claude
  scripts\install.ps1 -Agent auto -Target C:\path\to\project
  scripts\install.ps1 -Agent claude -Lite
#>
[CmdletBinding()]
param(
    [ValidateSet('claude', 'codex', 'gemini', 'cursor', 'copilot', 'generic', 'auto')]
    [string]$Agent = 'auto',
    [string]$Target = '.',
    # Compact 2-skill bundle: production-gate (reused as-is) +
    # condensed verify-five-angles from skills-lite. Default: 8 skills.
    [switch]$Lite
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

# Fail with a message and exit code 1. Write-Error under
# $ErrorActionPreference='Stop' would throw before `exit 1` ran, so
# -ErrorAction Continue is explicit here.
function Fail([string]$Message) {
    Write-Error $Message -ErrorAction Continue
    exit 1
}

# $PSScriptRoot is empty when the script is pasted / invoked in ways
# that lose its path; without it we cannot locate skills/.
if ([string]::IsNullOrEmpty($PSScriptRoot)) {
    Fail 'cannot determine script directory ($PSScriptRoot is empty); run install.ps1 as a file, e.g. .\scripts\install.ps1'
}

$SrcSkills = Join-Path $PSScriptRoot '..\skills'
if (-not (Test-Path $SrcSkills -PathType Container)) {
    Fail "skills/ not found next to this script ($SrcSkills)"
}
if ($Lite) {
    $liteVerify = Join-Path $PSScriptRoot '..\skills-lite\verify-five-angles\SKILL.md'
    if (-not (Test-Path $liteVerify -PathType Leaf)) {
        Fail "skills-lite/verify-five-angles not found next to this script ($liteVerify)"
    }
}
if (-not (Test-Path $Target -PathType Container)) {
    Fail "target directory does not exist: $Target"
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

function Test-ReparsePoint([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    return [bool]($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)
}

# Create $Target\<Rel> one component at a time, refusing symlinks /
# reparse points and non-directories, then verify containment.
function Ensure-Dir([string]$Rel) {
    $path = $Target
    foreach ($part in ($Rel -split '\\')) {
        if ([string]::IsNullOrEmpty($part) -or $part -eq '.') { continue }
        $path = Join-Path $path $part
        if (Test-Path -LiteralPath $path) {
            if (Test-ReparsePoint $path) {
                Fail "refusing to install through symlinked/reparse-point path: $path"
            }
            if (-not (Test-Path -LiteralPath $path -PathType Container)) {
                Fail "destination component exists and is not a directory: $path"
            }
        } else {
            New-Item -ItemType Directory -Path $path | Out-Null
        }
    }
    $resolved = (Resolve-Path -LiteralPath $path).Path
    $root = $Target.TrimEnd('\') + '\'
    if (-not ($resolved + '\').StartsWith($root, [System.StringComparison]::OrdinalIgnoreCase)) {
        Fail "destination escapes target directory: $resolved (target: $Target)"
    }
    return $resolved
}

function Install-Into([string]$Rel) {
    $dest = Ensure-Dir $Rel
    if ($Lite) {
        $skillPaths = @(
            (Join-Path $SrcSkills 'production-gate'),
            (Join-Path $PSScriptRoot '..\skills-lite\verify-five-angles')
        )
    } else {
        # -Force so hidden skill folders/files are included.
        $skillPaths = @(Get-ChildItem -LiteralPath $SrcSkills -Directory -Force | ForEach-Object { $_.FullName })
    }
    foreach ($skillPath in $skillPaths) {
        $skillDir = Get-Item -LiteralPath $skillPath -Force
        if (Test-Path -LiteralPath (Join-Path $skillDir.FullName 'SKILL.md') -PathType Leaf) {
            if (Test-ReparsePoint $skillDir.FullName) {
                Fail "refusing to install symlinked skill folder: $($skillDir.FullName)"
            }
            $skillRel = Join-Path $Rel $skillDir.Name
            $skillDest = Ensure-Dir $skillRel
            # File by file (not Copy-Item -Recurse on '*', which skips
            # hidden files) so every destination can be checked first.
            Get-ChildItem -LiteralPath $skillDir.FullName -Recurse -File -Force | ForEach-Object {
                $srcFile = $_
                if (Test-ReparsePoint $srcFile.FullName) {
                    Fail "refusing to install symlinked file: $($srcFile.FullName)"
                }
                $relFile = $srcFile.FullName.Substring($skillDir.FullName.Length).TrimStart('\')
                $dstFile = Join-Path $skillDest $relFile
                $dstDirRel = Split-Path -Parent (Join-Path $skillRel $relFile)
                if ($dstDirRel) { Ensure-Dir $dstDirRel | Out-Null }
                if (Test-Path -LiteralPath $dstFile) {
                    if (Test-ReparsePoint $dstFile) {
                        Fail "refusing to overwrite symlinked/reparse-point file: $dstFile"
                    }
                    $srcHash = (Get-FileHash -LiteralPath $srcFile.FullName).Hash
                    $dstHash = (Get-FileHash -LiteralPath $dstFile).Hash
                    if ($srcHash -ne $dstHash) {
                        $backup = "$dstFile.bak"
                        $n = 1
                        while (Test-Path -LiteralPath $backup) {
                            $backup = "$dstFile.bak.$n"
                            $n++
                        }
                        Write-Warning "overwriting differing file: $dstFile (backup: $backup)"
                        Copy-Item -LiteralPath $dstFile -Destination $backup
                    }
                }
                Copy-Item -LiteralPath $srcFile.FullName -Destination $dstFile -Force
            }
            Write-Host "installed: $($skillDir.Name) -> $Rel\$($skillDir.Name)"
        }
    }
}

try {
    if ($Agent -eq 'auto') {
        $found = $false
        foreach ($pair in @(
            @{ Agent = 'claude'; Dir = '.claude' },
            @{ Agent = 'codex';  Dir = '.agents' },
            @{ Agent = 'cursor'; Dir = '.cursor' }
        )) {
            if (Test-Path -LiteralPath (Join-Path $Target $pair.Dir) -PathType Container) {
                Write-Host "detected: $($pair.Dir) (agent: $($pair.Agent))"
                Install-Into (Get-DestRel $pair.Agent)
                $found = $true
            }
        }
        # Copilot: a plain .github folder (workflows, issue templates)
        # is not a Copilot signal.
        $copilotSkills = Join-Path $Target '.github\skills'
        $copilotConfig = Join-Path $Target '.github\muse-instructions.md'
        if ((Test-Path -LiteralPath $copilotSkills -PathType Container) -or
            (Test-Path -LiteralPath $copilotConfig -PathType Leaf)) {
            Write-Host 'detected: .github\skills or .github\muse-instructions.md (agent: copilot)'
            Install-Into (Get-DestRel 'copilot')
            $found = $true
        }
        if (-not $found) {
            Write-Host 'no existing agent folder detected; falling back to generic (.agents\skills)'
            Install-Into (Get-DestRel 'generic')
        }
    } else {
        Install-Into (Get-DestRel $Agent)
    }
} catch {
    Write-Error $_.Exception.Message -ErrorAction Continue
    exit 1
}

Write-Host 'done. Ask your agent to "run the production gate" before shipping.'
