# Android maximum native build for one Python file.
#
# This script takes a user-specified input, runs the obfuscator over it, and stops there.
# It never executes the input and never executes the artifact: the only program it starts is
# the obfuscator itself, with an explicit argument vector.  A build tool that ran its input
# would be a build tool that can be made to run anything, so the separation is deliberate and
# is asserted at the end of the run.
#
#   -InputFile <path>   file to obfuscate (required; source path is caller-owned)
#   -OutputRoot <path>  artifact directory (default: artifacts/<name>_arm64_cp313)
#   -Seed <int>         build seed
#   -DryRun             print the argument vector and the plan, start nothing
#   -SkipToolchainCheck only validate paths, do not require Docker/the toolchains
#
# Example:
#   pwsh -File build\build_pure_vm_demo_android_arm64.ps1 -InputFile .\your_input.py -DryRun

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$InputFile,
    [string]$OutputRoot,
    [int]$Seed = 20260905,
    [string]$OmvllManifest = $env:PYO_OMVLL_MANIFEST,
    [string]$AndroidPythonSdk = $env:PYO_ANDROID_PYTHON_SDK,
    [string]$CythonManifest = $env:PYO_CYTHON_MANIFEST,
    [switch]$DryRun,
    [switch]$SkipToolchainCheck
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$RepoRoot = [System.IO.Path]::GetFullPath(
    (Join-Path (Split-Path -Parent $MyInvocation.MyCommand.Path) '..')
)

# The input is always explicit so a missing/removed example cannot silently break builds.
$InputPath = [System.IO.Path]::GetFullPath($InputFile)
$InputName = [System.IO.Path]::GetFileNameWithoutExtension($InputPath)

$ObfuscatorPath = Join-Path $RepoRoot 'obfuscator.py'
$ArtifactsRoot = Join-Path $RepoRoot 'artifacts'
if (-not $OutputRoot) {
    $OutputRoot = Join-Path $ArtifactsRoot ($InputName + '_arm64_cp313')
}
$OutputRoot = [System.IO.Path]::GetFullPath($OutputRoot)
$OutputPath = Join-Path $OutputRoot ($InputName + '_arm64_cp313.py')
$AuditRoot = Join-Path $OutputRoot 'native-audit'

$env:PYTHONPATH = $RepoRoot + ';' + $env:PYTHONPATH

function Assert-File {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Label
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "$Label not found: $Path"
    }
}

function Assert-ManifestField {
    param(
        [Parameter(Mandatory = $true)][object]$Manifest,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][object]$Expected,
        [Parameter(Mandatory = $true)][string]$Path
    )
    $actual = $Manifest.$Name
    if ($null -eq $actual -or [string]$actual -ne [string]$Expected) {
        throw "Invalid $Path`: field '$Name' is '$actual'; expected '$Expected'"
    }
}

function Ensure-Docker {
    $docker = Get-Command docker -ErrorAction SilentlyContinue
    if ($null -eq $docker) {
        throw 'docker command was not found'
    }

    $desktop = Join-Path ${env:ProgramFiles} 'Docker\Docker\Docker Desktop.exe'
    for ($attempt = 0; $attempt -lt 36; $attempt++) {
        $probe = @(& $docker.Source version 2>&1)
        if ($LASTEXITCODE -eq 0) {
            Write-Host 'Docker daemon: ready'
            return
        }
        if ($attempt -eq 0 -and (Test-Path -LiteralPath $desktop -PathType Leaf)) {
            Write-Host 'Starting Docker Desktop...'
            Start-Process -FilePath $desktop -WindowStyle Hidden | Out-Null
        }
        Start-Sleep -Seconds 5
    }
    throw 'Docker daemon did not become ready'
}

function Assert-Contained-Output {
    $resolvedArtifacts = [System.IO.Path]::GetFullPath($ArtifactsRoot).TrimEnd('\') + '\'
    $resolvedOutput = [System.IO.Path]::GetFullPath($OutputRoot).TrimEnd('\') + '\'
    if (-not $resolvedOutput.StartsWith(
            $resolvedArtifacts, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing to clean output outside artifacts root: $OutputRoot"
    }
    if ($resolvedOutput.TrimEnd('\') -eq $resolvedArtifacts.TrimEnd('\')) {
        throw 'Refusing to clean the artifacts root itself'
    }
}

Write-Host 'Android maximum native build: CP313 / ARM64 API 24 / O-MVLL / V6'
Write-Host "Input:  $InputPath"
Write-Host "Output: $OutputPath"

Assert-File $InputPath 'Input'
Assert-File $ObfuscatorPath 'Obfuscator'
# Refuse to build the input's own directory as an output root: the artifact must not land
# next to its source, where a later run could pick it up as an input.
if ([System.IO.Path]::GetDirectoryName($OutputPath) -eq
    [System.IO.Path]::GetDirectoryName($InputPath)) {
    throw "Refusing to write the artifact beside the input: $OutputPath"
}

if (-not $SkipToolchainCheck) {
    foreach ($item in @(
        @{ Name = 'O-MVLL manifest'; Value = $OmvllManifest },
        @{ Name = 'Android CP313 SDK manifest'; Value = $AndroidPythonSdk },
        @{ Name = 'Cython manifest'; Value = $CythonManifest }
    )) {
        if ([string]::IsNullOrWhiteSpace([string]$item.Value)) {
            throw "$($item.Name) is required; pass the parameter or set the corresponding PYO_* environment variable"
        }
    }
    Assert-File $OmvllManifest 'O-MVLL manifest'
    Assert-File $AndroidPythonSdk 'Android CP313 SDK manifest'
    Assert-File $CythonManifest 'Cython manifest'
}

$arguments = @(
    $InputPath,
    '-o', $OutputPath,
    '-s', [string]$Seed,
    '--variant-id', ($InputName + '-arm64-cp313-v6'),
    '--profile', 'maximum',
    '--layers', 'zip,marshal',
    '--native-target', 'android-arm64-api24',
    '--native-backend', 'internal',
    '--native-obfuscation-backend', 'omvll',
    '--omvll-toolchain', $OmvllManifest,
    '--native-analysis-guard', 'strict',
    '--android-python-abi', 'cp313',
    '--android-python-sdk', $AndroidPythonSdk,
    '--cython-toolchain', $CythonManifest,
    '--vm-mode', 'auto',
    '--native-ir-report', (Join-Path $OutputRoot 'native-ir.json'),
    '--native-aot-report', (Join-Path $OutputRoot 'native-aot.json'),
    '--native-cython-report', (Join-Path $OutputRoot 'native-cython.json'),
    '--native-analysis-report', (Join-Path $OutputRoot 'native-analysis.json'),
    '--native-publication-report', (Join-Path $OutputRoot 'native-publication.json'),
    '--native-size-report', (Join-Path $OutputRoot 'native-size.json'),
    '--native-island-report', (Join-Path $OutputRoot 'native-islands.json'),
    '--native-top-level-report', (Join-Path $OutputRoot 'native-top-level.json'),
    '--native-guard-report', (Join-Path $OutputRoot 'native-guard.json'),
    '--native-boundary-report', (Join-Path $OutputRoot 'native-boundary.json'),
    '--native-integrity-report', (Join-Path $OutputRoot 'native-integrity.json'),
    '--native-vm-report', (Join-Path $OutputRoot 'native-vm.json'),
    '--native-audit-dir', $AuditRoot
)

if ($DryRun) {
    Write-Host ''
    Write-Host 'Plan (nothing was started):'
    Write-Host "  python $ObfuscatorPath"
    foreach ($argument in $arguments) {
        Write-Host "    $argument"
    }
    Write-Host ''
    Write-Host 'The input and the artifact are read and written only; neither is executed.'
    exit 0
}

if (-not $SkipToolchainCheck) {
    $omvll = Get-Content -LiteralPath $OmvllManifest -Raw | ConvertFrom-Json
    $sdk = Get-Content -LiteralPath $AndroidPythonSdk -Raw | ConvertFrom-Json
    $cython = Get-Content -LiteralPath $CythonManifest -Raw | ConvertFrom-Json

    Assert-ManifestField $omvll 'backend' 'omvll' $OmvllManifest
    Assert-ManifestField $omvll 'android_api' 24 $OmvllManifest
    Assert-ManifestField $omvll 'android_target' 'aarch64-linux-android24' $OmvllManifest
    Assert-ManifestField $omvll 'custom_pass_required_for_aot' $true $OmvllManifest
    Assert-ManifestField $sdk 'python_abi' 'cp313' $AndroidPythonSdk
    Assert-ManifestField $sdk 'android_api' 24 $AndroidPythonSdk
    Assert-ManifestField $sdk 'android_target' 'aarch64-linux-android24' $AndroidPythonSdk
    Assert-ManifestField $cython 'backend' 'cython' $CythonManifest
    Ensure-Docker
}

Assert-Contained-Output
if (Test-Path -LiteralPath $OutputRoot) {
    Remove-Item -LiteralPath $OutputRoot -Recurse -Force
}
New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null
New-Item -ItemType Directory -Path $AuditRoot -Force | Out-Null

& conda run --no-capture-output --name base python $ObfuscatorPath @arguments
if ($LASTEXITCODE -ne 0) {
    throw "Obfuscator exited with code $LASTEXITCODE"
}

Assert-File $OutputPath 'Generated Android native output'
foreach ($report in (Get-ChildItem -LiteralPath $OutputRoot -Filter 'native-*.json')) {
    if ($report.Length -le 0) {
        throw "Empty report: $($report.FullName)"
    }
}

Write-Host ''
Write-Host 'BUILD SUCCEEDED'
Write-Host "Input:   $InputPath"
Write-Host "Output:  $OutputPath"
Write-Host "Reports: $OutputRoot"
Write-Host "Audit:   $AuditRoot"
Write-Host 'The artifact was written, not executed.'
