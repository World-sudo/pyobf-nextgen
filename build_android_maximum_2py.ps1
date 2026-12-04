[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$InputFile,
    [string]$OmvllManifest = $env:PYO_OMVLL_MANIFEST,
    [string]$AndroidPythonSdk = $env:PYO_ANDROID_PYTHON_SDK,
    [string]$CythonManifest = $env:PYO_CYTHON_MANIFEST
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Fixed release contract: CPython 3.9, Android ARM64 API 24, O-MVLL,
# maximum profile, and fail-closed analysis guard. All workstation paths are inputs.
$RepoRoot = [System.IO.Path]::GetFullPath((Split-Path -Parent $MyInvocation.MyCommand.Path))
$InputPath = [System.IO.Path]::GetFullPath($InputFile)
$ObfuscatorPath = Join-Path $RepoRoot 'obfuscator.py'

$env:PYTHONPATH = $RepoRoot + ';' + $env:PYTHONPATH
foreach ($item in @(
    @{ Name = 'O-MVLL manifest'; Value = $OmvllManifest },
    @{ Name = 'Android CP39 SDK manifest'; Value = $AndroidPythonSdk },
    @{ Name = 'Cython manifest'; Value = $CythonManifest }
)) {
    if ([string]::IsNullOrWhiteSpace([string]$item.Value)) {
        throw "$($item.Name) is required; pass the parameter or set the corresponding PYO_* environment variable"
    }
}
$ArtifactsRoot = Join-Path $RepoRoot 'artifacts'
$OutputRoot = Join-Path $ArtifactsRoot 'android_2_maximum_cp39'
$OutputPath = Join-Path $OutputRoot 'android_2_maximum_cp39.py'
$AuditRoot = Join-Path $OutputRoot 'native-audit'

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

function Get-PythonVersion {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $false)][string[]]$Prefix = @()
    )
    $probe = @('-c', 'import sys; print("{}.{}".format(sys.version_info[0], sys.version_info[1]))')
    if ($Prefix.Count -gt 0) {
        $fileName = 'conda'
        $argumentList = @($Prefix) + @($Executable) + $probe
    }
    else {
        $fileName = $Executable
        $argumentList = $probe
    }

    # Do not use ProcessStartInfo.ArgumentList here. It is unavailable in
    # Windows PowerShell on the .NET Framework. PowerShell's native argument
    # array handles quoting (including the Python -c probe) on that runtime;
    # merge stderr so a warning cannot become a terminating error under Stop.
    # Windows PowerShell promotes native stderr records to terminating errors
    # when ErrorActionPreference is Stop, even with 2>&1. Temporarily use the
    # normal native-command behavior for this diagnostic probe only.
    $savedErrorActionPreference = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        if ($Prefix.Count -gt 0) {
            $output = @( & conda @argumentList 2>&1 )
        }
        else {
            $output = @( & $fileName @argumentList 2>&1 )
        }
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $savedErrorActionPreference
    }
    if ($exitCode -ne 0) {
        return $null
    }
    $version = @(
        $output |
            Where-Object { $_ -is [string] } |
            ForEach-Object { [string]$_ } |
            Where-Object { $_ -match '^\d+\.\d+$' }
    )
    if ($version.Count -eq 0) {
        return $null
    }
    return $version[-1].Trim()
}

function Invoke-Obfuscator {
    param(
        [Parameter(Mandatory = $true)][string]$Executable,
        [Parameter(Mandatory = $true)][string[]]$Prefix,
        [Parameter(Mandatory = $true)][string]$ScriptPath,
        [Parameter(Mandatory = $true)][string[]]$Arguments
    )
    if ($Prefix.Count -gt 0) {
        $command = @($Prefix) + @($Executable) + @($ScriptPath) + @($Arguments)
        & conda @command
    }
    else {
        & $Executable $ScriptPath @Arguments
    }
    if ($LASTEXITCODE -ne 0) {
        throw "Obfuscator exited with code $LASTEXITCODE"
    }
}

Write-Host 'Android maximum native build: CP39 / ARM64 API 24 / O-MVLL / strict'

Assert-File $InputPath 'Input source'
Assert-File $ObfuscatorPath 'Obfuscator'
Assert-File $OmvllManifest 'O-MVLL manifest'
Assert-File $AndroidPythonSdk 'Android CP39 SDK manifest'
Assert-File $CythonManifest 'Cython manifest'

$omvll = Get-Content -LiteralPath $OmvllManifest -Raw | ConvertFrom-Json
$sdk = Get-Content -LiteralPath $AndroidPythonSdk -Raw | ConvertFrom-Json
$cython = Get-Content -LiteralPath $CythonManifest -Raw | ConvertFrom-Json

Assert-ManifestField $omvll 'backend' 'omvll' $OmvllManifest
Assert-ManifestField $omvll 'android_api' 24 $OmvllManifest
Assert-ManifestField $omvll 'android_target' 'aarch64-linux-android24' $OmvllManifest
Assert-ManifestField $omvll 'custom_pass_required_for_aot' $true $OmvllManifest
Assert-ManifestField $sdk 'python_abi' 'cp39' $AndroidPythonSdk
Assert-ManifestField $sdk 'android_api' 24 $AndroidPythonSdk
Assert-ManifestField $sdk 'android_target' 'aarch64-linux-android24' $AndroidPythonSdk
Assert-ManifestField $cython 'backend' 'cython' $CythonManifest

# Prefer an already activated CP39 shell. Otherwise use the named conda env.
$PythonExe = $null
$CondaPrefix = @()
if ($env:CONDA_PREFIX) {
    $activatedPython = Join-Path $env:CONDA_PREFIX 'python.exe'
    if (Test-Path -LiteralPath $activatedPython -PathType Leaf) {
        if ((Get-PythonVersion -Executable $activatedPython) -eq '3.9') {
            $PythonExe = $activatedPython
        }
    }
}

if ($null -eq $PythonExe) {
    $conda = Get-Command conda -ErrorAction SilentlyContinue
    if ($null -eq $conda) {
        throw 'CPython 3.9 was not active and conda was not found. Run "conda activate py39" or install a py39 environment.'
    }
    $CondaPrefix = @('run', '--no-capture-output', '--name', 'py39')
    $version = Get-PythonVersion -Executable 'python' -Prefix $CondaPrefix
    if ($version -ne '3.9') {
        throw "Conda environment 'py39' is unavailable or is not Python 3.9 (reported: $version)"
    }
    $PythonExe = 'python'
}

Write-Host "Using Python 3.9: $PythonExe"

# Keep cleanup scoped to the exact generated directory under this repository's
# artifacts root. No source or excluded benchmark path is touched.
$resolvedArtifacts = [System.IO.Path]::GetFullPath($ArtifactsRoot).TrimEnd('\') + '\'
$resolvedOutput = [System.IO.Path]::GetFullPath($OutputRoot).TrimEnd('\') + '\'
if (-not $resolvedOutput.StartsWith($resolvedArtifacts, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Refusing to clean output outside artifacts root: $OutputRoot"
}
if ($resolvedOutput.TrimEnd('\') -eq $resolvedArtifacts.TrimEnd('\')) {
    throw 'Refusing to clean the artifacts root itself'
}
if (Test-Path -LiteralPath $OutputRoot) {
    Remove-Item -LiteralPath $OutputRoot -Recurse -Force
}
New-Item -ItemType Directory -Path $OutputRoot -Force | Out-Null
New-Item -ItemType Directory -Path $AuditRoot -Force | Out-Null

$reports = @{
    ir = Join-Path $OutputRoot 'native-ir.json'
    aot = Join-Path $OutputRoot 'native-aot.json'
    cython = Join-Path $OutputRoot 'native-cython.json'
    analysis = Join-Path $OutputRoot 'native-analysis.json'
    publication = Join-Path $OutputRoot 'native-publication.json'
    size = Join-Path $OutputRoot 'native-size.json'
    islands = Join-Path $OutputRoot 'native-islands.json'
    topLevel = Join-Path $OutputRoot 'native-top-level.json'
}

$arguments = @(
    $InputPath,
    '-o', $OutputPath,
    '-s', '3141592653',
    '--variant-id', 'android-2-maximum-cp39-omvll-v6',
    '--profile', 'maximum',
    '--layers', 'zip,marshal',
    '--native-target', 'android-arm64-api24',
    '--native-backend', 'internal',
    '--native-obfuscation-backend', 'omvll',
    '--omvll-toolchain', $OmvllManifest,
    '--native-analysis-guard', 'strict',
    '--android-python-abi', 'cp39',
    '--android-python-sdk', $AndroidPythonSdk,
    '--cython-toolchain', $CythonManifest,
    '--native-ir-report', $reports.ir,
    '--native-aot-report', $reports.aot,
    '--native-cython-report', $reports.cython,
    '--native-analysis-report', $reports.analysis,
    '--native-publication-report', $reports.publication,
    '--native-size-report', $reports.size,
    '--native-island-report', $reports.islands,
    '--native-top-level-report', $reports.topLevel,
    '--native-audit-dir', $AuditRoot
)

try {
    Invoke-Obfuscator -Executable $PythonExe -Prefix $CondaPrefix -ScriptPath $ObfuscatorPath -Arguments $arguments
}
catch {
    Write-Error $_
    exit 1
}

Assert-File $OutputPath 'Generated output'
foreach ($report in $reports.Values) {
    Assert-File $report 'Generated report'
}

Write-Host ''
Write-Host 'BUILD SUCCEEDED'
Write-Host "Output:  $OutputPath"
Write-Host "Reports: $OutputRoot"
Write-Host "Audit:   $AuditRoot"
