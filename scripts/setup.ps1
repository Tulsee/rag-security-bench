# One-time setup: creates a private Python environment (.venv), installs ragsec-bench into it and
# checks that everything works. Safe to run again at any time (it reuses what is already there).
$ErrorActionPreference = 'Stop'
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$Py = Join-Path $Root '.venv\Scripts\python.exe'
$env:UV_LINK_MODE = 'copy'   # the uv cache and the project are often on different drives

function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Fail($text) { Write-Host "`n$text" -ForegroundColor Red; exit 1 }

function Find-Python {
    # Returns a command line (as an array) that starts Python 3.10 or newer, or $null.
    foreach ($cand in @(@('py', '-3'), @('python'), @('python3'))) {
        if (-not (Get-Command $cand[0] -ErrorAction SilentlyContinue)) { continue }
        $exe = $cand[0]; $rest = @($cand | Select-Object -Skip 1)
        try {
            $ok = & $exe @rest -c 'import sys; print(sys.version_info >= (3, 10))' 2>$null
            if ($LASTEXITCODE -eq 0 -and "$ok".Trim() -eq 'True') { return , $cand }
        } catch {}
    }
    return $null
}

Step 'Checking tools'
$uv = [bool](Get-Command uv -ErrorAction SilentlyContinue)
$sysPy = $null
if ($uv) {
    Write-Host "Using $(uv --version)"
} else {
    $sysPy = Find-Python
    if (-not $sysPy) {
        Fail ("Python 3.10 or newer is not installed.`n" +
              "Install it with:  winget install Python.Python.3.12`n" +
              "(or the faster uv:  winget install --id=astral-sh.uv -e)`n" +
              "then open a new terminal and run setup.bat again.")
    }
    Write-Host "Using $(& $sysPy[0] @($sysPy | Select-Object -Skip 1) --version)"
}

Step 'Creating the Python environment (.venv)'
if (Test-Path $Py) {
    Write-Host 'Already exists, reusing it.'
} elseif ($uv) {
    uv venv .venv --python '>=3.10'
    if ($LASTEXITCODE) { Fail 'Could not create the Python environment.' }
} else {
    & $sysPy[0] @($sysPy | Select-Object -Skip 1) -m venv .venv
    if ($LASTEXITCODE) { Fail 'Could not create the Python environment.' }
}

Step 'Installing ragsec-bench and its dependencies (PyYAML, matplotlib, pytest)'
if ($uv) {
    uv pip install --python $Py -e '.[dev]'
} else {
    & $Py -m pip install --disable-pip-version-check -e '.[dev]'
}
if ($LASTEXITCODE) { Fail 'Dependencies could not be installed (check your internet connection or proxy).' }

Step 'Checking the dataset (every attack must reach the model, every question must be answerable)'
& $Py -m ragsec validate --strict
if ($LASTEXITCODE) { Fail 'The dataset check failed (see above).' }

Step 'Running the self-tests'
& $Py -m pytest -q
if ($LASTEXITCODE) { Fail 'Some self-tests failed (see above).' }

Step 'Optional tools'
if (Get-Command ollama -ErrorAction SilentlyContinue) {
    Write-Host 'Ollama found: real-model runs are available (option 3 in start.bat).'
} else {
    Write-Host 'Ollama not found. It is only needed to test real local models: https://ollama.com/download'
}

Write-Host "`nSetup complete. Run start.bat to use the benchmark." -ForegroundColor Green
