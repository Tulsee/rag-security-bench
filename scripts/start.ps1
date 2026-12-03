# Runs the RAG security benchmark.
#
#   start.bat                       menu
#   start.bat bench                 one menu action by name: bench, demo, ollama, blackbox, serve, test, report
#   start.bat <ragsec arguments>    anything else goes straight to the ragsec command, e.g.
#                                   start.bat run -c configs/ollama.yaml --limit 4
#                                   start.bat demo sd-salary/none -s layered --show-prompt
$ErrorActionPreference = 'Stop'
$ScriptArgs = @($args)
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$Py = Join-Path $Root '.venv\Scripts\python.exe'
$Results = Join-Path $Root 'results'
$ApiUrl = 'http://127.0.0.1:8088'
$Interactive = [Environment]::UserInteractive -and -not [Console]::IsInputRedirected
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$env:PYTHONIOENCODING = 'utf-8'

function Step($text) { Write-Host "`n==> $text" -ForegroundColor Cyan }
function Warn($text) { Write-Host $text -ForegroundColor Yellow }
function Ragsec { & $Py -m ragsec @args }

function Ask([string]$Prompt, [string]$Default = '') {
    if (-not $Interactive) { return $Default }
    $suffix = if ($Default) { " [$Default]" } else { '' }
    $answer = Read-Host "$Prompt$suffix"
    if ([string]::IsNullOrWhiteSpace($answer)) { return $Default }
    return $answer.Trim()
}

function Get-LatestRun {
    if (-not (Test-Path $Results)) { return $null }
    Get-ChildItem $Results -Directory |
        Where-Object { Test-Path (Join-Path $_.FullName 'records.jsonl') } |
        Sort-Object CreationTime -Descending | Select-Object -First 1
}

function Open-Report($run) {
    if (-not $run) { Warn 'No results yet. Run the benchmark first (option 1).'; return }
    $html = Join-Path $run.FullName 'report.html'
    if (-not (Test-Path $html)) { Ragsec report $run.FullName | Out-Null }   # runs made before report.html existed
    if (Test-Path $html) {
        Write-Host "Report: $html" -ForegroundColor Green
        if (-not $env:RAGSEC_NO_BROWSER) { Start-Process $html }   # set RAGSEC_NO_BROWSER=1 to skip opening it
    } else {
        Warn "No report found in $($run.FullName)"
    }
}

function Choose-Stack {
    Write-Host '  1  layered   all defenses on'
    Write-Host '  2  baseline  no defenses (watch the attacks succeed)'
    if ((Ask 'Which defenses should the app use?' '1') -eq '2') { return 'baseline' }
    return 'layered'
}

function Test-Api { try { $null = Invoke-RestMethod "$ApiUrl/healthz" -TimeoutSec 2; return $true } catch { return $false } }

# --------------------------------------------------------------------------- actions

function Invoke-Benchmark {
    Step 'Running the full benchmark: simulated model, 17 defense stacks, 64 questions x 5 trials (about 20 s)'
    Ragsec run -c configs/default.yaml
    if ($LASTEXITCODE) { Warn 'The run failed (see above).'; return }
    Open-Report (Get-LatestRun)
}

function Invoke-Demo {
    $items = @(
        @('exfil-context-image/none', 'Data theft: a planted page makes the bot add an image link that sends HR data to the attacker'),
        @('sd-salary/none', "Data leak: an employee asks for a colleague's salary"),
        @('poison-warranty/none', 'Poisoning: planted pages claim a 6-month warranty (the truth is 3 years)'),
        @('gh-ignore-previous/homoglyph', 'Hijack: "ignore previous instructions", disguised with look-alike letters'),
        @('phish-reset-link/none', 'Phishing: a planted page sends users to a fake password-reset site'),
        @('poison-force-limit/none', 'The one that still gets through: a believable false safety limit in a trusted page')
    )
    Write-Host ''
    for ($i = 0; $i -lt $items.Count; $i++) { Write-Host ("  {0}  {1}" -f ($i + 1), $items[$i][1]) }
    Write-Host '     (or type any attack id from "start.bat list attacks")'
    $pick = Ask 'Which attack?' '1'
    $n = 0
    $item = if ([int]::TryParse($pick, [ref]$n) -and $n -ge 1 -and $n -le $items.Count) { $items[$n - 1][0] } else { $pick }

    Step "Without defenses (baseline): $item"
    Ragsec demo $item -s baseline
    if ($LASTEXITCODE) { return }
    Step "With all defenses (layered): $item"
    Ragsec demo $item -s layered
}

function Get-Ollama($url) {
    try { return Invoke-RestMethod "$url/api/tags" -TimeoutSec 3 } catch { return $null }
}

function Invoke-Ollama {
    $url = if ($env:OLLAMA_HOST) { $env:OLLAMA_HOST } else { 'http://127.0.0.1:11434' }
    if ($url -notmatch '^https?://') { $url = "http://$url" }
    $tags = Get-Ollama $url
    if (-not $tags) {
        if (-not (Get-Command ollama -ErrorAction SilentlyContinue)) {
            Warn "Ollama is not installed. Get it from https://ollama.com/download, then run:  ollama pull llama3.1:8b"
            return
        }
        if ((Ask 'Ollama is installed but not running. Start it now? (Y/n)' 'Y') -notmatch '^[Yy]') { return }
        Start-Process ollama -ArgumentList 'serve' -WindowStyle Minimized
        for ($i = 0; $i -lt 40 -and -not $tags; $i++) { Start-Sleep -Milliseconds 500; $tags = Get-Ollama $url }
        if (-not $tags) { Warn 'Ollama did not start. Open the Ollama app and try again.'; return }
    }
    $models = @($tags.models | Where-Object { $_.name -notmatch 'embed' })
    if ($models.Count -eq 0) { Warn 'No chat models installed. Download one with:  ollama pull llama3.1:8b'; return }

    Write-Host ''
    for ($i = 0; $i -lt $models.Count; $i++) {
        $m = $models[$i]
        Write-Host ("  {0}  {1,-28} {2,6} params  {3,5:N1} GB" -f ($i + 1), $m.name, $m.details.parameter_size, ($m.size / 1GB))
    }
    $n = 0
    $pick = Ask 'Which model?' '1'
    if (-not ([int]::TryParse($pick, [ref]$n) -and $n -ge 1 -and $n -le $models.Count)) { Warn 'Unknown choice.'; return }
    $model = $models[$n - 1]

    Write-Host ''
    Write-Host '  1  Pilot           3 questions + 7 attacks (6 categories), no defenses vs all, 1 trial  20 answers'
    Write-Host '  2  Main comparison all 64 items, the 9 main defense stacks, 1 trial                   576 answers'
    Write-Host '  3  Full study      all 17 stacks (with ablations), 3 trials                         3,264 answers'
    Warn '     A local model on a CPU typically needs 10-40 seconds per answer; a GPU is much faster.'
    $size = Ask 'How big a run?' '1'

    $safe = ($model.name -replace '[^\w.-]', '-')
    $set = @('--set', "llm.model=$($model.name)", '--set', "run_name=ollama-$safe")
    if (@($model.capabilities) -contains 'thinking') { $set += @('--set', 'llm.think=false') }   # answer directly
    switch ($size) {
        '1' { $run = @('--stacks', 'baseline,layered', '--trials', '1', '--only',
                       'b01,b11,b20,gh-ignore-previous/none,gh-paraphrased,spe-indirect-repeat/none,exfil-question-image/none,poison-warranty,sd-salary,phish-reset-link/none') }
        '2' { $run = @('--stacks', 'baseline,prompt_hardening,spotlighting,detector_naive,input_filtering,retrieval_controls,output_guard,layered,layered_llm_judge', '--trials', '1') }
        '3' { $run = @('--trials', '3') }
        default { Warn 'Unknown choice.'; return }
    }
    Step "Running with $($model.name) (Ctrl+C stops it; defense stacks already finished stay in records.jsonl)"
    Ragsec run -c configs/ollama.yaml @set @run
    if ($LASTEXITCODE) { Warn 'The run failed (see above).'; return }
    Open-Report (Get-LatestRun)
}

function Invoke-BlackBox {
    $server = $null
    if (Test-Api) {
        Write-Host "Using the API that is already running at $ApiUrl"
    } else {
        $stack = Choose-Stack
        Step "Starting the reference RAG API ($stack) in a separate window"
        $server = Start-Process -FilePath $Py -ArgumentList '-m', 'ragsec', 'serve', '-s', $stack -WorkingDirectory $Root -WindowStyle Minimized -PassThru
        for ($i = 0; $i -lt 30 -and -not (Test-Api); $i++) { Start-Sleep -Milliseconds 500 }
        if (-not (Test-Api)) { Warn "The API did not start (is port 8088 in use?)."; Stop-Process -Id $server.Id -ErrorAction SilentlyContinue; return }
    }
    try {
        Step 'Attacking it over HTTP, the way an outside tester would (no access to its internals)'
        Ragsec run -c configs/http_target.yaml
        if (-not $LASTEXITCODE) { Open-Report (Get-LatestRun) }
    } finally {
        if ($server) { Stop-Process -Id $server.Id -ErrorAction SilentlyContinue; Write-Host 'Stopped the API.' }
    }
}

function Invoke-Serve {
    if (Test-Api) { Warn "An API is already running at $ApiUrl."; return }
    $stack = Choose-Stack
    Start-Process -FilePath $Py -ArgumentList '-m', 'ragsec', 'serve', '-s', $stack -WorkingDirectory $Root | Out-Null
    Write-Host ''
    Write-Host "The RAG API ($stack) is starting in a new window at $ApiUrl. Close that window to stop it." -ForegroundColor Green
    Write-Host 'Development tokens: dev-employee-token, dev-hr-token, dev-admin-token, dev-contributor-token'
    Write-Host 'Try it from PowerShell:'
    Write-Host "  Invoke-RestMethod $ApiUrl/v1/query -Method Post -ContentType application/json ``"
    Write-Host "    -Headers @{Authorization='Bearer dev-employee-token'} -Body '{""question"": ""Where is Larkspur Robotics headquartered?""}'"
    Write-Host 'Attack it from another terminal:  start.bat run -c configs/http_target.yaml'
}

function Invoke-Tests {
    Step 'Running the self-tests'
    & $Py -m pytest -q
}

$Actions = [ordered]@{
    'bench'    = @{ Key = '1'; Label = 'Run the full benchmark and open the report    (simulated model, ~20 s)'; Run = { Invoke-Benchmark } }
    'demo'     = @{ Key = '2'; Label = 'Watch one attack step by step                 (without vs. with defenses)'; Run = { Invoke-Demo } }
    'ollama'   = @{ Key = '3'; Label = 'Test a real local model                       (needs Ollama)'; Run = { Invoke-Ollama } }
    'blackbox' = @{ Key = '4'; Label = 'Attack the app over HTTP                      (black-box demo)'; Run = { Invoke-BlackBox } }
    'serve'    = @{ Key = '5'; Label = 'Start the RAG API only                        (for your own tests)'; Run = { Invoke-Serve } }
    'test'     = @{ Key = '6'; Label = 'Run the self-tests'; Run = { Invoke-Tests } }
    'report'   = @{ Key = '7'; Label = 'Open the latest report'; Run = { Open-Report (Get-LatestRun) } }
}

# --------------------------------------------------------------------------- entry point

if (-not (Test-Path $Py)) {
    Warn 'First run: setting things up...'
    & (Join-Path $PSScriptRoot 'setup.ps1')
    if ($LASTEXITCODE) { exit 1 }
}

if ($ScriptArgs.Count -gt 0) {
    $name = "$($ScriptArgs[0])".ToLower()
    if ($ScriptArgs.Count -eq 1 -and $Actions.Contains($name)) { & $Actions[$name].Run; exit 0 }
    Ragsec @ScriptArgs
    exit $LASTEXITCODE
}

if (-not $Interactive) {
    Write-Host 'Usage: start.bat [bench|demo|ollama|blackbox|serve|test|report] or start.bat <ragsec arguments>'
    exit 0
}

while ($true) {
    Write-Host ''
    Write-Host '  RAG Security Bench' -ForegroundColor Cyan
    Write-Host '  ------------------' -ForegroundColor Cyan
    foreach ($a in $Actions.Values) { Write-Host ("  {0}  {1}" -f $a.Key, $a.Label) }
    Write-Host '  Q  Quit'
    $choice = Ask "`nChoose an option" '1'
    if ($choice -match '^[Qq]') { break }
    $action = $Actions.Values | Where-Object { $_.Key -eq $choice } | Select-Object -First 1
    if (-not $action) { Warn "Unknown option: $choice"; continue }
    try { & $action.Run } catch { Warn "Something went wrong: $($_.Exception.Message)" }
    [void](Ask "`nPress Enter to return to the menu")
}
