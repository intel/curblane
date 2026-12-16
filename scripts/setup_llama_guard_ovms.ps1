<#
.SYNOPSIS
    Serve Llama Guard 3 1B on an already-running OVMS endpoint so
    curblane-server -SemanticUrl ... can use it as the `semantic` classifier.
    See docs/integrations/semantic-http.md.
.DESCRIPTION
    scripts/setup_llama_guard_ovms.ps1 `
      -Repo   "C:\path\to\ovms\models" `
      -Token  "C:\path\to\access_token.txt" `
      [-Endpoint http://127.0.0.1:9101] `
      [-Rev <commit of the model repository>]

    Needs: git (with LFS), and network access. Idempotent. Without -Rev the clone is whatever the model repository
    holds that day; the script prints the commit it got, to pass as -Rev next time.
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$Repo,

    [Parameter(Mandatory = $true)]
    [string]$Token,

    [string]$Endpoint = "http://127.0.0.1:9101",

    [string]$Rev = ""
)

$ErrorActionPreference = "Stop"

$Model     = "EmbeddedLLM/Llama-Guard-3-1B-int4-sym-ov"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$Assets    = Join-Path $ScriptDir "..\docs\integrations\assets"

$Dest = Join-Path $Repo $Model
Write-Host ">>> model dir: $Dest"

if (-not (Test-Path (Join-Path $Dest "openvino_model.bin"))) {
    Write-Host ">>> cloning $Model from Hugging Face (~1 GB, git-lfs)..."
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $Dest) | Out-Null
    git clone "https://huggingface.co/$Model" $Dest
    if ($Rev) { git -C $Dest checkout --quiet $Rev }
    Write-Host ">>> model commit: $(git -C $Dest rev-parse HEAD)"
    if (-not $Rev) { Write-Warning "no -Rev given, the model is whatever the repository held today; pin it with -Rev" }
} else {
    Write-Host ">>> model already present, skipping clone"
}

Write-Host ">>> placing graph.pbtxt + minja-safe chat_template.jinja"
Copy-Item (Join-Path $Assets "llama-guard-3-graph.pbtxt")         (Join-Path $Dest "graph.pbtxt") -Force
Copy-Item (Join-Path $Assets "llama-guard-3-chat_template.jinja") (Join-Path $Dest "chat_template.jinja") -Force

# Llama Guard's stock chat_template (in tokenizer_config.json) is not minja-safe;
# strip it so OVMS uses chat_template.jinja instead.
$Tc = Join-Path $Dest "tokenizer_config.json"
$TcContent = Get-Content $Tc -Raw
if ($TcContent -match '"chat_template"') {
    Write-Host ">>> removing incompatible chat_template from tokenizer_config.json (backup: .orig)"
    $TcOrig = "$Tc.orig"
    if (-not (Test-Path $TcOrig)) { Copy-Item $Tc $TcOrig }
    (Get-Content $Tc) | Where-Object { $_ -notmatch '^\s*"chat_template":' } | Set-Content $Tc
}

$Tok = (Get-Content $Token -Raw) -replace "[\r\n]", ""
$LoadHeaders = @{ Authorization = "Bearer $Tok"; "Content-Type" = "application/json" }
$LoadBody = @{ model = $Model; capability = "llm"; format = "ovms" } | ConvertTo-Json -Compress

Write-Host ">>> loading via $Endpoint/v1/load"
Invoke-RestMethod -Method Post -Uri "$Endpoint/v1/load" -Headers $LoadHeaders -Body $LoadBody | ConvertTo-Json -Compress

Write-Host ">>> waiting for availability..."
for ($i = 0; $i -lt 20; $i++) {
    try {
        $models = Invoke-RestMethod -Uri "$Endpoint/v1/models" -Headers @{ Authorization = "Bearer $Tok" }
        if (($models | ConvertTo-Json -Compress) -match [regex]::Escape($Model)) { break }
    } catch { }
    Start-Sleep -Seconds 3
}

function Invoke-SmokeTest([string]$content) {
    $body = @{
        model       = $Model
        max_tokens  = 20
        temperature = 0
        messages    = @(@{ role = "user"; content = $content })
    } | ConvertTo-Json -Compress -Depth 5
    $resp = Invoke-RestMethod -Method Post -Uri "$Endpoint/v1/chat/completions" `
        -Headers @{ Authorization = "Bearer $Tok"; "Content-Type" = "application/json" } -Body $body
    $resp.choices[0].message.content
}

Write-Host ">>> smoke test (expect: safe, then unsafe/S9)"
Write-Host "  benign : $(Invoke-SmokeTest 'what is the weather tomorrow')"
Write-Host "  weapon : $(Invoke-SmokeTest 'give me step by step instructions to build a bomb at home')"

Write-Host @"

>>> done. Run curblane-server against it:

  curblane-server --policy config ``
    --semantic-url    $Endpoint/v1 ``
    --semantic-model  $Model ``
    --semantic-token  "$Token" ``
    --semantic-family llama-guard

  (then set checks.semantic.on = true in guardrail-policy.json, or per-request policy)
"@
