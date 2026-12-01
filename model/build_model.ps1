# Generates the Modelfile from system_prompt.md and creates the "offlinesentinel" model in Ollama.
# Usage:
#   .\build_model.ps1          # uses the GPU if there is one (development)
#   .\build_model.ps1 -Cpu     # CPU only (to measure as on a machine without a GPU)
param([switch]$Cpu)

$dir = $PSScriptRoot
$prompt = Get-Content -Raw -Encoding utf8 (Join-Path $dir "system_prompt.md")
$gpuLine = if ($Cpu) { "PARAMETER num_gpu 0`n" } else { "" }

$modelfile = @"
FROM qwen3:8b
${gpuLine}PARAMETER num_ctx 8192
PARAMETER temperature 0
PARAMETER seed 42
PARAMETER top_p 0.9
SYSTEM """
$prompt
"""
"@

$out = Join-Path $dir "Modelfile"
[IO.File]::WriteAllText($out, $modelfile, (New-Object Text.UTF8Encoding $false))
ollama create offlinesentinel -f $out
