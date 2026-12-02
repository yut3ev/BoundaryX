$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
$Port = if ($env:NEXTRACE_LOCAL_WEB_PORT) { $env:NEXTRACE_LOCAL_WEB_PORT } else { "1420" }

Push-Location (Join-Path $Root "apps/desktop")
try {
    npm run build
}
finally {
    Pop-Location
}

$env:PYTHONPATH = Join-Path $Root "engine"
python -m nextrace.cli --web --web-root (Join-Path $Root "apps/desktop/dist") --port $Port
