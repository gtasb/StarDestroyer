param(
  [string]$Mirror = "",
  [switch]$SkipTools
)
$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Push-Location $Root
try {
  $Python = (Get-Command python -ErrorAction SilentlyContinue).Source
  if (-not $Python) {
    Write-Host "需要 Python 3.11+：https://www.python.org/downloads/ （安装时勾选 Add to PATH）" -ForegroundColor Red
    exit 1
  }
  & $Python -c "import sys; sys.exit(0 if sys.version_info >= (3, 11) else 1)"
  if ($LASTEXITCODE -ne 0) {
    Write-Host "Python 版本太旧，需要 3.11 或更高：https://www.python.org/downloads/" -ForegroundColor Red
    exit 1
  }
  $Node = (Get-Command node -ErrorAction SilentlyContinue).Source
  if (-not $Node) {
    Write-Host "需要 Node.js 18+：https://nodejs.org/ （dsh 和对话功能要用）" -ForegroundColor Red
    exit 1
  }
  & node -e "process.exit(parseInt(process.versions.node.split('.')[0], 10) >= 18 ? 0 : 1)"
  if ($LASTEXITCODE -ne 0) {
    Write-Host "Node.js 版本太旧，需要 18 或更高：https://nodejs.org/" -ForegroundColor Red
    exit 1
  }
  Write-Host "安装 Python 依赖…"
  & $Python -m pip install -r requirements.txt
  if ($LASTEXITCODE -ne 0) {
    Write-Host "pip install 失败，检查网络或先运行：$Python -m pip install --upgrade pip" -ForegroundColor Red
    exit 1
  }
  if ($SkipTools) {
    & $Python tools/install.py --check-only
  } else {
    $args = @("tools/install.py")
    if ($Mirror) { $args += @("--mirror", $Mirror) }
    & $Python @args
  }
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}
finally {
  Pop-Location
}
