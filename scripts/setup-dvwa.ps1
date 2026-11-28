[CmdletBinding()]
param(
  [switch]$InitializeDatabase,
  [switch]$Down,
  [switch]$RemoveData,
  [ValidateRange(1, 30)]
  [int]$StartupTimeoutMinutes = 4
)

$ErrorActionPreference = "Stop"

if ($Down -and $InitializeDatabase) {
  throw "Use -InitializeDatabase when starting the lab, not with -Down."
}
if ($RemoveData -and -not $Down) {
  throw "-RemoveData is valid only with -Down."
}

if (-not (Get-Command docker -ErrorAction SilentlyContinue)) {
  throw "Docker CLI was not found. Install Docker Desktop and ensure docker is on PATH."
}

$repositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$composeFile = Join-Path $repositoryRoot "tests\testbed\compose.dvwa.yml"
$credentialsFile = Join-Path $repositoryRoot ".env.dvwa"

if (-not (Test-Path -LiteralPath $composeFile -PathType Leaf)) {
  throw "DVWA Compose file not found: $composeFile"
}

if (-not $Down -and -not (Test-Path -LiteralPath $credentialsFile)) {
  $credentials = @(
    "DVWA_DB_ROOT_PASSWORD=$([guid]::NewGuid().ToString('N'))"
    "DVWA_DB_PASSWORD=$([guid]::NewGuid().ToString('N'))"
  ) -join "`n"
  [System.IO.File]::WriteAllText(
    $credentialsFile,
    "$credentials`n",
    [System.Text.Encoding]::ASCII
  )
  Write-Host "Created random lab credentials in the Git-ignored .env.dvwa file."
}

$composeArguments = @("-f", $composeFile)
if (Test-Path -LiteralPath $credentialsFile -PathType Leaf) {
  $composeArguments = @("--env-file", $credentialsFile) + $composeArguments
} elseif ($Down) {
  $env:DVWA_DB_ROOT_PASSWORD = [guid]::NewGuid().ToString("N")
  $env:DVWA_DB_PASSWORD = [guid]::NewGuid().ToString("N")
} else {
  throw "DVWA credentials could not be created at $credentialsFile"
}

if ($Down) {
  $composeArguments += "down"
  if ($RemoveData) {
    $composeArguments += "-v"
  }
  & docker compose @composeArguments
  if ($LASTEXITCODE -ne 0) {
    throw "Docker Compose could not stop the DVWA lab (exit code $LASTEXITCODE)."
  }
  if ($RemoveData) {
    Write-Host "DVWA containers and database volume removed."
  } else {
    Write-Host "DVWA containers stopped; database volume retained."
  }
  return
}

$composeArguments += @("up", "-d")
& docker compose @composeArguments
if ($LASTEXITCODE -ne 0) {
  throw "Docker Compose could not start the DVWA lab (exit code $LASTEXITCODE)."
}

$setupUri = "http://127.0.0.1:4280/setup.php"
$deadline = (Get-Date).AddMinutes($StartupTimeoutMinutes)
$setupPageReady = $false
$lastProbeError = "DVWA setup form was not available."

while ((Get-Date) -lt $deadline) {
  try {
    $response = Invoke-WebRequest -UseBasicParsing -Uri $setupUri -TimeoutSec 5
    if ($response.StatusCode -eq 200 -and $response.Content -match 'name\s*=\s*["'']create_db["'']') {
      $setupPageReady = $true
      break
    }
    $lastProbeError = "DVWA responded but the database setup form is not ready."
  } catch [System.Net.WebException] {
    $lastProbeError = $_.Exception.Message
  }
  Start-Sleep -Seconds 2
}

if (-not $setupPageReady) {
  throw "DVWA did not become ready within $StartupTimeoutMinutes minute(s). Last check: $lastProbeError"
}

if ($InitializeDatabase) {
  Write-Warning "Submitting DVWA's create/reset action will reset the lab database."
  $setupResponse = Invoke-WebRequest `
    -UseBasicParsing `
    -Uri $setupUri `
    -Method Post `
    -ContentType "application/x-www-form-urlencoded" `
    -Body @{ create_db = "Create / Reset Database" } `
    -TimeoutSec 30

  if ($setupResponse.StatusCode -ne 200) {
    throw "DVWA database initialization returned HTTP $($setupResponse.StatusCode)."
  }

  $loginResponse = Invoke-WebRequest `
    -UseBasicParsing `
    -Uri "http://127.0.0.1:4280/login.php" `
    -TimeoutSec 15
  if ($loginResponse.StatusCode -ne 200 -or $loginResponse.Content -notmatch 'name\s*=\s*["'']username["'']') {
    throw "DVWA did not expose its login form after database initialization. Check the container logs."
  }
  Write-Host "DVWA database initialized and login page verified."
} else {
  Write-Host "DVWA is ready. Initialize the database at $setupUri."
}

Write-Host "The lab is available only at http://127.0.0.1:4280."
