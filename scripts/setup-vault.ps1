$ErrorActionPreference = 'Stop'

$repositoryRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$credentialsDirectory = Join-Path $repositoryRoot '.vault-local'
$credentialsPath = Join-Path $credentialsDirectory 'credentials.json'
$vaultAddress = 'http://127.0.0.1:8200'
$previousVaultToken = $env:VAULT_TOKEN
$previousVaultAddress = $env:VAULT_ADDR
$mysqlEnvironmentNames = @(
  'MYSQL_ROOT_PASSWORD',
  'MYSQL_DATABASE',
  'MYSQL_USER',
  'MYSQL_PASSWORD'
)
$previousMysqlEnvironment = @{}
foreach ($name in $mysqlEnvironmentNames) {
  $previousMysqlEnvironment[$name] = [Environment]::GetEnvironmentVariable($name, 'Process')
}

function Protect-LocalPath {
  param(
    [Parameter(Mandatory = $true)][string]$Path,
    [switch]$Directory
  )

  if ($env:OS -ne 'Windows_NT') {
    return
  }

  $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
  $grant = if ($Directory) {
    "${identity}:(OI)(CI)F"
  } else {
    "${identity}:F"
  }
  & icacls.exe $Path /inheritance:r /grant:r $grant | Out-Null
  if ($LASTEXITCODE -ne 0) {
    throw "Could not restrict access to $Path"
  }
}

function Save-Credentials {
  param([Parameter(Mandatory = $true)]$Credentials)

  $json = $Credentials | ConvertTo-Json -Depth 10
  $encoding = [System.Text.UTF8Encoding]::new($false)
  [System.IO.File]::WriteAllText($credentialsPath, $json, $encoding)
  Protect-LocalPath -Path $credentialsPath
}

function Invoke-VaultCli {
  param([Parameter(Mandatory = $true)][string[]]$VaultArgs)

  $output = & docker compose exec -T -e VAULT_ADDR -e VAULT_TOKEN vault vault @VaultArgs
  if ($LASTEXITCODE -ne 0) {
    throw "Vault CLI command failed: vault $($VaultArgs -join ' ')"
  }
  return ($output | Out-String).Trim()
}

function New-RandomSecret {
  $bytes = [byte[]]::new(32)
  $generator = [System.Security.Cryptography.RandomNumberGenerator]::Create()
  try {
    $generator.GetBytes($bytes)
  } finally {
    $generator.Dispose()
  }
  return [BitConverter]::ToString($bytes).Replace('-', '').ToLowerInvariant()
}

function Get-VaultSecret {
  param([Parameter(Mandatory = $true)][string]$Path)

  try {
    $response = Invoke-RestMethod `
      -Method Get `
      -Uri "$vaultAddress/v1/secret/data/$Path" `
      -Headers @{ 'X-Vault-Token' = $env:VAULT_TOKEN } `
      -ErrorAction Stop
    return $response.data.data
  } catch {
    $statusCode = 0
    if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
      $statusCode = [int]$_.Exception.Response.StatusCode
    }
    if ($statusCode -eq 404) {
      return $null
    }
    throw
  }
}

function Write-VaultSecret {
  param(
    [Parameter(Mandatory = $true)][string]$Path,
    [Parameter(Mandatory = $true)][hashtable]$Data
  )

  $body = @{ data = $Data } | ConvertTo-Json -Depth 5 -Compress
  $null = Invoke-RestMethod `
    -Method Post `
    -Uri "$vaultAddress/v1/secret/data/$Path" `
    -Headers @{ 'X-Vault-Token' = $env:VAULT_TOKEN } `
    -ContentType 'application/json' `
    -Body $body `
    -ErrorAction Stop
}

function Set-RootEnvValue {
  param(
    [Parameter(Mandatory = $true)][string]$Name,
    [Parameter(Mandatory = $true)][string]$Value
  )

  $envPath = Join-Path $repositoryRoot '.env'
  $existingLines = if (Test-Path $envPath) {
    [System.IO.File]::ReadAllLines($envPath)
  } else {
    @()
  }
  $updatedLines = [System.Collections.Generic.List[string]]::new()
  $pattern = '^\s*' + [regex]::Escape($Name) + '='
  $replaced = $false

  foreach ($line in $existingLines) {
    if ($line -match $pattern) {
      if (-not $replaced) {
        $updatedLines.Add("$Name=$Value")
        $replaced = $true
      }
    } else {
      $updatedLines.Add($line)
    }
  }
  if (-not $replaced) {
    $updatedLines.Add("$Name=$Value")
  }

  $encoding = [System.Text.UTF8Encoding]::new($false)
  [System.IO.File]::WriteAllLines($envPath, $updatedLines.ToArray(), $encoding)
  Protect-LocalPath -Path $envPath
}

Push-Location $repositoryRoot
try {
  $env:VAULT_ADDR = $vaultAddress
  New-Item -ItemType Directory -Force -Path $credentialsDirectory | Out-Null
  Protect-LocalPath -Path $credentialsDirectory -Directory

  foreach ($name in $mysqlEnvironmentNames) {
    [Environment]::SetEnvironmentVariable(
      $name,
      'vault-bootstrap-placeholder',
      'Process'
    )
  }

  & docker compose up -d vault
  if ($LASTEXITCODE -ne 0) {
    throw 'Could not start the Vault container.'
  }

  $sealStatus = $null
  $lastReadinessError = $null
  for ($attempt = 0; $attempt -lt 60; $attempt++) {
    try {
      $sealStatus = Invoke-RestMethod `
        -Method Get `
        -Uri "$vaultAddress/v1/sys/seal-status" `
        -TimeoutSec 2 `
        -ErrorAction Stop
      break
    } catch {
      $lastReadinessError = $_.Exception.Message
      Start-Sleep -Seconds 1
    }
  }
  if ($null -eq $sealStatus) {
    throw "Vault did not become available at http://localhost:8200. Last error: $lastReadinessError"
  }

  if (-not $sealStatus.initialized) {
    if (Test-Path $credentialsPath) {
      throw 'Vault is uninitialized but local recovery credentials exist. Check the vault_data volume before proceeding.'
    }

    $initOutput = & docker compose exec -T -e VAULT_ADDR vault vault operator init -key-shares=5 -key-threshold=3 -format=json
    if ($LASTEXITCODE -ne 0) {
      throw 'Vault initialization failed.'
    }
    $initData = ($initOutput -join "`n") | ConvertFrom-Json
    $credentials = [pscustomobject]@{
      unseal_keys_b64 = @($initData.unseal_keys_b64)
      root_token = $initData.root_token
      role_id = ''
      secret_id = ''
    }
    Save-Credentials -Credentials $credentials
    $sealStatus = [pscustomobject]@{ initialized = $true; sealed = $true }
  } elseif (Test-Path $credentialsPath) {
    $credentials = Get-Content -Raw -Path $credentialsPath | ConvertFrom-Json
  } else {
    throw 'Vault is already initialized, but .vault-local/credentials.json is missing. Restore your recovery credentials before continuing.'
  }

  if (-not $credentials.root_token -or @($credentials.unseal_keys_b64).Count -lt 3) {
    throw 'The local Vault recovery file is incomplete.'
  }

  if ($sealStatus.sealed) {
    foreach ($unsealKey in @($credentials.unseal_keys_b64) | Select-Object -First 3) {
      $body = @{ key = $unsealKey } | ConvertTo-Json -Compress
      $sealStatus = Invoke-RestMethod `
        -Method Post `
        -Uri "$vaultAddress/v1/sys/unseal" `
        -ContentType 'application/json' `
        -Body $body
      if (-not $sealStatus.sealed) {
        break
      }
    }
  }
  if ($sealStatus.sealed) {
    throw 'Vault remains sealed after submitting three unseal shares.'
  }

  $env:VAULT_TOKEN = $credentials.root_token
  $secretMounts = (Invoke-VaultCli -VaultArgs @('secrets', 'list', '-format=json')) | ConvertFrom-Json
  if ($secretMounts.PSObject.Properties.Name -notcontains 'secret/') {
    Invoke-VaultCli -VaultArgs @('secrets', 'enable', '-path=secret', 'kv-v2') | Out-Null
  }

  $authMethods = (Invoke-VaultCli -VaultArgs @('auth', 'list', '-format=json')) | ConvertFrom-Json
  if ($authMethods.PSObject.Properties.Name -notcontains 'approle/') {
    Invoke-VaultCli -VaultArgs @('auth', 'enable', 'approle') | Out-Null
  }

  Invoke-VaultCli -VaultArgs @(
    'policy',
    'write',
    'backend-secrets',
    '/vault/policies/backend-secrets.hcl'
  ) | Out-Null
  Invoke-VaultCli -VaultArgs @(
    'write',
    'auth/approle/role/messagerie-backend',
    'token_policies=backend-secrets',
    'token_ttl=1h',
    'token_max_ttl=4h',
    'secret_id_ttl=0',
    'secret_id_num_uses=0'
  ) | Out-Null

  $databaseSecret = Get-VaultSecret -Path 'messagerie/database'
  if ($null -eq $databaseSecret) {
    $databaseSecret = @{
      database_name = 'msgrsa_db'
      username = 'db_user'
      password = New-RandomSecret
    }
    Write-VaultSecret -Path 'messagerie/database' -Data $databaseSecret
  }

  $mysqlRootSecret = Get-VaultSecret -Path 'messagerie/mysql-root'
  if ($null -eq $mysqlRootSecret) {
    $mysqlRootSecret = @{ password = New-RandomSecret }
    Write-VaultSecret -Path 'messagerie/mysql-root' -Data $mysqlRootSecret
  }

  if (
    -not $databaseSecret.database_name -or
    -not $databaseSecret.username -or
    -not $databaseSecret.password -or
    -not $mysqlRootSecret.password
  ) {
    throw 'Vault database credentials are incomplete.'
  }

  $env:MYSQL_DATABASE = $databaseSecret.database_name
  $env:MYSQL_USER = $databaseSecret.username
  $env:MYSQL_PASSWORD = $databaseSecret.password
  $env:MYSQL_ROOT_PASSWORD = $mysqlRootSecret.password

  $roleId = Invoke-VaultCli -VaultArgs @(
    'read',
    '-field=role_id',
    'auth/approle/role/messagerie-backend/role-id'
  )
  if ($credentials.role_id -ne $roleId -or -not $credentials.secret_id) {
    $credentials.role_id = $roleId
    $credentials.secret_id = Invoke-VaultCli -VaultArgs @(
      'write',
      '-f',
      '-field=secret_id',
      'auth/approle/role/messagerie-backend/secret-id'
    )
    Save-Credentials -Credentials $credentials
  }

  Set-RootEnvValue -Name 'VAULT_ROLE_ID' -Value $credentials.role_id
  Set-RootEnvValue -Name 'VAULT_SECRET_ID' -Value $credentials.secret_id

  & docker compose up -d --build
  if ($LASTEXITCODE -ne 0) {
    throw 'Vault is ready, but the backend did not start.'
  }

  Write-Host 'Vault is unsealed and the backend has been started.'
  Write-Host 'Keep .vault-local/credentials.json private and back it up securely.'
} finally {
  if ($null -eq $previousVaultToken) {
    Remove-Item Env:VAULT_TOKEN -ErrorAction SilentlyContinue
  } else {
    $env:VAULT_TOKEN = $previousVaultToken
  }
  if ($null -eq $previousVaultAddress) {
    Remove-Item Env:VAULT_ADDR -ErrorAction SilentlyContinue
  } else {
    $env:VAULT_ADDR = $previousVaultAddress
  }
  foreach ($name in $mysqlEnvironmentNames) {
    if ($null -eq $previousMysqlEnvironment[$name]) {
      Remove-Item "Env:$name" -ErrorAction SilentlyContinue
    } else {
      [Environment]::SetEnvironmentVariable(
        $name,
        $previousMysqlEnvironment[$name],
        'Process'
      )
    }
  }
  Pop-Location
}
