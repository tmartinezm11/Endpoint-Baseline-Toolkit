<#
.SYNOPSIS
    Captura una linea base (baseline) de seguridad de un endpoint Windows.
.DESCRIPTION
    Recolecta procesos activos (con ruta, linea de comandos y hash SHA256),
    servicios de terceros, tareas programadas no-Microsoft, claves Run/RunOnce,
    conexiones TCP activas y usuarios/administradores locales.
.PARAMETER OutputDir
    Directorio donde se guardara el snapshot JSON.
.EXAMPLE
    .\src\Get-EndpointBaseline.ps1 -OutputDir ".\snapshots"
#>

[CmdletBinding()]
param (
    [string]$OutputDir = ".\snapshots"
)

$ErrorActionPreference = "SilentlyContinue"

if (-not (Test-Path -Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir | Out-Null
}

$Timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$FileTimestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)

Write-Host "[*] Iniciando recoleccion de baseline en $env:COMPUTERNAME (Admin: $IsAdmin)..." -ForegroundColor Cyan

# 1. PROCESOS EN EJECUCION
Write-Host "[+] Recolectando procesos activos y calculando hashes SHA256..." -ForegroundColor Gray
$Processes = Get-CimInstance -ClassName Win32_Process | ForEach-Object {
    $Hash = $null
    if ($_.ExecutablePath -and (Test-Path -Path $_.ExecutablePath)) {
        $Hash = (Get-FileHash -Path $_.ExecutablePath -Algorithm SHA256).Hash
    }

    [PSCustomObject]@{
        PID            = $_.ProcessId
        ParentPID      = $_.ParentProcessId
        Name           = $_.Name
        ExecutablePath = $_.ExecutablePath
        CommandLine    = $_.CommandLine
        SHA256         = $Hash
    }
}

# 2. SERVICIOS NO-MICROSOFT
Write-Host "[+] Recolectando servicios de terceros..." -ForegroundColor Gray
$Services = Get-CimInstance -ClassName Win32_Service | Where-Object {
    $_.PathName -and ($_.PathName -notmatch "C:\\Windows\\System32\\")
} | ForEach-Object {
    [PSCustomObject]@{
        Name        = $_.Name
        DisplayName = $_.DisplayName
        State       = $_.State
        StartMode   = $_.StartMode
        PathName    = $_.PathName
        StartName   = $_.StartName
    }
}

# 3. TAREAS PROGRAMADAS NO-MICROSOFT
Write-Host "[+] Recolectando tareas programadas..." -ForegroundColor Gray
$ScheduledTasks = Get-ScheduledTask | Where-Object {
    $_.TaskPath -notlike "\Microsoft\*"
} | ForEach-Object {
    $ActionExec = ($_.Actions | ForEach-Object { "$($_.Execute) $($_.Arguments)".Trim() }) -join " | "
    [PSCustomObject]@{
        TaskName = $_.TaskName
        TaskPath = $_.TaskPath
        State    = $_.State.ToString()
        Actions  = $ActionExec
    }
}

# 4. CLAVES DE ARRANQUE DEL REGISTRO (RUN / RUNONCE)
Write-Host "[+] Recolectando claves de persistencia Run/RunOnce..." -ForegroundColor Gray
$RunPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
)

$PSMetadataProps = @("PSPath", "PSParentPath", "PSChildName", "PSDrive", "PSProvider")
$RegistryRunKeys = foreach ($Path in $RunPaths) {
    if (Test-Path -Path $Path) {
        $Props = Get-ItemProperty -Path $Path
        $Props.PSObject.Properties | Where-Object { $_.Name -notin $PSMetadataProps } | ForEach-Object {
            [PSCustomObject]@{
                RegistryPath = $Path
                EntryName    = $_.Name
                Command      = $_.Value
            }
        }
    }
}

# 5. CONEXIONES TCP ACTIVAS Y PUERTOS EN ESCUCHA
Write-Host "[+] Recolectando conexiones TCP y puertos en escucha..." -ForegroundColor Gray
$ProcessMap = @{}
Get-Process | ForEach-Object { $ProcessMap[$_.Id] = $_.ProcessName }

$NetworkConnections = Get-NetTCPConnection | Where-Object {
    $_.State -in @("Listen", "Established")
} | ForEach-Object {
    [PSCustomObject]@{
        State         = $_.State.ToString()
        LocalAddress  = $_.LocalAddress
        LocalPort     = $_.LocalPort
        RemoteAddress = $_.RemoteAddress
        RemotePort    = $_.RemotePort
        OwningPID     = $_.OwningProcess
        ProcessName   = $ProcessMap[$_.OwningProcess]
    }
}

# 6. USUARIOS LOCALES Y MIEMBROS DE ADMINISTRADORES
Write-Host "[+] Recolectando usuarios locales y grupo Administradores..." -ForegroundColor Gray
$LocalUsers = Get-LocalUser | ForEach-Object {
    [PSCustomObject]@{
        Name    = $_.Name
        Enabled = $_.Enabled
        SID     = $_.SID.Value
    }
}

$AdminGroup = Get-LocalGroup -SID "S-1-5-32-544"
$LocalAdmins = try {
    Get-LocalGroupMember -Group $AdminGroup.Name | ForEach-Object {
        [PSCustomObject]@{
            Name            = $_.Name
            ObjectClass     = $_.ObjectClass
            PrincipalSource = $_.PrincipalSource.ToString()
        }
    }
} catch {
    @()
}

$Baseline = [PSCustomObject]@{
    Metadata = [PSCustomObject]@{
        Hostname    = $env:COMPUTERNAME
        OSVersion   = (Get-CimInstance Win32_OperatingSystem).Caption
        Timestamp   = $Timestamp
        CollectedBy = "$env:USERDOMAIN\$env:USERNAME"
        IsAdmin     = $IsAdmin
    }
    Processes          = @($Processes)
    Services           = @($Services)
    ScheduledTasks     = @($ScheduledTasks)
    RegistryRunKeys    = @($RegistryRunKeys)
    NetworkConnections = @($NetworkConnections)
    LocalUsers         = @($LocalUsers)
    LocalAdmins        = @($LocalAdmins)
}

$OutputFile = Join-Path -Path $OutputDir -ChildPath "baseline_$($env:COMPUTERNAME)_$FileTimestamp.json"
$Baseline | ConvertTo-Json -Depth 5 | Out-File -FilePath $OutputFile -Encoding UTF8

Write-Host "[OK] Baseline guardado en: $OutputFile" -ForegroundColor Green