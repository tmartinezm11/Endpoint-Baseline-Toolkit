<#
.SYNOPSIS
    Compara dos snapshots JSON y detecta desviaciones mapeadas a MITRE ATT&CK.
.DESCRIPTION
    Evalua cambios entre un estado base limpio (BaselinePath) y un estado
    posterior (CurrentPath), aplica filtros de reduccion de ruido y genera
    un reporte JSON estructurado con hallazgos priorizados por severidad.
.PARAMETER BaselinePath
    Ruta al snapshot JSON limpio (T0).
.PARAMETER CurrentPath
    Ruta al snapshot JSON actual (T1).
.PARAMETER MitreMapPath
    Ruta al diccionario MitreMapping.psd1.
.PARAMETER OutputDir
    Directorio donde se guardara el archivo JSON de hallazgos.
.EXAMPLE
    .\src\Compare-Baseline.ps1 -BaselinePath ".\snapshots\clean.json" -CurrentPath ".\snapshots\after.json"
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $true)]
    [string]$BaselinePath,

    [Parameter(Mandatory = $true)]
    [string]$CurrentPath,

    [string]$MitreMapPath = "$PSScriptRoot\MitreMapping.psd1",

    [string]$OutputDir = ".\reports"
)

if (-not (Test-Path -Path $BaselinePath)) { throw "No se encuentra BaselinePath: $BaselinePath" }
if (-not (Test-Path -Path $CurrentPath))  { throw "No se encuentra CurrentPath: $CurrentPath" }
if (-not (Test-Path -Path $MitreMapPath)) { throw "No se encuentra MitreMapPath: $MitreMapPath" }

if (-not (Test-Path -Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir | Out-Null
}

$Baseline = Get-Content -Path $BaselinePath -Raw | ConvertFrom-Json
$Current  = Get-Content -Path $CurrentPath -Raw | ConvertFrom-Json
$MitreMap = Import-PowerShellDataFile -Path $MitreMapPath

$Findings = New-Object System.Collections.Generic.List[PSObject]

function Add-Finding {
    param (
        [string]$RuleKey,
        [string]$Artifact,
        [string]$Details
    )
    if (-not $MitreMap.ContainsKey($RuleKey)) {
        Write-Warning "Regla no encontrada en MitreMapping.psd1: $RuleKey"
        return
    }
    $Rule = $MitreMap[$RuleKey]
    $Findings.Add([PSCustomObject]@{
        Severity      = $Rule.Severity
        RuleKey       = $RuleKey
        Tactic        = $Rule.Tactic
        TechniqueID   = $Rule.TechniqueID
        TechniqueName = $Rule.TechniqueName
        Artifact      = $Artifact
        Details       = $Details
        AnalystNote   = $Rule.AnalystNote
    })
}

Write-Host "[*] Comparando snapshots..." -ForegroundColor Cyan
Write-Host "    Baseline (T0): $($Baseline.Metadata.Timestamp)" -ForegroundColor Gray
Write-Host "    Actual   (T1): $($Current.Metadata.Timestamp)" -ForegroundColor Gray

# 1. COMPARAR CLAVES RUN / RUNONCE (T1547.001)
$BaseRunMap = @{}
foreach ($item in @($Baseline.RegistryRunKeys)) {
    if (-not $item -or -not $item.RegistryPath -or -not $item.EntryName) { continue }
    $Key = "$($item.RegistryPath)|$($item.EntryName)"
    $BaseRunMap[$Key] = $item.Command
}
foreach ($item in @($Current.RegistryRunKeys)) {
    if (-not $item -or -not $item.RegistryPath -or -not $item.EntryName) { continue }
    $Key = "$($item.RegistryPath)|$($item.EntryName)"
    if (-not $BaseRunMap.ContainsKey($Key)) {
        Add-Finding -RuleKey "NewRegistryRunKey" -Artifact "$($item.EntryName)" -Details "Ruta: $($item.RegistryPath) | Comando: $($item.Command)"
    } elseif ($BaseRunMap[$Key] -ne $item.Command) {
        Add-Finding -RuleKey "ModifiedRegistryRunKey" -Artifact "$($item.EntryName)" -Details "Ruta: $($item.RegistryPath) | Antes: $($BaseRunMap[$Key]) -> Ahora: $($item.Command)"
    }
}

# 2. COMPARAR SERVICIOS NO-MICROSOFT (T1543.003 / T1574.011)
$BaseSvcMap = @{}
foreach ($svc in @($Baseline.Services)) {
    if (-not $svc -or -not $svc.Name) { continue }
    $BaseSvcMap[$svc.Name] = $svc.PathName
}
foreach ($svc in @($Current.Services)) {
    if (-not $svc -or -not $svc.Name) { continue }
    if (-not $BaseSvcMap.ContainsKey($svc.Name)) {
        Add-Finding -RuleKey "NewService" -Artifact "$($svc.Name) ($($svc.DisplayName))" -Details "Binario: $($svc.PathName) | StartMode: $($svc.StartMode) | Cuenta: $($svc.StartName)"
    } elseif ($BaseSvcMap[$svc.Name] -ne $svc.PathName) {
        Add-Finding -RuleKey "ModifiedServiceBinary" -Artifact "$($svc.Name)" -Details "Antes: $($BaseSvcMap[$svc.Name]) -> Ahora: $($svc.PathName)"
    }
}

# 3. COMPARAR TAREAS PROGRAMADAS (T1053.005)
$BaseTaskSet = @{}
foreach ($task in @($Baseline.ScheduledTasks)) {
    if (-not $task -or -not $task.TaskName) { continue }
    $BaseTaskSet["$($task.TaskPath)$($task.TaskName)"] = $true
}
foreach ($task in @($Current.ScheduledTasks)) {
    if (-not $task -or -not $task.TaskName) { continue }
    $FullTask = "$($task.TaskPath)$($task.TaskName)"
    if (-not $BaseTaskSet.ContainsKey($FullTask)) {
        Add-Finding -RuleKey "NewScheduledTask" -Artifact "$FullTask" -Details "Accion: $($task.Actions) | Estado: $($task.State)"
    }
}

# 4. COMPARAR ADMINISTRADORES Y USUARIOS LOCALES (T1098 / T1136.001)
$BaseAdminSet = @{}
foreach ($admin in @($Baseline.LocalAdmins)) {
    if (-not $admin -or -not $admin.Name) { continue }
    $BaseAdminSet[$admin.Name] = $true
}
foreach ($admin in @($Current.LocalAdmins)) {
    if (-not $admin -or -not $admin.Name) { continue }
    if (-not $BaseAdminSet.ContainsKey($admin.Name)) {
        Add-Finding -RuleKey "NewLocalAdmin" -Artifact "$($admin.Name)" -Details "Clase: $($admin.ObjectClass) | Origen: $($admin.PrincipalSource)"
    }
}

$BaseUserSet = @{}
foreach ($user in @($Baseline.LocalUsers)) {
    if (-not $user -or -not $user.SID) { continue }
    $BaseUserSet[$user.SID] = $true
}
foreach ($user in @($Current.LocalUsers)) {
    if (-not $user -or -not $user.SID) { continue }
    if (-not $BaseUserSet.ContainsKey($user.SID)) {
        Add-Finding -RuleKey "NewLocalUser" -Artifact "$($user.Name)" -Details "SID: $($user.SID) | Habilitado: $($user.Enabled)"
    }
}

# 5. COMPARAR CONEXIONES TCP (T1571 / T1071.001)
$BaseListenSet = @{}
$BaseEstabSet  = @{}
foreach ($conn in @($Baseline.NetworkConnections)) {
    if (-not $conn) { continue }
    if ($conn.State -eq "Listen") {
        $BaseListenSet["$($conn.LocalPort)|$($conn.ProcessName)"] = $true
    } elseif ($conn.State -eq "Established") {
        $BaseEstabSet["$($conn.RemoteAddress):$($conn.RemotePort)|$($conn.ProcessName)"] = $true
    }
}

foreach ($conn in @($Current.NetworkConnections)) {
    if (-not $conn) { continue }
    if ($conn.State -eq "Listen") {
        $Key = "$($conn.LocalPort)|$($conn.ProcessName)"
        if (-not $BaseListenSet.ContainsKey($Key)) {
            Add-Finding -RuleKey "NewListeningPort" -Artifact "Puerto TCP $($conn.LocalPort) ($($conn.ProcessName))" -Details "Bind: $($conn.LocalAddress):$($conn.LocalPort) | PID: $($conn.OwningPID)"
        }
    } elseif ($conn.State -eq "Established") {
        # Excluir trafico loopback local (la propia maquina hablando consigo misma)
        if ($conn.RemoteAddress -notin @("127.0.0.1", "::1", "0.0.0.0", "::")) {
            $Key = "$($conn.RemoteAddress):$($conn.RemotePort)|$($conn.ProcessName)"
            if (-not $BaseEstabSet.ContainsKey($Key)) {
                Add-Finding -RuleKey "NewOutboundConnection" -Artifact "$($conn.ProcessName) -> $($conn.RemoteAddress):$($conn.RemotePort)" -Details "Local: $($conn.LocalAddress):$($conn.LocalPort) | PID: $($conn.OwningPID)"
            }
        }
    }
}

# 6. COMPARAR PROCESOS CON REDUCCION DE RUIDO (T1059.001 / T1036.005)
$BaseProcSet = @{}
foreach ($proc in @($Baseline.Processes)) {
    if (-not $proc -or -not $proc.Name) { continue }
    $BaseProcSet["$($proc.Name)|$($proc.ExecutablePath)|$($proc.CommandLine)"] = $true
}

$SuspiciousPathsRegex = "\\(Temp|AppData|Public|ProgramData|Downloads)\\"
$SuspiciousCliRegex   = "(?i)(-enc|-EncodedCommand|FromBase64String|Invoke-Expression|\bIEX\b|DownloadString|Net\.WebClient|-WindowStyle\s+Hidden)"

foreach ($proc in @($Current.Processes)) {
    if (-not $proc -or -not $proc.Name) { continue }
    $ProcKey = "$($proc.Name)|$($proc.ExecutablePath)|$($proc.CommandLine)"
    if (-not $BaseProcSet.ContainsKey($ProcKey)) {
        if ($proc.CommandLine -and ($proc.CommandLine -match $SuspiciousCliRegex)) {
            Add-Finding -RuleKey "SuspiciousCommandLine" -Artifact "$($proc.Name) (PID $($proc.PID))" -Details "CLI: $($proc.CommandLine) | SHA256: $($proc.SHA256)"
        } elseif ($proc.ExecutablePath -and ($proc.ExecutablePath -match $SuspiciousPathsRegex)) {
            Add-Finding -RuleKey "SuspiciousProcessPath" -Artifact "$($proc.Name) (PID $($proc.PID))" -Details "Ruta: $($proc.ExecutablePath) | CLI: $($proc.CommandLine) | SHA256: $($proc.SHA256)"
        }
    }
}

# Ordenar hallazgos de mayor a menor severidad
$SeverityWeight = @{ "Critical" = 1; "High" = 2; "Medium" = 3; "Low" = 4 }
$SortedFindings = @($Findings | Sort-Object { $SeverityWeight[$_.Severity] })

$DiffReport = [PSCustomObject]@{
    Metadata = [PSCustomObject]@{
        Hostname          = $Current.Metadata.Hostname
        BaselineTimestamp = $Baseline.Metadata.Timestamp
        CurrentTimestamp  = $Current.Metadata.Timestamp
        GeneratedAt       = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        TotalFindings     = $SortedFindings.Count
    }
    Findings = $SortedFindings
}

$FileTimestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$OutputFile = Join-Path -Path $OutputDir -ChildPath "diff_$($Current.Metadata.Hostname)_$FileTimestamp.json"
$DiffReport | ConvertTo-Json -Depth 5 | Out-File -FilePath $OutputFile -Encoding UTF8

if ($SortedFindings.Count -eq 0) {
    Write-Host "[OK] No se detectaron desviaciones sospechosas respecto a la linea base." -ForegroundColor Green
} else {
    Write-Host "[!] Se detectaron $($SortedFindings.Count) anomalias:" -ForegroundColor Yellow
    $SortedFindings | Format-Table Severity, TechniqueID, Artifact -AutoSize
}

Write-Host "[OK] Resultados guardados en: $OutputFile" -ForegroundColor Green