<#
.SYNOPSIS
    Simula tecnicas benignas de persistencia, masquerading y ejecucion oculta.
.DESCRIPTION
    Crea 4 artefactos inofensivos en una VM de laboratorio para validar la
    deteccion de Compare-Baseline.ps1 (T1547.001, T1053.005, T1036.005 y T1059.001).
    Ejecutar unicamente en entornos de prueba propios.
.PARAMETER Cleanup
    Detiene los procesos de prueba y elimina todos los artefactos creados.
.EXAMPLE
    .\tests\Simulate-Persistence.ps1
    .\tests\Simulate-Persistence.ps1 -Cleanup
#>

[CmdletBinding()]
param (
    [switch]$Cleanup
)

$RunRegPath   = "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run"
$RunValueName = "LabTest_Updater"
$TaskName     = "LabTest_DailyHealthCheck"
$TempBinary   = "$env:TEMP\svchost_labtest.exe"
$SleepMarker  = "LabTest_BenignSleep"

if ($Cleanup) {
    Write-Host "[*] Limpiando artefactos de simulacion..." -ForegroundColor Cyan

    # 1. Detener binario falso en TEMP
    Stop-Process -Name "svchost_labtest" -Force -ErrorAction SilentlyContinue

    # 2. Detener unicamente el PowerShell oculto creado por esta prueba
    Get-CimInstance -ClassName Win32_Process -Filter "Name = 'powershell.exe'" |
        Where-Object { $_.CommandLine -like "*$SleepMarker*" -and $_.ProcessId -ne $PID } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }

    # 3. Borrar copia temporal, clave Run y tarea programada
    Remove-Item -Path $TempBinary -Force -ErrorAction SilentlyContinue
    Remove-ItemProperty -Path $RunRegPath -Name $RunValueName -ErrorAction SilentlyContinue
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue

    Write-Host "[OK] Entorno de laboratorio restaurado." -ForegroundColor Green
    exit
}

Write-Host "[*] Iniciando simulacion benigna de laboratorio..." -ForegroundColor Yellow

# 1. T1547.001 - Clave de autoarranque Run apuntando a notepad.exe
Set-ItemProperty -Path $RunRegPath -Name $RunValueName -Value "C:\Windows\System32\notepad.exe"
Write-Host "[+] Artefacto 1 creado: Clave Run '$RunValueName' (T1547.001)" -ForegroundColor Gray

# 2. T1053.005 - Tarea programada no-Microsoft (se programa 12 h a futuro)
$Action  = New-ScheduledTaskAction -Execute "cmd.exe" -Argument "/c echo benign_lab_test"
$Trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddHours(12)
Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Force | Out-Null
Write-Host "[+] Artefacto 2 creado: Tarea programada '$TaskName' (T1053.005)" -ForegroundColor Gray

# 3. T1036.005 - Masquerading (copia de PING.EXE como svchost_labtest.exe en TEMP)
Copy-Item -Path "C:\Windows\System32\PING.EXE" -Destination $TempBinary -Force
Start-Process -FilePath $TempBinary -ArgumentList "-n", "600", "127.0.0.1" -WindowStyle Minimized
Start-Sleep -Milliseconds 500
if (Get-Process -Name "svchost_labtest" -ErrorAction SilentlyContinue) {
    Write-Host "[+] Artefacto 3 activo: '$TempBinary' en ejecucion (T1036.005)" -ForegroundColor Gray
} else {
    Write-Warning "El proceso svchost_labtest no quedo activo (comprueba si Defender lo bloqueo)."
}

# 4. T1059.001 - PowerShell con -WindowStyle Hidden ejecutando una pausa benigna
Start-Process -FilePath "powershell.exe" -ArgumentList @("-NoProfile", "-WindowStyle", "Hidden", "-Command", "Write-Output '$SleepMarker'; Start-Sleep -Seconds 600")
Start-Sleep -Milliseconds 500
Write-Host "[+] Artefacto 4 activo: PowerShell oculto benigno (T1059.001)" -ForegroundColor Gray

Write-Host "[!] Simulacion activa. Captura ahora el snapshot T1 con Get-EndpointBaseline.ps1." -ForegroundColor Yellow