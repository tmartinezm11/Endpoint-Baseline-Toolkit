<#
.SYNOPSIS
    Genera un reporte HTML visual para analistas SOC a partir de un diff JSON.
.DESCRIPTION
    Convierte los hallazgos priorizados de Compare-Baseline.ps1 en un informe
    HTML autocontenido (sin dependencias externas) con sanitizacion HtmlEncode
    para prevenir inyeccion de codigo al visualizar artefactos sospechosos.
.PARAMETER DiffPath
    Ruta al archivo diff_*.json generado por Compare-Baseline.ps1.
.PARAMETER OutputDir
    Directorio donde se guardara el reporte HTML.
.EXAMPLE
    .\src\Export-SecurityReport.ps1 -DiffPath ".\reports\diff_HOST_20261217.json"
#>

[CmdletBinding()]
param (
    [Parameter(Mandatory = $true)]
    [string]$DiffPath,

    [string]$OutputDir = ".\reports"
)

if (-not (Test-Path -Path $DiffPath)) { throw "No se encuentra DiffPath: $DiffPath" }

if (-not (Test-Path -Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir | Out-Null
}

$DiffData = Get-Content -Path $DiffPath -Raw | ConvertFrom-Json
$Findings = @($DiffData.Findings | Where-Object { $_ })

# Conteos seguros por severidad para las tarjetas resumen (KPIs)
$TotalCount    = $Findings.Count
$CriticalCount = @($Findings | Where-Object { $_.Severity -eq "Critical" }).Count
$HighCount     = @($Findings | Where-Object { $_.Severity -eq "High" }).Count
$MediumCount   = @($Findings | Where-Object { $_.Severity -eq "Medium" }).Count
$LowCount      = @($Findings | Where-Object { $_.Severity -eq "Low" }).Count

# Sanitizacion de metadatos del snapshot
$SafeHost   = [System.Net.WebUtility]::HtmlEncode([string]$DiffData.Metadata.Hostname)
$SafeBaseTs = [System.Net.WebUtility]::HtmlEncode([string]$DiffData.Metadata.BaselineTimestamp)
$SafeCurrTs = [System.Net.WebUtility]::HtmlEncode([string]$DiffData.Metadata.CurrentTimestamp)
$SafeGenAt  = [System.Net.WebUtility]::HtmlEncode([string]$DiffData.Metadata.GeneratedAt)

# Construccion segura de las filas de hallazgos (mitigacion de Stored XSS)
$RowsHtml = if ($Findings.Count -eq 0) {
    "<tr><td colspan='5' style='text-align:center; padding:28px; color:#94a3b8;'>Sin desviaciones sospechosas respecto a la linea base (estado limpio).</td></tr>"
} else {
    ($Findings | ForEach-Object {
        $RawSev       = [string]$_.Severity
        $SevClass     = $RawSev.ToLower() -replace '[^a-z]', ''
        $SafeSev      = [System.Net.WebUtility]::HtmlEncode($RawSev.ToUpper())
        $SafeArtifact = [System.Net.WebUtility]::HtmlEncode([string]$_.Artifact)
        $SafeDetails  = [System.Net.WebUtility]::HtmlEncode([string]$_.Details)
        $SafeNote     = [System.Net.WebUtility]::HtmlEncode([string]$_.AnalystNote)
        $SafeTechID   = [System.Net.WebUtility]::HtmlEncode([string]$_.TechniqueID)
        $SafeTechName = [System.Net.WebUtility]::HtmlEncode([string]$_.TechniqueName)
        $SafeTactic   = [System.Net.WebUtility]::HtmlEncode([string]$_.Tactic)

@"
        <tr>
            <td><span class="badge badge-$SevClass">$SafeSev</span></td>
            <td>
                <div class="mitre-id">$SafeTechID</div>
                <div class="mitre-tactic">$SafeTactic</div>
                <div class="mitre-name">$SafeTechName</div>
            </td>
            <td class="artifact">$SafeArtifact</td>
            <td class="details"><code>$SafeDetails</code></td>
            <td class="note">$SafeNote</td>
        </tr>
"@
    }) -join "`n"
}

# Plantilla HTML autocontenida (CSS embebido, sin CDNs externos)
$HtmlContent = @"
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Endpoint Security Drift Report - $SafeHost</title>
<style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 32px; }
    .container { max-width: 1280px; margin: 0 auto; }
    .header { display: flex; justify-content: space-between; align-items: flex-start; border-bottom: 1px solid #334155; padding-bottom: 20px; margin-bottom: 24px; gap: 16px; }
    .header h1 { margin: 0 0 6px 0; font-size: 24px; color: #f8fafc; }
    .meta { font-size: 13px; color: #94a3b8; line-height: 1.6; }
    .kpi-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 16px; margin-bottom: 28px; }
    .kpi { background: #1e293b; border: 1px solid #334155; border-radius: 8px; padding: 16px 20px; }
    .kpi-label { font-size: 12px; text-transform: uppercase; letter-spacing: 0.05em; color: #94a3b8; }
    .kpi-val { font-size: 28px; font-weight: 700; margin-top: 4px; }
    .c-tot { color: #38bdf8; } .c-crit { color: #f87171; } .c-high { color: #fb923c; } .c-med { color: #facc15; } .c-low { color: #60a5fa; }
    table { width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; border: 1px solid #334155; }
    th { background: #0f172a; text-align: left; padding: 12px 16px; font-size: 12px; text-transform: uppercase; color: #94a3b8; border-bottom: 1px solid #334155; }
    td { padding: 14px 16px; border-bottom: 1px solid #334155; vertical-align: top; font-size: 13px; }
    tr:last-child td { border-bottom: none; }
    .badge { display: inline-block; padding: 4px 8px; border-radius: 4px; font-weight: 700; font-size: 11px; }
    .badge-critical { background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid #ef4444; }
    .badge-high { background: rgba(249, 115, 22, 0.2); color: #fb923c; border: 1px solid #f97316; }
    .badge-medium { background: rgba(234, 179, 8, 0.2); color: #facc15; border: 1px solid #eab308; }
    .badge-low { background: rgba(56, 189, 248, 0.2); color: #38bdf8; border: 1px solid #0ea5e9; }
    .mitre-id { font-weight: 700; color: #38bdf8; }
    .mitre-tactic { font-size: 11px; color: #94a3b8; text-transform: uppercase; margin-top: 2px; }
    .mitre-name { font-size: 12px; color: #cbd5e1; margin-top: 2px; }
    .artifact { font-weight: 600; color: #f8fafc; word-break: break-word; }
    .details code { background: #0f172a; padding: 6px 8px; border-radius: 4px; display: block; word-break: break-all; color: #a5b4fc; font-size: 12px; font-family: Consolas, Monaco, monospace; }
    .note { color: #cbd5e1; line-height: 1.45; }
    @media (max-width: 900px) { .kpi-grid { grid-template-columns: repeat(2, 1fr); } .header { flex-direction: column; } }
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <div>
            <h1>Endpoint Security Anomaly &amp; Drift Report</h1>
            <div class="meta">
                <strong>Host analizado:</strong> $SafeHost<br>
                <strong>Baseline (T0):</strong> $SafeBaseTs &nbsp;|&nbsp;
                <strong>Snapshot (T1):</strong> $SafeCurrTs
            </div>
        </div>
        <div class="meta" style="text-align:right;">
            <strong>Generado:</strong> $SafeGenAt<br>
            Endpoint Security Baseline Toolkit
        </div>
    </div>

    <div class="kpi-grid">
        <div class="kpi"><div class="kpi-label">Total Hallazgos</div><div class="kpi-val c-tot">$TotalCount</div></div>
        <div class="kpi"><div class="kpi-label">Critical</div><div class="kpi-val c-crit">$CriticalCount</div></div>
        <div class="kpi"><div class="kpi-label">High</div><div class="kpi-val c-high">$HighCount</div></div>
        <div class="kpi"><div class="kpi-label">Medium</div><div class="kpi-val c-med">$MediumCount</div></div>
        <div class="kpi"><div class="kpi-label">Low</div><div class="kpi-val c-low">$LowCount</div></div>
    </div>

    <table>
        <thead>
            <tr>
                <th style="width: 95px;">Severidad</th>
                <th style="width: 220px;">MITRE ATT&amp;CK</th>
                <th style="width: 200px;">Artefacto Detectado</th>
                <th>Evidencia Tecnica</th>
                <th style="width: 250px;">Guia de Triaje (Tier 2)</th>
            </tr>
        </thead>
        <tbody>
            $RowsHtml
        </tbody>
    </table>
</div>
</body>
</html>
"@

$FileTimestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$OutputFile = Join-Path -Path $OutputDir -ChildPath "report_$($DiffData.Metadata.Hostname)_$FileTimestamp.html"
$HtmlContent | Out-File -FilePath $OutputFile -Encoding UTF8

Write-Host "[OK] Reporte HTML generado en: $OutputFile" -ForegroundColor Green