# Endpoint Security Baseline & Anomaly Detection Toolkit

Toolkit modular desarrollado en **PowerShell nativo** (sin dependencias externas ni licencias) para capturar el estado base (*known-good baseline*) de un endpoint Windows, detectar desviaciones de configuración o persistencia y generar reportes de triaje mapeados a **MITRE ATT&CK**.

## Por qué construí esto

Los agentes EDR comerciales detectan amenazas comparando el comportamiento del endpoint contra una línea base conocida, pero suelen operar como una caja negra. Construí este toolkit desde cero para comprender los artefactos exactos que los atacantes modifican tras obtener acceso inicial en Windows (claves `Run/RunOnce`, servicios, tareas programadas, privilegios locales, sockets TCP y ejecución desde directorios escribibles) y aprender a diseñar reglas de detección con reducción de falsos positivos.

## Arquitectura y flujo de trabajo

`Get-EndpointBaseline.ps1` (Snapshot T0 y T1 en JSON) → `Compare-Baseline.ps1` + `MitreMapping.psd1` (Motor de diferencias y enriquecimiento MITRE) → `Export-SecurityReport.ps1` (Informe HTML SOC Tier 2)

```text
Endpoint-Baseline-Toolkit/
├── src/
│   ├── Get-EndpointBaseline.ps1      # Recolección de telemetría (CIM, Registro, red, cuentas)
│   ├── MitreMapping.psd1             # Diccionario desacoplado de reglas MITRE ATT&CK
│   ├── Compare-Baseline.ps1          # Motor de detección de diferencias y tuning de ruido
│   └── Export-SecurityReport.ps1     # Generador de reporte HTML offline con HtmlEncode
├── tests/
│   └── Simulate-Persistence.ps1      # Simulación benigna y reversible (-Cleanup)
├── docs/                             # Evidencias visuales de pruebas en laboratorio
├── snapshots/                        # Ignorado en Git (telemetría local)
└── reports/                          # Ignorado en Git (diffs e informes locales)
```

## Cobertura de detección (MITRE ATT&CK)

| Regla / Artefacto | Táctica | Técnica | ID | Severidad |
| :--- | :--- | :--- | :--- | :--- |
| Nueva clave Run / RunOnce | Persistence | Registry Run Keys / Startup Folder | `T1547.001` | High |
| Clave Run / RunOnce modificada | Persistence | Registry Run Keys / Startup Folder | `T1547.001` | Critical |
| Nuevo servicio no-Microsoft | Persistence | Create or Modify System Process: Windows Service | `T1543.003` | High |
| Binario de servicio modificado | Privilege Escalation | Services Registry Permissions Weakness | `T1574.011` | Critical |
| Nueva tarea programada | Persistence | Scheduled Task/Job: Scheduled Task | `T1053.005` | High |
| Nuevo miembro en Administradores | Privilege Escalation | Account Manipulation | `T1098` | Critical |
| Nuevo usuario local | Persistence | Create Account: Local Account | `T1136.001` | High |
| Nuevo puerto TCP en escucha | Command and Control | Non-Standard Port | `T1571` | Medium |
| Nueva conexión TCP saliente | Command and Control | Application Layer Protocol: Web Protocols | `T1071.001` | Medium |
| Línea de comandos sospechosa | Execution | Command and Scripting Interpreter: PowerShell | `T1059.001` | Critical |
| Proceso desde ruta escribible | Defense Evasion | Masquerading: Match Legitimate Name or Location | `T1036.005` | High |

### Decisiones de diseño destacadas
* **Compatibilidad multiidioma:** El grupo local Administradores se enumera mediante su SID universal (`S-1-5-32-544`), funcionando igual en Windows en español e inglés.
* **Desacoplamiento de reglas:** El mapeo MITRE reside en `MitreMapping.psd1` para editar severidades y notas de triaje sin tocar la lógica del comparador.
* **Reducción de ruido (*alert tuning*):** Los procesos nuevos solo generan alerta si se lanzan desde rutas escribibles por usuarios (`Temp`, `AppData`, `Public`, `ProgramData`, `Downloads`) o muestran argumentos típicos de ofuscación/evasión.
* **Seguridad en el reporte HTML:** Todo campo extraído del endpoint pasa por `WebUtility::HtmlEncode()` antes de insertarse en la plantilla, mitigando ataques de inyección HTML/XSS al abrir evidencias maliciosas.

## Inicio rápido (Windows / PowerShell como Administrador)

```powershell
git clone [https://github.com/](https://github.com/)<TU_USUARIO>/Endpoint-Baseline-Toolkit.git
cd Endpoint-Baseline-Toolkit
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass

# 1. Capturar baseline limpio (T0)
.\src\Get-EndpointBaseline.ps1
$t0 = (Get-ChildItem .\snapshots\baseline_*.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName

# 2. (Opcional, solo en VM de pruebas) Simular persistencia y masquerading benignos
.\tests\Simulate-Persistence.ps1
Start-Sleep -Seconds 2

# 3. Capturar snapshot posterior (T1)
.\src\Get-EndpointBaseline.ps1
$t1 = (Get-ChildItem .\snapshots\baseline_*.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName

# 4. Comparar snapshots y generar el informe HTML
.\src\Compare-Baseline.ps1 -BaselinePath $t0 -CurrentPath $t1
$diff = (Get-ChildItem .\reports\diff_*.json | Sort-Object LastWriteTime -Descending | Select-Object -First 1).FullName
.\src\Export-SecurityReport.ps1 -DiffPath $diff

# 5. Restaurar la VM eliminando artefactos de prueba
.\tests\Simulate-Persistence.ps1 -Cleanup
```

## Evidencia de detección en laboratorio

Ejecución de la simulación benigna en VM aislada (`T1059.001`, `T1547.001`, `T1053.005` y `T1036.005`):

![Detección en consola PowerShell](docs/cli-detection.png)

![Reporte HTML para analista SOC Tier 2](docs/html-report.png)

## Limitaciones conocidas y hoja de ruta

Al estar basado en comparación de *snapshots* puntuales, un artefacto creado y eliminado entre `T0` y `T1` no quedará reflejado en el *diff*. Para resolverlo en futuras iteraciones, las mejoras planificadas son:

* Script orquestador único (`Invoke-EndpointAudit.ps1`).
* Detección de persistencia sin archivos mediante **WMI Event Subscriptions** (`T1546.003`).
* Enriquecimiento opcional de hashes `SHA256` contra la API de **VirusTotal**.
* Integración con **Sysmon** / Event Logs de Windows para visibilidad temporal continua.

## Aviso legal y uso ético

Este proyecto se ha desarrollado exclusivamente con fines educativos y de ciberseguridad defensiva (*Blue Team*). Ejecuta las pruebas y simulaciones únicamente sobre máquinas virtuales propias o sistemas donde cuentes con autorización explícita.