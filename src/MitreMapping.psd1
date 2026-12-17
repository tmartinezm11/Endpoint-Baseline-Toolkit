@{
    NewRegistryRunKey = @{
        Tactic        = "Persistence"
        TechniqueID   = "T1547.001"
        TechniqueName = "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder"
        Severity      = "High"
        AnalystNote   = "Nueva entrada de autoarranque en el Registro. Verificar firma digital y reputacion del binario apuntado."
    }
    ModifiedRegistryRunKey = @{
        Tactic        = "Persistence"
        TechniqueID   = "T1547.001"
        TechniqueName = "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder"
        Severity      = "Critical"
        AnalystNote   = "Valor existente de clave Run modificado. Posible secuestro de persistencia legitima."
    }
    NewService = @{
        Tactic        = "Persistence"
        TechniqueID   = "T1543.003"
        TechniqueName = "Create or Modify System Process: Windows Service"
        Severity      = "High"
        AnalystNote   = "Nuevo servicio de terceros registrado. Revisar PathName, cuenta de ejecucion (LocalSystem) y hash."
    }
    ModifiedServiceBinary = @{
        Tactic        = "Privilege Escalation"
        TechniqueID   = "T1574.011"
        TechniqueName = "Hijack Execution Flow: Services Registry Permissions Weakness"
        Severity      = "Critical"
        AnalystNote   = "La ruta del ejecutable de un servicio existente ha cambiado. Alta probabilidad de persistencia o escalada."
    }
    NewScheduledTask = @{
        Tactic        = "Persistence"
        TechniqueID   = "T1053.005"
        TechniqueName = "Scheduled Task/Job: Scheduled Task"
        Severity      = "High"
        AnalystNote   = "Nueva tarea programada fuera de la ruta \Microsoft\. Inspeccionar accion, argumentos y disparadores."
    }
    NewLocalAdmin = @{
        Tactic        = "Privilege Escalation"
        TechniqueID   = "T1098"
        TechniqueName = "Account Manipulation: Local Administrator Group"
        Severity      = "Critical"
        AnalystNote   = "Nueva cuenta agregada al grupo Administradores (S-1-5-32-544). Validar autorizacion del cambio inmediatamente."
    }
    NewLocalUser = @{
        Tactic        = "Persistence"
        TechniqueID   = "T1136.001"
        TechniqueName = "Create Account: Local Account"
        Severity      = "High"
        AnalystNote   = "Nueva cuenta local creada en el endpoint. Posible backdoor de acceso persistente."
    }
    NewListeningPort = @{
        Tactic        = "Command and Control"
        TechniqueID   = "T1571"
        TechniqueName = "Non-Standard Port / Local Bind Shell"
        Severity      = "Medium"
        AnalystNote   = "Nuevo puerto TCP en estado LISTEN. Correlacionar el PID propietario con su binario en disco."
    }
    NewOutboundConnection = @{
        Tactic        = "Command and Control"
        TechniqueID   = "T1071.001"
        TechniqueName = "Application Layer Protocol: Web Protocols"
        Severity      = "Medium"
        AnalystNote   = "Nueva conexion saliente establecida hacia una IP externa. Verificar reputacion de la IP destino."
    }
    SuspiciousCommandLine = @{
        Tactic        = "Execution"
        TechniqueID   = "T1059.001"
        TechniqueName = "Command and Scripting Interpreter: PowerShell / Obfuscated CLI"
        Severity      = "Critical"
        AnalystNote   = "Proceso nuevo con parametros de ofuscacion o descarga en memoria (-enc, IEX, DownloadString)."
    }
    SuspiciousProcessPath = @{
        Tactic        = "Defense Evasion"
        TechniqueID   = "T1036.005"
        TechniqueName = "Masquerading: Match Legitimate Name or Location"
        Severity      = "High"
        AnalystNote   = "Ejecutable iniciado desde directorio escribible por usuario (Temp, AppData, Public, ProgramData)."
    }
}