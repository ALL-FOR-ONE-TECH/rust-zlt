#Requires -RunAsAdministrator
<#
.SYNOPSIS
    ZLT Complete Cleanup Script
    Removes ALL ZLT installs from this Windows machine.
    Run as Administrator.

.USAGE
    powershell -ExecutionPolicy Bypass -File ztl_cleanup.ps1
#>

$ErrorActionPreference = "SilentlyContinue"

Write-Host ""
Write-Host "=== ZLT CLEANUP ===" -ForegroundColor Red
Write-Host "Removing all ZLT traces from this system..."
Write-Host ""

# ============================================================
# 1. STOP AND DELETE ALL ZLT SERVICES
# ============================================================
Write-Host "[1] Stopping and deleting ZLT services..." -ForegroundColor Yellow

$SvcNames = @(
    "WindowsUpdateSvc","WindowsUpdateService","MicrosoftEdgeCrashHandler",
    "SystemDiagnosticsHub","WerFaultSecure","FontCache","ztl","ztl_svc","ZTLService"
)

foreach ($svc in $SvcNames) {
    $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($s) {
        Write-Host "  Found: $svc" -ForegroundColor Cyan
        Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 500
        sc.exe delete $svc | Out-Null
        Write-Host "  Deleted: $svc" -ForegroundColor Green
    }
}

# ============================================================
# 2. KILL ALL ZLT PROCESSES
# ============================================================
Write-Host ""
Write-Host "[2] Killing ZLT processes..." -ForegroundColor Yellow

Get-Process | Where-Object {
    $_.Name -match "^ztl" -or ($_.Path -and $_.Path -match "ztl")
} | ForEach-Object {
    Write-Host "  Killing PID $($_.Id): $($_.Name)" -ForegroundColor Cyan
    try { $_.Kill() } catch {}
}
Start-Sleep -Seconds 1

# ============================================================
# 3. DELETE ZLT BINARIES FROM ALL KNOWN DROP PATHS
# ============================================================
Write-Host ""
Write-Host "[3] Deleting ZLT binaries..." -ForegroundColor Yellow

$SearchPaths = @(
    "C:\Windows\System32",
    "C:\Windows\SysWOW64",
    "C:\ProgramData\Microsoft",
    "C:\Users\Public\Libraries",
    "C:\Windows"
)

$BinaryNames = @("ztl.exe","ztl_svc.exe")

foreach ($dir in $SearchPaths) {
    foreach ($name in $BinaryNames) {
        $path = Join-Path $dir $name
        if (Test-Path $path) {
            Write-Host "  Deleting: $path" -ForegroundColor Cyan
            attrib.exe -R -S -H $path | Out-Null
            Remove-Item $path -Force -ErrorAction SilentlyContinue
            if (-not (Test-Path $path)) {
                Write-Host "  Done: $path" -ForegroundColor Green
            } else {
                # Schedule delete on next reboot
                $sig = '[DllImport("kernel32.dll",CharSet=CharSet.Unicode)]public static extern bool MoveFileEx(string a,string b,int c);'
                $t = Add-Type -MemberDefinition $sig -Name "MFE" -Namespace "W32" -PassThru -ErrorAction SilentlyContinue
                if ($t) { $t::MoveFileEx($path,$null,4)|Out-Null; Write-Host "  Scheduled for reboot delete: $path" -ForegroundColor DarkYellow }
            }
        }
    }
}

# ============================================================
# 4. WIPE REGISTRY PERSISTENCE
# ============================================================
Write-Host ""
Write-Host "[4] Wiping registry persistence..." -ForegroundColor Yellow

$RunKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce"
)

$ZtlRunNames = @(
    "WindowsUpdate","RuntimeBroker","WmiPrvSE","MicrosoftEdgeUpdate",
    "SearchIndexer","audiodg","WindowsUpdateSvc","SystemDiagnosticsHub"
)

foreach ($key in $RunKeys) {
    if (Test-Path $key) {
        foreach ($val in $ZtlRunNames) {
            if (Get-ItemProperty -Path $key -Name $val -ErrorAction SilentlyContinue) {
                Write-Host "  Removing run key: $val" -ForegroundColor Cyan
                Remove-ItemProperty -Path $key -Name $val -Force
            }
        }
        # Remove any value whose data points to a ztl binary
        $props = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
        $props.PSObject.Properties | Where-Object { $_.Value -match "ztl" } | ForEach-Object {
            Write-Host "  Removing run key value: $($_.Name)" -ForegroundColor Cyan
            Remove-ItemProperty -Path $key -Name $_.Name -Force
        }
    }
}

# Defender exclusions
$ExclPath = "HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"
$ExclProc = "HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Processes"
foreach ($key in @($ExclPath, $ExclProc)) {
    if (Test-Path $key) {
        $props = Get-ItemProperty -Path $key -ErrorAction SilentlyContinue
        $props.PSObject.Properties | Where-Object { $_.Name -match "ztl" } | ForEach-Object {
            Write-Host "  Removing Defender exclusion: $($_.Name)" -ForegroundColor Cyan
            Remove-ItemProperty -Path $key -Name $_.Name -Force
        }
    }
}

# Payload depot GUID keys under HKCU\SOFTWARE\Microsoft
if (Test-Path "HKCU:\SOFTWARE\Microsoft") {
    Get-ChildItem "HKCU:\SOFTWARE\Microsoft" | Where-Object {
        $_.PSChildName -match "^\{[0-9a-fA-F\-]{36}\}$"
    } | ForEach-Object {
        Write-Host "  Removing depot key: $($_.PSChildName)" -ForegroundColor Cyan
        Remove-Item $_.PSPath -Recurse -Force
    }
}

# ============================================================
# 5. REMOVE WMI PERSISTENCE
# ============================================================
Write-Host ""
Write-Host "[5] Removing WMI persistence..." -ForegroundColor Yellow

try {
    Get-WMIObject -Namespace root\subscription -Class __EventFilter |
        Where-Object { $_.Name -match "ztl|WindowsUpdate|RuntimeBroker" } |
        ForEach-Object { Write-Host "  Removing WMI filter: $($_.Name)"; $_.Delete() }

    Get-WMIObject -Namespace root\subscription -Class CommandLineEventConsumer |
        Where-Object { $_.CommandLineTemplate -match "ztl" } |
        ForEach-Object { Write-Host "  Removing WMI consumer: $($_.Name)"; $_.Delete() }

    Get-WMIObject -Namespace root\subscription -Class __FilterToConsumerBinding |
        Where-Object { $_.Filter -match "ztl|WindowsUpdate|RuntimeBroker" } |
        ForEach-Object { Write-Host "  Removing WMI binding"; $_.Delete() }
} catch {}

# ============================================================
# 6. REMOVE SCHEDULED TASKS
# ============================================================
Write-Host ""
Write-Host "[6] Removing scheduled tasks..." -ForegroundColor Yellow

$TaskNames = @(
    "WindowsUpdateSvc","RuntimeBroker","MicrosoftEdgeUpdate",
    "SystemDiagnosticsHub","WerFaultSecure"
)

foreach ($task in $TaskNames) {
    if (Get-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue) {
        Write-Host "  Removing task: $task" -ForegroundColor Cyan
        Unregister-ScheduledTask -TaskName $task -Confirm:$false
    }
}

Get-ScheduledTask | ForEach-Object {
    if ($_.Actions | Where-Object { $_.Execute -match "ztl" }) {
        Write-Host "  Removing task: $($_.TaskName)" -ForegroundColor Cyan
        Unregister-ScheduledTask -TaskName $_.TaskName -Confirm:$false
    }
}

# ============================================================
# 7. CLEAR EVENT LOG ENTRIES
# ============================================================
Write-Host ""
Write-Host "[7] Clearing event logs..." -ForegroundColor Yellow

foreach ($log in @("System","Security","Application")) {
    try {
        $count = (Get-WinEvent -LogName $log -ErrorAction SilentlyContinue |
            Where-Object { $_.Message -match "ztl|WindowsUpdateSvc|ztl_svc" }).Count
        if ($count -gt 0) {
            Write-Host "  Found $count ZLT entries in $log — clearing" -ForegroundColor Cyan
            wevtutil.exe cl $log 2>&1 | Out-Null
        }
    } catch {}
}

# ============================================================
# 8. WIPE PREFETCH
# ============================================================
Write-Host ""
Write-Host "[8] Deleting Prefetch..." -ForegroundColor Yellow

Get-ChildItem "C:\Windows\Prefetch" -Filter "ZTL*.pf" -ErrorAction SilentlyContinue |
    ForEach-Object {
        Write-Host "  Removing: $($_.Name)" -ForegroundColor Cyan
        Remove-Item $_.FullName -Force
    }

# ============================================================
# 9. RESTORE FIREWALL
# ============================================================
Write-Host ""
Write-Host "[9] Restoring firewall..." -ForegroundColor Yellow

Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True -ErrorAction SilentlyContinue
netsh advfirewall set allprofiles state on 2>&1 | Out-Null
Remove-NetFirewallRule -DisplayName "Windows Update Service" -ErrorAction SilentlyContinue
Write-Host "  Firewall restored" -ForegroundColor Green

# ============================================================
# 10. RE-ENABLE DEFENDER
# ============================================================
Write-Host ""
Write-Host "[10] Re-enabling Defender..." -ForegroundColor Yellow

try {
    Set-MpPreference -DisableRealtimeMonitoring $false
    Set-MpPreference -DisableBehaviorMonitoring $false
    Set-MpPreference -DisableIOAVProtection $false
    Write-Host "  Defender restored" -ForegroundColor Green
} catch { Write-Host "  Could not restore Defender — manual action needed" -ForegroundColor DarkYellow }

# ============================================================
# DONE
# ============================================================
Write-Host ""
Write-Host "=== CLEANUP COMPLETE ===" -ForegroundColor Green
Write-Host "REBOOT RECOMMENDED." -ForegroundColor Yellow
Write-Host ""
