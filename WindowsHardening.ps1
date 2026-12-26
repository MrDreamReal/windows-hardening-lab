#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [ValidateSet("AuditOnly", "ApplySafe", "ExportGPO", "Rollback")]
    [string]$Mode = "AuditOnly",

    [ValidateSet("Auto", "GPO", "Intune")]
    [string]$Source = "Auto",

    [string]$TargetHost = $env:COMPUTERNAME,
    [string]$RepoRawBase = "https://raw.githubusercontent.com/scipag/HardeningKitty/master",
    [string]$MachineListName = "finding_list_0x6d69636b_machine.csv",
    [string]$UserListName = "finding_list_0x6d69636b_user.csv",
    [string]$OutputRoot = "C:\HardeningRuns",
    [string]$BackupFile = "",
    [string]$GpoName = "Win11-Hardening-Baseline",

    [string[]]$Severities = @("High", "Medium"),
    [switch]$IncludeUserScope,
    [switch]$SkipIntegrityCheck,
    [switch]$SkipRestorePoint = $true,
    [switch]$VerifyWinRM = $true,
    [switch]$EnableFirewallHardening,
    [switch]$ApplyAuditBaseline,

    [string[]]$ExcludeCategories = @("WinRM", "Remote"),
    [string[]]$ExcludeNames = @(
        "Deny access to this computer from the network",
        "Access this computer from the network",
        "Deny log on locally",
        "Restrict.*NTLM",
        "HardeningKitty-Block-"
    )
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

if ($RepoRawBase -notmatch '^https?://') {
    $RepoRawBase = "https://raw.githubusercontent.com/scipag/HardeningKitty/master"
}

function Normalize-Severities {
    param([string[]]$InputSev)
    $valid = @("High", "Medium", "Low")
    $out = @($InputSev | ForEach-Object { $_ -split "," } | ForEach-Object { $_.Trim() } | Where-Object { $_ -in $valid } | Select-Object -Unique)
    if ($out.Count -eq 0) { throw "Invalid -Severities. Allowed: High, Medium, Low." }
    return $out
}

function Get-HKScore {
    param([Parameter(Mandatory = $true)][array]$Rows)
    if (-not $Rows -or $Rows.Count -eq 0) { return $null }
    $maxPoints = $Rows.Count * 4.0
    $earned = 0.0
    foreach ($r in $Rows) {
        if ($r.TestResult -eq "Passed") { $earned += 4.0; continue }
        switch ($r.Severity) {
            "Low"    { $earned += 2.0 }
            "Medium" { $earned += 1.0 }
            default  { $earned += 0.0 }
        }
    }
    return [Math]::Round((($earned / $maxPoints) * 5.0) + 1.0, 2)
}

function Save-Utf8NoBom {
    param([string]$Path, [string]$Content)
    $clean = $Content.TrimStart([char]0xFEFF, [char]0x200B, "`r", "`n", " ", "`t")
    [System.IO.File]::WriteAllText($Path, $clean, (New-Object System.Text.UTF8Encoding($false)))
}

function Test-ExpectedHash {
    param([string]$FilePath, [object]$Manifest, [string]$RelativeKey)
    if ($SkipIntegrityCheck -or -not $Manifest) { return }
    if ($Manifest.PSObject.Properties.Name -contains $RelativeKey) {
        $expected = $Manifest.$RelativeKey
        if ($expected) {
            $actual = (Get-FileHash -Path $FilePath -Algorithm SHA256).Hash
            if ($actual -ne $expected.ToUpperInvariant()) {
                throw "SHA-256 mismatch for $RelativeKey (expected $expected, got $actual)"
            }
        }
    }
}

function Test-WinRMHealth {
    $svc = Get-Service -Name WinRM -ErrorAction SilentlyContinue
    $port = Test-NetConnection -ComputerName 127.0.0.1 -Port 5985 -WarningAction SilentlyContinue
    return [pscustomobject]@{
        ServiceStatus = if ($svc) { [string]$svc.Status } else { "Missing" }
        Port5985Open  = [bool]$port.TcpTestSucceeded
    }
}

function Invoke-SafeFirewallBaseline {
    Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True -DefaultInboundAction Block -DefaultOutboundAction Allow
    Enable-NetFirewallRule -DisplayGroup "Windows Remote Management" -ErrorAction SilentlyContinue
    if (-not (Get-NetFirewallRule -DisplayName "Allow-WinRM-5985-Admin" -ErrorAction SilentlyContinue)) {
        New-NetFirewallRule -DisplayName "Allow-WinRM-5985-Admin" -Direction Inbound -Action Allow -Protocol TCP -LocalPort 5985 -ErrorAction SilentlyContinue | Out-Null
    }
}

function Invoke-AuditBaseline {
    $subs = @(
        "Credential Validation",
        "Logon",
        "Account Lockout",
        "Process Creation",
        "Policy Change",
        "Sensitive Privilege Use"
    )
    foreach ($s in $subs) {
        auditpol /set /subcategory:"$s" /success:enable /failure:enable | Out-Null
    }
    auditpol /set /subcategory:"Logoff" /success:enable /failure:disable | Out-Null
}

function Repair-HardeningKittyModule {
    param([string]$ModulePath)
    $raw = Get-Content -Path $ModulePath -Raw
    $patched = $raw

    # Guard Set-NetFirewallRule calls against missing HardeningKitty-Block-* rules
    $patched = [regex]::Replace(
        $patched,
        '(?m)^([ \t]*)(Set-NetFirewallRule\s+-DisplayName\s+\$FwDisplayName[^\r\n]*)',
        '$1try { $2 } catch { Write-Verbose ("Skipped missing firewall rule: " + $FwDisplayName) }'
    )
    $patched = [regex]::Replace(
        $patched,
        '(?m)^([ \t]*)(Set-NetFirewallRule\s+-Name\s+[^\r\n]+)',
        '$1try { $2 } catch { Write-Verbose "Skipped missing firewall rule by name." }'
    )

    if ($patched -ne $raw) {
        Save-Utf8NoBom -Path $ModulePath -Content $patched
    }
}

$Severities = Normalize-Severities -InputSev $Severities
$Cs = Get-CimInstance -ClassName Win32_ComputerSystem
$IsDomainJoined = [bool]$Cs.PartOfDomain
$DomainOrWorkgroup = if ($IsDomainJoined) { $Cs.Domain } else { "WORKGROUP" }
$EffectiveSource = if ($Source -eq "Auto") { "GPO" } else { $Source }

$EffectiveExcludes = @($ExcludeCategories)
if (-not $EnableFirewallHardening) {
    $EffectiveExcludes += "Firewall"
}

$RunId  = Get-Date -Format "yyyyMMdd_HHmmss"
$RunDir = Join-Path $OutputRoot "$RunId`_$TargetHost"
New-Item -ItemType Directory -Path $RunDir -Force | Out-Null

$TmpRoot  = Join-Path $env:TEMP ("hk_" + [guid]::NewGuid().ToString("N"))
$ModDir   = Join-Path $TmpRoot "HardeningKitty"
$ListsDir = Join-Path $ModDir "lists"
New-Item -ItemType Directory -Path $ListsDir -Force | Out-Null

Start-Transcript -Path (Join-Path $RunDir "execution.log") -Force | Out-Null

try {
    Write-Host "`n=== Windows Hardening [$Mode] | Host: $TargetHost | Env: $DomainOrWorkgroup | Source: $EffectiveSource ===" -ForegroundColor Cyan

    $WinRMBefore = $null
    if ($VerifyWinRM) {
        $WinRMBefore = Test-WinRMHealth
        Write-Host "[PRE-CHECK] WinRM: $($WinRMBefore.ServiceStatus) | TCP 5985: $($WinRMBefore.Port5985Open)" -ForegroundColor Gray
    }

    $Manifest = $null
    try {
        $ManifestJson = (Invoke-WebRequest -Uri "$RepoRawBase/lists/manifest.json" -UseBasicParsing).Content
        $Manifest = $ManifestJson | ConvertFrom-Json
    }
    catch {
        Write-Warning "Manifest not fetched; continuing without SHA-256 verification."
    }

    $ModFile     = Join-Path $ModDir "HardeningKitty.psm1"
    $MachineList = Join-Path $ListsDir $MachineListName
    $UserList    = Join-Path $ListsDir $UserListName

    $ModResp = Invoke-WebRequest -Uri "$RepoRawBase/HardeningKitty.psm1" -UseBasicParsing
    $ModText = if ($ModResp.RawContentStream -and $ModResp.RawContentStream.Length -gt 0) {
        $ModResp.RawContentStream.Position = 0
        $sr = New-Object System.IO.StreamReader($ModResp.RawContentStream, [System.Text.Encoding]::UTF8, $true)
        $t = $sr.ReadToEnd(); $sr.Dispose(); $t
    } else { [string]$ModResp.Content }

    Save-Utf8NoBom -Path $ModFile -Content $ModText
    Repair-HardeningKittyModule -ModulePath $ModFile

    Invoke-WebRequest -Uri "$RepoRawBase/lists/$MachineListName" -OutFile $MachineList -UseBasicParsing
    Test-ExpectedHash -FilePath $MachineList -Manifest $Manifest -RelativeKey $MachineListName

    if ($IncludeUserScope) {
        Invoke-WebRequest -Uri "$RepoRawBase/lists/$UserListName" -OutFile $UserList -UseBasicParsing
        Test-ExpectedHash -FilePath $UserList -Manifest $Manifest -RelativeKey $UserListName
    }

    Import-Module -Name $ModFile -Force

    if ($Mode -eq "Rollback") {
        if (-not (Test-Path $BackupFile)) { throw "Backup file not found: $BackupFile" }
        $ResolvedBackup = (Resolve-Path $BackupFile).Path
        Invoke-HardeningKitty -Mode HailMary -AllowCustomList -Source $EffectiveSource `
            -FileFindingList $ResolvedBackup -Log -LogFile (Join-Path $RunDir "rollback.log") `
            -SkipRestorePoint:$SkipRestorePoint -SkipMachineInformation
        Write-Host "[DONE] Rollback complete." -ForegroundColor Green
        return
    }

    $HkBackup       = Join-Path $RunDir "01_backup.csv"
    $SecBackup      = Join-Path $RunDir "01_secedit_user_rights.inf"
    $AuditPolBackup = Join-Path $RunDir "01_auditpol_before.csv"

    secedit /export /cfg $SecBackup /areas USER_RIGHTS /quiet
    auditpol /get /category:* /r | Out-File -FilePath $AuditPolBackup -Encoding utf8

    try {
        Invoke-HardeningKitty -Mode Config -Backup -BackupFile $HkBackup -Source $EffectiveSource `
            -FileFindingList $MachineList -Log -LogFile (Join-Path $RunDir "01_backup.log") `
            -SkipMachineInformation
    }
    catch {
        Write-Warning "HardeningKitty -Backup failed ($($_.Exception.Message))."
    }

    $AuditBefore = Join-Path $RunDir "02_audit_before_machine.csv"
    Invoke-HardeningKitty -Mode Audit -Report -ReportFile $AuditBefore -Source $EffectiveSource `
        -FileFindingList $MachineList -Log -LogFile (Join-Path $RunDir "02_audit_before.log") `
        -SkipMachineInformation

    $BeforeData  = Import-Csv $AuditBefore
    $BeforeFails = @($BeforeData | Where-Object { $_.TestResult -eq "Failed" })
    $ScoreBefore = Get-HKScore -Rows $BeforeData

    if ($IncludeUserScope) {
        $UserAuditBefore = Join-Path $RunDir "02_audit_before_user.csv"
        Invoke-HardeningKitty -Mode Audit -Report -ReportFile $UserAuditBefore -Source $EffectiveSource `
            -FileFindingList $UserList -SkipMachineInformation -SkipUserInformation:$false
    }

    if ($Mode -eq "AuditOnly") {
        Write-Host "Baseline Failures: $($BeforeFails.Count) | HK Score: $ScoreBefore / 6.0" -ForegroundColor Yellow
        $BeforeFails | Group-Object Category | Sort-Object Count -Descending |
            Select-Object -First 15 Count, Name | Format-Table -AutoSize
        return
    }

    $SafeList = Join-Path $RunDir "03_finding_list_safe.csv"
    $CatRegex = ($EffectiveExcludes | ForEach-Object { [regex]::Escape($_) }) -join "|"
    $NamRegex = $ExcludeNames -join "|"

    $AllRows  = @(Import-Csv $MachineList)
    $Filtered = @($AllRows | Where-Object {
        $sev = ([string]$_.Severity).Trim()
        $cat = ([string]$_.Category).Trim()
        $nam = ([string]$_.Name).Trim()
        ($sev -in $Severities) -and
        ($cat -notmatch $CatRegex) -and
        ($nam -notmatch $NamRegex)
    })
    $Filtered | Export-Csv -Path $SafeList -NoTypeInformation
    Write-Host "[FILTER] Total: $($AllRows.Count) | Selected: $($Filtered.Count) | Excluded: $($AllRows.Count - $Filtered.Count)" -ForegroundColor Gray

    if ($Mode -eq "ExportGPO") {
        Invoke-HardeningKitty -Mode GPO -GPOName $GpoName -FileFindingList $SafeList `
            -Log -LogFile (Join-Path $RunDir "03_gpo_export.log") -SkipMachineInformation
        Write-Host "[DONE] Exported GPO '$GpoName'." -ForegroundColor Green
        return
    }

    $ApplyReport = Join-Path $RunDir "03_apply_report.csv"
    Invoke-HardeningKitty -Mode HailMary -AllowCustomList -Report -ReportFile $ApplyReport `
        -Source $EffectiveSource -FileFindingList $SafeList `
        -Log -LogFile (Join-Path $RunDir "03_apply.log") `
        -SkipRestorePoint:$SkipRestorePoint -SkipMachineInformation

    if ($EnableFirewallHardening) {
        Invoke-SafeFirewallBaseline
    }
    if ($ApplyAuditBaseline) {
        Invoke-AuditBaseline
    }

    $AuditAfter = Join-Path $RunDir "04_audit_after_machine.csv"
    Invoke-HardeningKitty -Mode Audit -Report -ReportFile $AuditAfter -Source $EffectiveSource `
        -FileFindingList $MachineList -Log -LogFile (Join-Path $RunDir "04_audit_after.log") `
        -SkipMachineInformation

    $AfterData  = Import-Csv $AuditAfter
    $AfterFails = @($AfterData | Where-Object { $_.TestResult -eq "Failed" })
    $ScoreAfter = Get-HKScore -Rows $AfterData
    $Fixed      = @($AfterData | Where-Object { $_.ID -in $BeforeFails.ID -and $_.TestResult -eq "Passed" })

    $Fixed | Select-Object ID, Severity, Category, Name, Result |
        Export-Csv -Path (Join-Path $RunDir "05_fixed_items.csv") -NoTypeInformation
    $AfterFails | Group-Object Category | Sort-Object Count -Descending |
        Export-Csv -Path (Join-Path $RunDir "06_remaining_by_category.csv") -NoTypeInformation

    $WinRMAfter = if ($VerifyWinRM) { Test-WinRMHealth } else { $null }

    $Summary = [ordered]@{
        RunId              = $RunId
        TargetHost         = $TargetHost
        Environment        = $DomainOrWorkgroup
        Source             = $EffectiveSource
        Severities         = $Severities
        FirewallHardening  = [bool]$EnableFirewallHardening
        AuditBaseline      = [bool]$ApplyAuditBaseline
        FailedBefore       = $BeforeFails.Count
        FailedAfter        = $AfterFails.Count
        FixedCount         = $Fixed.Count
        HKScoreBefore      = $ScoreBefore
        HKScoreAfter       = $ScoreAfter
        WinRMBefore        = $WinRMBefore
        WinRMAfter         = $WinRMAfter
        ArtifactsPath      = $RunDir
        RollbackCmd        = "powershell -ExecutionPolicy Bypass -File .\WindowsHardening.ps1 -Mode Rollback -Source $EffectiveSource -BackupFile `"$HkBackup`" -SkipRestorePoint"
    }
    $Summary | ConvertTo-Json -Depth 4 | Out-File -FilePath (Join-Path $RunDir "run_summary.json") -Encoding utf8

    Write-Host "`n=== SUMMARY ===" -ForegroundColor Green
    Write-Host "Failed BEFORE : $($BeforeFails.Count) (HK Score: $ScoreBefore / 6.0)"
    Write-Host "Failed AFTER  : $($AfterFails.Count) (HK Score: $ScoreAfter / 6.0)"
    Write-Host "Fixed Items   : $($Fixed.Count)"
    if ($WinRMAfter) {
        Write-Host "WinRM AFTER   : $($WinRMAfter.ServiceStatus) | TCP 5985: $($WinRMAfter.Port5985Open)"
    }
    Write-Host "Artifacts     : $RunDir"
}
finally {
    Remove-Module -Name HardeningKitty -Force -ErrorAction SilentlyContinue
    if (Test-Path $TmpRoot) {
        Remove-Item -Path $TmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
    Stop-Transcript | Out-Null
}