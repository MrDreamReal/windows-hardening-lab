# windows-hardening-lab
Windows hardening with CIS Benchmarks, PowerShell and HardeningKitty. CIS-CAT Lite score improved from 24% to 63% on Windows 11.
# 🔐 Windows Hardening Lab

Hardening Windows with CIS Benchmarks, first by hand, then with PowerShell
and [HardeningKitty](https://github.com/scipag/HardeningKitty).

## 📈 Results
Windows 11, CIS Benchmark v5.1.1 Level 1, measured with CIS-CAT Lite.

| Metric | Before | After |
|---|---|---|
| Compliance score | 24% | **63%** |
| Passed (of 371) | 89 | **235** |
| Failed | 282 | **136** |

## 🧪 Lab
- **Manual hardening:** Windows Server 2025 with Active Directory
- **Assessment and automation:** Windows 11

## ⚙️ Features
- Audit, apply, GPO export and rollback modes
- Backs up settings before applying changes
- Filters out rules that could cause lockout
- Produces before and after reports

## ✅ Requirements
- PowerShell running as Administrator
- Internet access (HardeningKitty is downloaded at run time)

## 🚀 Usage

Audit (no hardening changes):
```powershell
powershell -ExecutionPolicy Bypass -File .\WindowsHardening.ps1 -Mode AuditOnly -Source GPO
```

Apply:
```powershell
powershell -ExecutionPolicy Bypass -File .\WindowsHardening.ps1 -Mode ApplySafe -Source GPO -IncludeUserScope -Severities High,Medium,Low -EnableFirewallHardening -ApplyAuditBaseline
```

Rollback:
```powershell
powershell -ExecutionPolicy Bypass -File .\WindowsHardening.ps1 -Mode Rollback -Source GPO -BackupFile "C:\HardeningRuns\<RUN_FOLDER>\01_backup.csv"
```

Reports and backups are saved in `C:\HardeningRuns`.

## ⚠️ Warning
Test in a virtual machine and take a snapshot first. Rollback restores from
`01_backup.csv` only and does not undo the firewall or audit policy steps.

## 📖 Walkthrough
[Full write-up with screenshots](https://deluxe-rainbow-123.notion.site/Operating-system-hardening-44056a08b0f88051a097f0c01fecf908)

