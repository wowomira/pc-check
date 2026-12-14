#Requires -Version 5.1
Set-StrictMode -Version Latest

function Invoke-HardwareCheck {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot,
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,
        [ValidateSet("diff", "zero-trust")]
        [string]$Mode = "diff"
    )

    $config = Read-JsonConfig -Path $ConfigPath
    $th = $config.thresholds
    $isAdmin = Test-IsAdministrator

    $timestamp = Get-Date
    $stampSlug = $timestamp.ToString("yyyyMMdd_HHmmss")
    $stampHuman = $timestamp.ToString("yyyy-MM-dd HH:mm:ss")

    $findings = New-Object System.Collections.Generic.List[object]
    $warnings = New-Object System.Collections.Generic.List[string]

    # 1. OS Uptime, CPU, GPU
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $uptimeSpan = $timestamp - $os.LastBootUpTime
    $uptimeText = "{0} 天 {1} 小时 {2} 分钟" -f [int]$uptimeSpan.TotalDays, $uptimeSpan.Hours, $uptimeSpan.Minutes

    if ($uptimeSpan.TotalDays -ge [double]$th.uptimeWarnDays) {
        $findings.Add((New-FindingObject -Module "hardware" -Severity "LOW" -Category "long_uptime" -Title "系统已连续运行 $uptimeText 未完整重启" -Evidence "LastBootUpTime=$($os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm:ss'))" -Fingerprint "hardware:long_uptime" -SuggestedAction "建议定期执行「重新启动」（非快速启动关机）以释放内核池与驱动碎片。" -NeedsAiTriage $false -IsHardRed $false))
    }

    $cpus = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction SilentlyContinue | ForEach-Object {
        [PSCustomObject]@{ Name = ([string]$_.Name).Trim(); Cores = [int]$_.NumberOfCores; Threads = [int]$_.NumberOfLogicalProcessors; MaxClockMHz = [int]$_.MaxClockSpeed }
    })
    $gpus = @(Get-CimInstance -ClassName Win32_VideoController -ErrorAction SilentlyContinue | ForEach-Object {
        [PSCustomObject]@{ Name = [string]$_.Name; DriverVersion = [string]$_.DriverVersion; DriverDate = if ($_.DriverDate) { ([datetime]$_.DriverDate).ToString("yyyy-MM-dd") } else { "" } }
    })

    # 2. Physical Disk Health & SMART / NVMe Reliability Counters
    $diskHealth = New-Object System.Collections.Generic.List[object]
    try {
        $pDisks = @(Get-PhysicalDisk -ErrorAction Stop)
        foreach ($pd in $pDisks) {
            $wear = $null
            $temp = $null
            $readErr = $null
            $writeErr = $null
            try {
                $rel = $pd | Get-StorageReliabilityCounter -ErrorAction Stop
                if ($null -ne $rel) {
                    $wear = $rel.Wear
                    $temp = $rel.Temperature
                    $readErr = $rel.ReadErrorsTotal
                    $writeErr = $rel.WriteErrorsTotal
                }
            } catch {
                # Reliability counters often require admin privileges
            }

            $dObj = [PSCustomObject]@{
                FriendlyName      = [string]$pd.FriendlyName
                MediaType         = [string]$pd.MediaType
                BusType           = [string]$pd.BusType
                Size_GB           = Convert-BytesToGB ([double]$pd.Size)
                HealthStatus      = [string]$pd.HealthStatus
                OperationalStatus = [string]$pd.OperationalStatus
                Wear_Pct          = $wear
                Temp_C            = $temp
                ReadErrors        = $readErr
                WriteErrors       = $writeErr
            }
            $diskHealth.Add($dObj)

            if ([string]$pd.HealthStatus -ne "Healthy") {
                $findings.Add((New-FindingObject -Module "hardware" -Severity "CRIT" -Category "disk_health" -Title "物理磁盘健康异常：$($pd.FriendlyName) ($($pd.HealthStatus))" -Evidence "OpStatus=$($pd.OperationalStatus), ReadErr=$readErr, WriteErr=$writeErr" -Fingerprint ("hardware:disk_unhealthy:" + ([string]$pd.FriendlyName).ToLowerInvariant()) -SuggestedAction "立刻备份该盘重要数据并排查硬件/SMART 告警！" -NeedsAiTriage $false -IsHardRed $true))
            }
            if ($null -ne $wear -and [int]$wear -ge [int]$th.diskWearCritPct) {
                $findings.Add((New-FindingObject -Module "hardware" -Severity "HIGH" -Category "ssd_wear" -Title "SSD 磨损度偏高：$($pd.FriendlyName) 已磨损 ${wear}%" -Evidence "Wear=${wear}%, Temp=${temp}C" -Fingerprint ("hardware:ssd_wear:" + ([string]$pd.FriendlyName).ToLowerInvariant()) -SuggestedAction "做好数据冷备并关注寿命余量。" -NeedsAiTriage $false -IsHardRed $false))
            } elseif ($null -ne $wear -and [int]$wear -ge [int]$th.diskWearWarnPct) {
                $findings.Add((New-FindingObject -Module "hardware" -Severity "WARN" -Category "ssd_wear" -Title "SSD 磨损度提醒：$($pd.FriendlyName) 已磨损 ${wear}%" -Evidence "Wear=${wear}%, Temp=${temp}C" -Fingerprint ("hardware:ssd_wear_warn:" + ([string]$pd.FriendlyName).ToLowerInvariant()) -SuggestedAction "定期备份即可。" -NeedsAiTriage $false -IsHardRed $false))
            }
            if ($null -ne $temp -and [int]$temp -ge [int]$th.diskTempCritC) {
                $findings.Add((New-FindingObject -Module "hardware" -Severity "HIGH" -Category "disk_temp" -Title "磁盘温度过高：$($pd.FriendlyName) 当前 ${temp}°C" -Evidence "阈值 $($th.diskTempCritC)°C" -Fingerprint ("hardware:disk_temp:" + ([string]$pd.FriendlyName).ToLowerInvariant()) -SuggestedAction "检查机箱风道或 M.2 散热片贴合情况。" -NeedsAiTriage $false -IsHardRed $false))
            }
        }
    } catch {
        $warnings.Add("读取物理磁盘健康度受限：$($_.Exception.Message)")
    }

    # 3. Battery Health (Laptop only; gracefully skipped on Desktop)
    $batteryInfo = [PSCustomObject]@{ Present = $false; ChargePct = $null; DesignCap_mWh = $null; FullCap_mWh = $null; Health_Pct = $null; CycleCount = $null }
    try {
        $bat = @(Get-CimInstance -ClassName Win32_Battery -ErrorAction SilentlyContinue)
        if ($bat.Count -gt 0) {
            $batteryInfo.Present = $true
            $batteryInfo.ChargePct = [int]$bat[0].EstimatedChargeRemaining
            try {
                $static = Get-CimInstance -Namespace "root\wmi" -ClassName "BatteryStaticData" -ErrorAction Stop | Select-Object -First 1
                $full = Get-CimInstance -Namespace "root\wmi" -ClassName "BatteryFullChargedCapacity" -ErrorAction Stop | Select-Object -First 1
                if ($null -ne $static -and $null -ne $full -and [double]$static.DesignedCapacity -gt 0) {
                    $batteryInfo.DesignCap_mWh = [int]$static.DesignedCapacity
                    $batteryInfo.FullCap_mWh = [int]$full.FullChargedCapacity
                    $batteryInfo.Health_Pct = [math]::Round(([double]$full.FullChargedCapacity / [double]$static.DesignedCapacity) * 100.0, 1)
                    if ($batteryInfo.Health_Pct -lt [double]$th.batteryHealthCritPct) {
                        $findings.Add((New-FindingObject -Module "hardware" -Severity "WARN" -Category "battery_health" -Title "电池健康度已降至 $($batteryInfo.Health_Pct)%" -Evidence "满充 $($batteryInfo.FullCap_mWh) / 设计 $($batteryInfo.DesignCap_mWh) mWh" -Fingerprint "hardware:battery_crit" -SuggestedAction "续航明显衰减时可考虑更换电池或开启电池养护上限。" -NeedsAiTriage $false -IsHardRed $false))
                    }
                }
            } catch {}
            try {
                $cyc = Get-CimInstance -Namespace "root\wmi" -ClassName "BatteryCycleCount" -ErrorAction Stop | Select-Object -First 1
                if ($null -ne $cyc) { $batteryInfo.CycleCount = [int]$cyc.CycleCount }
            } catch {}
        }
    } catch {}

    # 4. System Stability Events (Last N Days): Kernel-Power 41, BugCheck 1001, Disk/Ntfs Errors, Minidumps
    $sinceStab = $timestamp.AddDays(-1 * [int]$th.stabilityLookbackDays)
    $kp41Count = 0
    $bugCheckCount = 0
    $diskErrCount = 0
    try {
        $kp41Count = @(Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = "Microsoft-Windows-Kernel-Power"; Id = 41; StartTime = $sinceStab } -ErrorAction SilentlyContinue).Count
    } catch {}
    try {
        $bugCheckCount = @(Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = "Microsoft-Windows-WER-SystemErrorReporting"; Id = 1001; StartTime = $sinceStab } -ErrorAction SilentlyContinue).Count
    } catch {}
    try {
        $diskErrCount = @(Get-WinEvent -FilterHashtable @{ LogName = "System"; ProviderName = @("disk", "Ntfs", "stornvme"); Level = @(1, 2); StartTime = $sinceStab } -ErrorAction SilentlyContinue).Count
    } catch {}

    $minidumpDir = Join-Path $env:SystemRoot "Minidump"
    $minidumpCount = 0
    if (Test-Path -LiteralPath $minidumpDir -PathType Container -ErrorAction SilentlyContinue) {
        $minidumpCount = @(Get-ChildItem -LiteralPath $minidumpDir -Filter "*.dmp" -ErrorAction SilentlyContinue).Count
    }

    if ($bugCheckCount -gt 0 -or $kp41Count -ge [int]$th.kernelPowerWarnCount) {
        $findings.Add((New-FindingObject -Module "hardware" -Severity "WARN" -Category "system_stability" -Title "近 $($th.stabilityLookbackDays) 天存在异常关机/蓝屏记录（KP41=$kp41Count, BugCheck=$bugCheckCount）" -Evidence "Minidump 文件数=$minidumpCount" -Fingerprint "hardware:stability_bsod" -SuggestedAction "检查近期显卡/网卡驱动更新或内存超频/XMP 稳定性。" -NeedsAiTriage $false -IsHardRed $false))
    }
    if ($diskErrCount -ge [int]$th.diskErrorWarnCount) {
        $findings.Add((New-FindingObject -Module "hardware" -Severity "HIGH" -Category "disk_io_errors" -Title "近 $($th.stabilityLookbackDays) 天系统日志出现 $diskErrCount 次磁盘/存储报错" -Evidence "来源：disk / Ntfs / stornvme" -Fingerprint "hardware:disk_io_errors" -SuggestedAction "核查 SSD 接口接触、供电或坏块情况，提前做好数据备份。" -NeedsAiTriage $false -IsHardRed $false))
    }

    # Save snapshot
    $snapshotPath = Join-Path (Join-Path $projectRoot "snapshots") ("hardware_{0}.json" -f $stampSlug)
    $snapshotObj = [PSCustomObject]@{
        schemaVersion = "1.0"
        module        = "hardware"
        mode          = $Mode
        timestamp     = $stampHuman
        isAdmin       = $isAdmin
        uptime        = $uptimeText
        cpus          = $cpus
        gpus          = $gpus
        physicalDisks = @($diskHealth.ToArray())
        battery       = $batteryInfo
        stability     = [PSCustomObject]@{
            lookbackDays  = [int]$th.stabilityLookbackDays
            kernelPower41 = $kp41Count
            bugCheck1001  = $bugCheckCount
            diskIoErrors  = $diskErrCount
            minidumpCount = $minidumpCount
        }
        warnings      = @($warnings.ToArray())
        findings      = @($findings.ToArray())
    }
    Write-Utf8NoBomFile -Path $snapshotPath -Content ($snapshotObj | ConvertTo-Json -Depth 10)

    # Render Markdown report
    $reportPath = Join-Path (Join-Path $projectRoot "reports") ("hardware_{0}.md" -f $stampSlug)
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine("# 硬件健康与系统稳定性只读体检报告")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("- **采集时间**：$stampHuman ｜ **已连续开机**：$uptimeText")
    [void]$md.AppendLine("- **稳定性（近 $($th.stabilityLookbackDays) 天）**：异常断电/重启(KP41)=**$kp41Count** ｜ 蓝屏(BugCheck 1001)=**$bugCheckCount** ｜ 磁盘报错=**$diskErrCount** ｜ Minidump=**$minidumpCount**")
    if ($batteryInfo.Present) {
        [void]$md.AppendLine("- **电池健康**：健康度 **$($batteryInfo.Health_Pct)%**（当前电量 $($batteryInfo.ChargePct)%，循环 $($batteryInfo.CycleCount) 次）")
    } else {
        [void]$md.AppendLine("- **电池健康**：台式机 / 无电池设备（已跳过）")
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("## 一、物理磁盘与 SMART / NVMe 健康")
    [void]$md.AppendLine("")
    if ($diskHealth.Count -eq 0) {
        [void]$md.AppendLine("_未读取到物理磁盘明细。_")
    } else {
        [void]$md.AppendLine("| 磁盘型号 | 类型/总线 | 容量 (GB) | 健康状态 | 磨损 (%) | 温度 (°C) | 读/写错误 |")
        [void]$md.AppendLine("| :--- | :--- | ---: | :---: | ---: | ---: | :---: |")
        foreach ($d in $diskHealth) {
            $wTxt = if ($null -ne $d.Wear_Pct) { "$($d.Wear_Pct)%" } else { "-" }
            $tTxt = if ($null -ne $d.Temp_C) { "$($d.Temp_C)" } else { "-" }
            $eTxt = if ($null -ne $d.ReadErrors -or $null -ne $d.WriteErrors) { "$($d.ReadErrors)/$($d.WriteErrors)" } else { "-" }
            [void]$md.AppendLine("| $(Escape-MarkdownCell $d.FriendlyName) | $($d.MediaType)/$($d.BusType) | $($d.Size_GB) | $($d.HealthStatus) | $wTxt | $tTxt | $eTxt |")
        }
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("## 二、CPU 与显卡驱动概览")
    [void]$md.AppendLine("")
    foreach ($c in $cpus) {
        [void]$md.AppendLine("- **CPU**：$($c.Name)（$($c.Cores) 核 / $($c.Threads) 线程，基频/最大 $($c.MaxClockMHz) MHz）")
    }
    foreach ($g in $gpus) {
        [void]$md.AppendLine("- **GPU**：$($g.Name)（驱动版本 ``$($g.DriverVersion)``，日期 $($g.DriverDate)）")
    }
    [void]$md.AppendLine("")
    [void]$md.AppendLine("_原始脱敏快照：``snapshots/hardware_${stampSlug}.json``_")
    Write-Utf8NoBomFile -Path $reportPath -Content $md.ToString()

    $status = Get-ModuleStatusFromFindings -Findings @($findings.ToArray())
    $summaryText = "Disks=$($diskHealth.Count), KP41=$kp41Count, BSOD=$bugCheckCount, DiskErr=$diskErrCount, Uptime=$([int]$uptimeSpan.TotalDays)d"

    return [PSCustomObject]@{
        Module       = "hardware"
        Timestamp    = $stampHuman
        Status       = $status
        IsAdmin      = $isAdmin
        SummaryText  = $summaryText
        SnapshotPath = $snapshotPath
        ReportPath   = $reportPath
        Findings     = @($findings.ToArray())
        Warnings     = @($warnings.ToArray())
    }
}
