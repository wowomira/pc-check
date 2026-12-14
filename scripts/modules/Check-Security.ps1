#Requires -Version 5.1
Set-StrictMode -Version Latest

function Get-ExclusionZoneTag {
    param(
        [string]$PathText,
        [object[]]$LabelRules
    )
    if ([string]::IsNullOrWhiteSpace($PathText)) { return "untagged" }
    foreach ($rule in @($LabelRules)) {
        if ($null -eq $rule -or [string]::IsNullOrWhiteSpace([string]$rule.pattern)) { continue }
        if ($PathText -match [string]$rule.pattern) {
            return [string]$rule.label
        }
    }
    return "untagged"
}

function Invoke-BoundedDirectoryScan {
    param(
        [Parameter(Mandatory = $true)]
        [string]$RootDir,
        [string[]]$Extensions,
        [datetime]$SinceTime,
        [bool]$IgnoreTimeWindow = $false,
        [int]$MaxDepth = 4,
        [int]$MaxFiles = 300
    )
    $results = New-Object System.Collections.Generic.List[object]
    $visitedCount = 0
    $truncated = $false
    $accessErrors = 0

    if (-not (Test-Path -LiteralPath $RootDir -PathType Container -ErrorAction SilentlyContinue)) {
        return [PSCustomObject]@{ Files = @(); Visited = 0; Truncated = $false; AccessErrors = 0 }
    }

    $extSet = @{}
    foreach ($e in @($Extensions)) { $extSet[$e.ToLowerInvariant()] = $true }

    $queue = New-Object System.Collections.Queue
    $queue.Enqueue([PSCustomObject]@{ Path = $RootDir; Depth = 0 })

    while ($queue.Count -gt 0 -and -not $truncated) {
        $curr = $queue.Dequeue()
        try {
            $files = [System.IO.Directory]::GetFiles($curr.Path)
            foreach ($f in $files) {
                $visitedCount++
                $ext = [System.IO.Path]::GetExtension($f).ToLowerInvariant()
                if ($extSet.ContainsKey($ext)) {
                    try {
                        $fi = New-Object System.IO.FileInfo($f)
                        $inWindow = $IgnoreTimeWindow -or ($fi.LastWriteTime -ge $SinceTime) -or ($fi.CreationTime -ge $SinceTime)
                        if ($inWindow) {
                            $results.Add($fi)
                            if ($results.Count -ge $MaxFiles) {
                                $truncated = $true
                                break
                            }
                        }
                    } catch {
                        $accessErrors++
                    }
                }
            }
            if ($truncated) { break }

            if ($curr.Depth -lt $MaxDepth) {
                $subDirs = [System.IO.Directory]::GetDirectories($curr.Path)
                foreach ($sd in $subDirs) {
                    try {
                        $di = New-Object System.IO.DirectoryInfo($sd)
                        if (($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                            continue
                        }
                        $leaf = $di.Name.ToLowerInvariant()
                        if ($leaf -in @(".git", "node_modules", "__pycache__", ".venv", "venv")) {
                            continue
                        }
                        $queue.Enqueue([PSCustomObject]@{ Path = $sd; Depth = ($curr.Depth + 1) })
                    } catch {
                        $accessErrors++
                    }
                }
            }
        } catch {
            $accessErrors++
        }
    }

    return [PSCustomObject]@{
        Files        = @($results.ToArray())
        Visited      = $visitedCount
        Truncated    = $truncated
        AccessErrors = $accessErrors
    }
}

function Invoke-SecurityCheck {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot,
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,
        [ValidateSet("diff", "zero-trust")]
        [string]$Mode = "diff"
    )

    $config = Read-JsonConfig -Path $ConfigPath
    $san = $config.sanitization
    $th = $config.thresholds
    $isAdmin = Test-IsAdministrator

    $timestamp = Get-Date
    $stampSlug = $timestamp.ToString("yyyyMMdd_HHmmss")
    $stampHuman = $timestamp.ToString("yyyy-MM-dd HH:mm:ss")

    $findings = New-Object System.Collections.Generic.List[object]
    $warnings = New-Object System.Collections.Generic.List[string]

    if (-not $isAdmin) {
        $warnings.Add("当前为普通用户权限：Defender 完整排除项列表（尤其非管理员隐藏时）、部分安全/Defender 事件日志与系统进程路径可能受限；首次零信任体检强烈建议以管理员终端运行。")
    }

    # 1. Microsoft Defender Status & Tamper Protection
    $defenderStatus = [PSCustomObject]@{
        Available             = $false
        AMServiceEnabled      = $null
        AntivirusEnabled      = $null
        RealTimeProtection    = $null
        BehaviorMonitor       = $null
        IoavProtection        = $null
        IsTamperProtected     = $null
        SignatureAgeDays      = $null
        SignatureUpdatedAt    = ""
        QuickScanAgeDays      = $null
        Error                 = ""
    }
    try {
        $mpStat = Get-MpComputerStatus -ErrorAction Stop
        $defenderStatus.Available = $true
        $defenderStatus.AMServiceEnabled = [bool]$mpStat.AMServiceEnabled
        $defenderStatus.AntivirusEnabled = [bool]$mpStat.AntivirusEnabled
        $defenderStatus.RealTimeProtection = [bool]$mpStat.RealTimeProtectionEnabled
        $defenderStatus.BehaviorMonitor = [bool]$mpStat.BehaviorMonitorEnabled
        $defenderStatus.IoavProtection = [bool]$mpStat.IoavProtectionEnabled
        $defenderStatus.IsTamperProtected = [bool]$mpStat.IsTamperProtected
        $defenderStatus.SignatureAgeDays = [int]$mpStat.AntivirusSignatureAge
        $defenderStatus.SignatureUpdatedAt = if ($mpStat.AntivirusSignatureLastUpdated) { ([datetime]$mpStat.AntivirusSignatureLastUpdated).ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
        $defenderStatus.QuickScanAgeDays = [int]$mpStat.QuickScanAge

        if (-not $defenderStatus.RealTimeProtection) {
            $findings.Add((New-FindingObject -Module "security" -Severity "CRIT" -Category "defender_posture" -Title "Microsoft Defender 实时防护处于关闭状态" -Evidence "RealTimeProtectionEnabled=False, AntivirusEnabled=$($defenderStatus.AntivirusEnabled)" -Fingerprint "security:defender:rtp_off" -SuggestedAction "无第三方杀软环境下强烈建议核查是否被恶意关闭，确认后立即恢复实时防护。" -NeedsAiTriage $true -IsHardRed $true))
        }
        if (-not $defenderStatus.IsTamperProtected) {
            $findings.Add((New-FindingObject -Module "security" -Severity "HIGH" -Category "defender_posture" -Title "Defender 防篡改保护（Tamper Protection）未开启" -Evidence "IsTamperProtected=False（恶意脚本可能静默关闭防护或偷偷加排除区）" -Fingerprint "security:defender:tamper_off" -SuggestedAction "在 Windows 安全中心→病毒和威胁防护→管理设置中开启防篡改保护。" -NeedsAiTriage $true -IsHardRed $true))
        }
        if ($defenderStatus.SignatureAgeDays -ge [int]$th.signatureAgeCritDays) {
            $findings.Add((New-FindingObject -Module "security" -Severity "HIGH" -Category "defender_posture" -Title "Defender 病毒库已过期 $($defenderStatus.SignatureAgeDays) 天" -Evidence "上次更新：$($defenderStatus.SignatureUpdatedAt)" -Fingerprint "security:defender:sig_stale_crit" -SuggestedAction "检查 Windows Update 或手动运行 MpCmdRun -SignatureUpdate。" -NeedsAiTriage $true -IsHardRed $false))
        } elseif ($defenderStatus.SignatureAgeDays -ge [int]$th.signatureAgeWarnDays) {
            $findings.Add((New-FindingObject -Module "security" -Severity "WARN" -Category "defender_posture" -Title "Defender 病毒库已 $($defenderStatus.SignatureAgeDays) 天未更新" -Evidence "上次更新：$($defenderStatus.SignatureUpdatedAt)" -Fingerprint "security:defender:sig_stale_warn" -SuggestedAction "建议检查自动更新状态。" -NeedsAiTriage $false -IsHardRed $false))
        }
    } catch {
        $defenderStatus.Error = $_.Exception.Message
        $warnings.Add("读取 Get-MpComputerStatus 失败：$($_.Exception.Message)")
    }

    # 2. Microsoft Defender Exclusions (API + Group Policy Registry)
    $exclPathsRaw = @()
    $exclExts = @()
    $exclProcs = @()
    $exclIps = @()
    $policyExclPaths = @()
    $hideExclFlag = $null
    $exclAccessLimited = $false

    try {
        $mpPref = Get-MpPreference -ErrorAction Stop
        if ($mpPref.ExclusionPath) { $exclPathsRaw = @($mpPref.ExclusionPath | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }) }
        if ($mpPref.ExclusionExtension) { $exclExts = @($mpPref.ExclusionExtension | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }) }
        if ($mpPref.ExclusionProcess) { $exclProcs = @($mpPref.ExclusionProcess | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }) }
        if ($mpPref.ExclusionIpAddress) { $exclIps = @($mpPref.ExclusionIpAddress | Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }) }
        if ($mpPref.PSObject.Properties.Name -contains "HideExclusionsFromLocalAdmins") {
            $hideExclFlag = $mpPref.HideExclusionsFromLocalAdmins
        }
        if (-not $isAdmin -and $exclPathsRaw.Count -eq 0 -and $exclExts.Count -eq 0 -and $exclProcs.Count -eq 0) {
            $exclAccessLimited = $true
            $warnings.Add("非管理员运行时 Windows Defender 会对普通用户隐藏排除项列表（返回为空），请使用管理员终端以完整审计所有排除区。")
        }
    } catch {
        $exclAccessLimited = $true
        $warnings.Add("读取 Get-MpPreference 失败（通常需管理员权限）：$($_.Exception.Message)")
    }

    # Also inspect Registry Policy paths & Local Defender Exclusion keys directly (read-only)
    $regExclRoots = @(
        "HKLM:\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths",
        "HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths"
    )
    foreach ($rk in $regExclRoots) {
        try {
            if (Test-Path -Path $rk -ErrorAction SilentlyContinue) {
                $props = Get-ItemProperty -Path $rk -ErrorAction Stop
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -in @("PSPath", "PSParentPath", "PSChildName", "PSDrive", "PSProvider")) { continue }
                    if ($rk -match "Policies") { $policyExclPaths += $p.Name }
                    if ($exclPathsRaw -notcontains $p.Name) { $exclPathsRaw += $p.Name }
                }
            }
        } catch {
            # Non-admin typically gets Access Denied on HKLM Defender Exclusions key
        }
    }

    $exclPathEntries = New-Object System.Collections.Generic.List[object]
    foreach ($ep in $exclPathsRaw) {
        $safeEp = Protect-LocalPath -Text ([string]$ep) -SanitizationConfig $san
        $normEp = Normalize-PathForCompare ([string]$ep)
        $tag = Get-ExclusionZoneTag -PathText ([string]$ep) -LabelRules $config.exclusionZoneLabels
        $isDangerous = $false
        foreach ($pat in @($config.dangerousExclusionPatterns)) {
            if ($normEp -match [string]$pat) { $isDangerous = $true; break }
        }
        $existsNow = Test-Path -LiteralPath ([string]$ep) -ErrorAction SilentlyContinue

        $exclPathEntries.Add([PSCustomObject]@{
            RawPath     = [string]$ep
            SafePath    = $safeEp
            NormPath    = $normEp
            ZoneLabel   = $tag
            Exists      = [bool]$existsNow
            IsDangerous = $isDangerous
        })

        $sev = if ($isDangerous) { "CRIT" } else { "WARN" }
        $title = if ($isDangerous) { "高危过宽 Defender 路径排除：$safeEp" } else { "Defender 路径排除 [$tag]：$safeEp" }
        $exclSuggest = if ($isDangerous) { "过宽排除极易被木马利用，建议立即缩小到具体子目录。" } else { "首次零信任请确认是否为你本人添加；确认无误后可封存入基线。" }
        $findings.Add((New-FindingObject -Module "security" -Severity $sev -Category "defender_exclusion_path" -Title $title -Evidence "标签=$tag, 目录存在=$existsNow, 过宽风险=$isDangerous" -Fingerprint ("security:excl_path:" + (Normalize-PathForCompare $safeEp)) -SuggestedAction $exclSuggest -NeedsAiTriage $true -IsHardRed $isDangerous))
    }

    foreach ($ext in $exclExts) {
        $cleanExt = ([string]$ext).Trim().TrimStart(".").ToLowerInvariant()
        $isDangerExt = @($config.dangerousExclusionExtensions) -contains $cleanExt
        $findings.Add((New-FindingObject -Module "security" -Severity $(if ($isDangerExt) { "CRIT" } else { "WARN" }) -Category "defender_exclusion_ext" -Title "Defender 全局扩展名排除：.$cleanExt" -Evidence "所有 .$cleanExt 文件均绕过 Defender 扫描" -Fingerprint ("security:excl_ext:" + $cleanExt) -SuggestedAction "尽量避免按可执行/脚本后缀全局加白，改为按具体目录精细排除。" -NeedsAiTriage $true -IsHardRed $isDangerExt))
    }

    foreach ($epProc in $exclProcs) {
        $safeP = Protect-LocalPath -Text ([string]$epProc) -SanitizationConfig $san
        $findings.Add((New-FindingObject -Module "security" -Severity "WARN" -Category "defender_exclusion_proc" -Title "Defender 进程排除：$safeP" -Evidence "该进程打开/读写的文件将跳过 Defender 扫描" -Fingerprint ("security:excl_proc:" + (Normalize-PathForCompare $safeP)) -SuggestedAction "确认该进程非通用解释器（如 powershell/python/cmd）且为你本人配置。" -NeedsAiTriage $true -IsHardRed ($safeP -match "(?i)(powershell|pwsh|cmd|wscript|mshta|python|rundll32)\.exe$")))
    }

    # 3. Defender & Security Event Logs (5007 config change, 1116/1117 detections, 4104 suspicious PS, 7045 new service)
    $sinceEvents = $timestamp.AddDays(-1 * [int]$th.eventLogLookbackDays)
    $defenderEvents = New-Object System.Collections.Generic.List[object]
    try {
        $evList = Get-WinEvent -FilterHashtable @{
            LogName   = "Microsoft-Windows-Windows Defender/Operational"
            Id        = @(1116, 1117, 5001, 5007)
            StartTime = $sinceEvents
        } -MaxEvents 40 -ErrorAction Stop
        foreach ($ev in $evList) {
            $msg = if ($ev.Message) { ($ev.Message -replace "`r`n|`r|`n", " ").Trim() } else { "" }
            if ($msg.Length -gt 240) { $msg = $msg.Substring(0, 240) + "..." }
            $safeMsg = Protect-LocalPath -Text $msg -SanitizationConfig $san
            $defenderEvents.Add([PSCustomObject]@{
                Time    = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                Id      = [int]$ev.Id
                Message = $safeMsg
            })
            if ($ev.Id -in @(1116, 5001)) {
                $findings.Add((New-FindingObject -Module "security" -Severity "HIGH" -Category "defender_event" -Title "近期 Defender 关键事件 ID $($ev.Id)（$($ev.TimeCreated.ToString('MM-dd HH:mm'))）" -Evidence $safeMsg -Fingerprint ("security:def_ev:$($ev.Id):$($ev.RecordId)") -SuggestedAction "由 AI 安全总监核验该告警是已知工具误报还是真实恶意行为。" -NeedsAiTriage $true -IsHardRed ($ev.Id -eq 5001)))
            } elseif ($ev.Id -eq 5007 -and $safeMsg -match "(?i)Exclusions") {
                $findings.Add((New-FindingObject -Module "security" -Severity "WARN" -Category "defender_config_drift" -Title "近期 Defender 排除项被修改（Event 5007，$($ev.TimeCreated.ToString('MM-dd HH:mm'))）" -Evidence $safeMsg -Fingerprint ("security:def_5007:$($ev.RecordId)") -SuggestedAction "核对此次排除项变动是否为你本人操作。" -NeedsAiTriage $true -IsHardRed $false))
            }
        }
    } catch {
        # No events or insufficient permissions
    }

    $newServiceEvents = New-Object System.Collections.Generic.List[object]
    try {
        $svcEvs = Get-WinEvent -FilterHashtable @{
            LogName   = "System"
            Id        = 7045
            StartTime = $sinceEvents
        } -MaxEvents 25 -ErrorAction Stop
        foreach ($ev in $svcEvs) {
            $msg = if ($ev.Message) { ($ev.Message -replace "`r`n|`r|`n", " ").Trim() } else { "" }
            if ($msg.Length -gt 220) { $msg = $msg.Substring(0, 220) + "..." }
            $safeMsg = Protect-LocalPath -Text $msg -SanitizationConfig $san
            $newServiceEvents.Add([PSCustomObject]@{
                Time    = $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss")
                Id      = 7045
                Message = $safeMsg
            })
            $findings.Add((New-FindingObject -Module "security" -Severity "WARN" -Category "recent_service_install" -Title "近 $($th.eventLogLookbackDays) 天新安装系统服务（Event 7045）" -Evidence "$($ev.TimeCreated.ToString('MM-dd HH:mm')) | $safeMsg" -Fingerprint ("security:svc_7045:$($ev.RecordId)") -SuggestedAction "确认该服务归属软件是否可信。" -NeedsAiTriage $true -IsHardRed $false))
        }
    } catch {}

    # 4. Live Process Hunting: Unsigned, Suspicious Dir, Impersonated System Process, LOLBins, Running Inside Exclusion Zones
    $wmiProcs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    $procByPid = @{}
    foreach ($wp in $wmiProcs) { $procByPid[[int]$wp.ProcessId] = $wp }

    $unsignedProcs = New-Object System.Collections.Generic.List[object]
    $exclLiveProcs = New-Object System.Collections.Generic.List[object]
    $suspiciousProcs = New-Object System.Collections.Generic.List[object]

    $systemRootNorm = Normalize-PathForCompare $env:SystemRoot

    foreach ($wp in $wmiProcs) {
        $procId = [int]$wp.ProcessId
        if ($procId -le 4) { continue }
        $rawExe = if ($wp.ExecutablePath) { [string]$wp.ExecutablePath } else { "" }
        $rawCmd = if ($wp.CommandLine) { [string]$wp.CommandLine } else { "" }
        $nameNoExt = [System.IO.Path]::GetFileNameWithoutExtension([string]$wp.Name)
        $safeExe = Protect-LocalPath -Text $rawExe -SanitizationConfig $san
        $safeCmd = Protect-CommandLine -CommandLine $rawCmd -SanitizationConfig $san -MaxLength 200
        $parentName = ""
        if ($procByPid.ContainsKey([int]$wp.ParentProcessId)) {
            $parentName = [string]$procByPid[[int]$wp.ParentProcessId].Name
        }

        # 4a. LOLBins command line check
        if (-not [string]::IsNullOrWhiteSpace($rawCmd)) {
            foreach ($rule in @($config.lolbinPatterns)) {
                if ($nameNoExt -match "^($($rule.process))$") {
                    if ($rawCmd -match [string]$rule.pattern) {
                        $suspiciousProcs.Add([PSCustomObject]@{
                            PID = $procId; Name = $nameNoExt; Parent = $parentName; Reason = "LOLBin 可疑命令行"; Path = $safeExe; CommandLine = $safeCmd
                        })
                        $findings.Add((New-FindingObject -Module "security" -Severity "HIGH" -Category "lolbin_cmdline" -Title "可疑脚本/LOLBin 命令行：$nameNoExt (PID $procId)" -Evidence "Parent=$parentName | Cmd=$safeCmd" -Fingerprint ("security:lolbin:" + $nameNoExt.ToLowerInvariant() + ":" + $safeCmd.Substring(0, [math]::Min(80, $safeCmd.Length)).ToLowerInvariant()) -SuggestedAction "交由 AI 安全总监核验命令行上下文（区分本地开发脚本与恶意无文件载荷）。" -NeedsAiTriage $true -IsHardRed $false))
                    }
                }
            }
        }

        if ([string]::IsNullOrWhiteSpace($rawExe)) { continue }
        $normExe = Normalize-PathForCompare $rawExe
        $sig = Get-SafeFileSignature -FilePath $rawExe

        # 4b. System process name impersonation check
        if (@($config.protectedSystemProcessNames) -contains $nameNoExt.ToLowerInvariant()) {
            $inSystemDir = $normExe.StartsWith("$systemRootNorm\system32\") -or $normExe.StartsWith("$systemRootNorm\syswow64\")
            if (-not $inSystemDir) {
                $suspiciousProcs.Add([PSCustomObject]@{
                    PID = $procId; Name = $nameNoExt; Parent = $parentName; Reason = "系统进程名路径异常"; Path = $safeExe; CommandLine = $safeCmd
                })
                $findings.Add((New-FindingObject -Module "security" -Severity "CRIT" -Category "process_impersonation" -Title "疑似伪装系统进程：$nameNoExt 运行于非系统目录" -Evidence "Path=$safeExe | Sig=$($sig.Status) | Parent=$parentName" -Fingerprint ("security:impersonate:" + $nameNoExt.ToLowerInvariant() + ":" + (Normalize-PathForCompare $safeExe)) -SuggestedAction "极高危木马特征！立刻由 AI 安全总监深度核验 SHA256 与父进程链。" -NeedsAiTriage $true -IsHardRed $true))
            }
        }

        # 4c. Running from high-risk temporary/public directory
        $inSuspDir = $false
        foreach ($sd in @($config.suspiciousRunDirectories)) {
            if ($normExe.Contains(([string]$sd).ToLowerInvariant())) { $inSuspDir = $true; break }
        }
        if ($inSuspDir) {
            $sha = Get-SafeFileSha256 -FilePath $rawExe -MaxSizeMB ([int]$th.maxHashFileSizeMB)
            $suspiciousProcs.Add([PSCustomObject]@{
                PID = $procId; Name = $nameNoExt; Parent = $parentName; Reason = "临时/公共高危目录运行"; Path = $safeExe; CommandLine = $safeCmd; Signature = $sig.Status; SHA256 = $sha
            })
            $findings.Add((New-FindingObject -Module "security" -Severity $(if ($sig.IsTrusted) { "WARN" } else { "HIGH" }) -Category "suspicious_run_dir" -Title "进程从高危临时/公共目录运行：$nameNoExt" -Evidence "Path=$safeExe | Sig=$($sig.Status) | Parent=$parentName | SHA256=$sha" -Fingerprint ("security:suspdir:" + (Normalize-PathForCompare $safeExe)) -SuggestedAction "检查是否为安装程序残留，或恶意释放器。" -NeedsAiTriage $true -IsHardRed (-not $sig.IsTrusted)))
        }

        # 4d. Running inside a Defender Exclusion Zone
        $matchedExcl = $null
        foreach ($ex in $exclPathEntries) {
            if (-not [string]::IsNullOrWhiteSpace($ex.NormPath) -and ($normExe -eq $ex.NormPath -or $normExe.StartsWith($ex.NormPath + "\"))) {
                $matchedExcl = $ex
                break
            }
        }
        if ($null -ne $matchedExcl) {
            $sha = if (-not $sig.IsTrusted) { Get-SafeFileSha256 -FilePath $rawExe -MaxSizeMB ([int]$th.maxHashFileSizeMB) } else { "" }
            $exclLiveProcs.Add([PSCustomObject]@{
                PID        = $procId
                Name       = $nameNoExt
                Parent     = $parentName
                ZoneLabel  = $matchedExcl.ZoneLabel
                Path       = $safeExe
                SigStatus  = $sig.Status
                Signer     = $sig.SignerSubject
                SHA256     = $sha
            })
            if (-not $sig.IsTrusted -or $matchedExcl.ZoneLabel -eq "sec-lab") {
                $sev = if ($matchedExcl.ZoneLabel -eq "sec-lab") { "HIGH" } else { "WARN" }
                $findings.Add((New-FindingObject -Module "security" -Severity $sev -Category "exclusion_live_process" -Title "Defender 排除区 [$($matchedExcl.ZoneLabel)] 存在活跃进程：$nameNoExt" -Evidence "Path=$safeExe | Sig=$($sig.Status) | Parent=$parentName | SHA256=$sha" -Fingerprint ("security:excl_live:" + (Normalize-PathForCompare $safeExe)) -SuggestedAction "排除区活体进程不受 Defender 实时监控，交由 AI 安全总监核验来源与行为。" -NeedsAiTriage $true -IsHardRed ($matchedExcl.ZoneLabel -eq "sec-lab" -and -not $sig.IsTrusted)))
            }
        }

        # 4e. Unsigned running processes
        if (-not $sig.IsTrusted) {
            $sha = Get-SafeFileSha256 -FilePath $rawExe -MaxSizeMB ([int]$th.maxHashFileSizeMB)
            $unsignedProcs.Add([PSCustomObject]@{
                PID       = $procId
                Name      = $nameNoExt
                Parent    = $parentName
                Path      = $safeExe
                SigStatus = $sig.Status
                SHA256    = $sha
            })
            $findings.Add((New-FindingObject -Module "security" -Severity "WARN" -Category "unsigned_process" -Title "无有效数字签名的运行中进程：$nameNoExt" -Evidence "Path=$safeExe | Sig=$($sig.Status) | Parent=$parentName | SHA256=$sha" -Fingerprint ("security:unsigned_proc:" + (Normalize-PathForCompare $safeExe)) -SuggestedAction "核验是否为开源/自编译开发工具，确认可信后纳入基线。" -NeedsAiTriage $true -IsHardRed $false))
        }
    }

    # 5. Exclusion Zone File Side-Check (Recent 7d in diff mode; bounded cold-start sweep in zero-trust mode)
    $exclFileHits = New-Object System.Collections.Generic.List[object]
    $sinceFiles = $timestamp.AddDays(-1 * [int]$th.exclusionRecentDays)
    $ignoreTime = ($Mode -eq "zero-trust")
    $maxPerDir = if ($Mode -eq "zero-trust") { [int]$th.exclusionZeroTrustMaxFilesPerDir } else { [int]$th.exclusionDiffMaxFilesPerDir }

    foreach ($ex in $exclPathEntries) {
        if (-not $ex.Exists) { continue }
        if ($ex.IsDangerous) { continue } # Skip scanning entire C:\ root to avoid freezing disk; already flagged CRIT above
        if (-not (Test-Path -LiteralPath $ex.RawPath -PathType Container -ErrorAction SilentlyContinue)) { continue }

        $scan = Invoke-BoundedDirectoryScan -RootDir $ex.RawPath -Extensions @($config.executableExtensions) -SinceTime $sinceFiles -IgnoreTimeWindow $ignoreTime -MaxDepth ([int]$th.exclusionMaxDepth) -MaxFiles $maxPerDir
        foreach ($fi in $scan.Files) {
            $sig = Get-SafeFileSignature -FilePath $fi.FullName
            if ($sig.IsTrusted) { continue } # Focus on unsigned/invalid executables & scripts in blind spots
            $safeFile = Protect-LocalPath -Text $fi.FullName -SanitizationConfig $san
            $sha = Get-SafeFileSha256 -FilePath $fi.FullName -MaxSizeMB ([int]$th.maxHashFileSizeMB)
            $exclFileHits.Add([PSCustomObject]@{
                ZoneLabel     = $ex.ZoneLabel
                FilePath      = $safeFile
                LastWriteTime = $fi.LastWriteTime.ToString("yyyy-MM-dd HH:mm:ss")
                Size_KB       = [math]::Round($fi.Length / 1KB, 1)
                SigStatus     = $sig.Status
                SHA256        = $sha
            })
            # In sec-lab static files are expected, keep LOW unless executed; elsewhere WARN
            $fSev = if ($ex.ZoneLabel -eq "sec-lab") { "LOW" } else { "WARN" }
            $findings.Add((New-FindingObject -Module "security" -Severity $fSev -Category "exclusion_unsigned_file" -Title "排除区 [$($ex.ZoneLabel)] 无签名可执行/脚本：$($fi.Name)" -Evidence "Path=$safeFile | Time=$($fi.LastWriteTime.ToString('yyyy-MM-dd HH:mm')) | Sig=$($sig.Status) | SHA256=$sha" -Fingerprint ("security:excl_file:" + (Normalize-PathForCompare $safeFile) + ":" + $sha) -SuggestedAction "检查是否为近期自建脚本或陌生落盘文件。" -NeedsAiTriage ($ex.ZoneLabel -ne "sec-lab") -IsHardRed $false))
        }
    }

    # 6. OS Hardening, Local Admins, Patch / Vulnerability Exposure Surface
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $hotfixes = @(Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $null -ne $_.InstalledOn } | Sort-Object InstalledOn -Descending)
    $latestHotfix = if ($hotfixes.Count -gt 0) { $hotfixes[0] } else { $null }
    $hotfixAgeDays = if ($null -ne $latestHotfix) { [int]($timestamp - [datetime]$latestHotfix.InstalledOn).TotalDays } else { -1 }

    if ($hotfixAgeDays -ge [int]$th.lastHotfixCritDays) {
        $findings.Add((New-FindingObject -Module "security" -Severity "HIGH" -Category "os_patch_vuln" -Title "系统安全补丁已过期 $hotfixAgeDays 天（潜在高危漏洞暴露）" -Evidence "OS=$($os.Caption) Build=$($os.BuildNumber) | 最新补丁=$($latestHotfix.HotFixID) ($(([datetime]$latestHotfix.InstalledOn).ToString('yyyy-MM-dd')))" -Fingerprint ("security:patch_age:" + $os.BuildNumber) -SuggestedAction "建议检查 Windows Update，并由 AI 安全总监核对当前 Build 已知高危 CVE。" -NeedsAiTriage $true -IsHardRed $false))
    } elseif ($hotfixAgeDays -ge [int]$th.lastHotfixWarnDays) {
        $findings.Add((New-FindingObject -Module "security" -Severity "WARN" -Category "os_patch_vuln" -Title "系统补丁已 $hotfixAgeDays 天未更新" -Evidence "OS=$($os.Caption) Build=$($os.BuildNumber) | 最新补丁=$($latestHotfix.HotFixID)" -Fingerprint ("security:patch_warn:" + $os.BuildNumber) -SuggestedAction "建议近期安排例行安全更新。" -NeedsAiTriage $false -IsHardRed $false))
    }

    # Firewall profiles
    $fwProfiles = @()
    try {
        $fwProfiles = @(Get-NetFirewallProfile -ErrorAction Stop | ForEach-Object {
            [PSCustomObject]@{ Name = [string]$_.Name; Enabled = [bool]$_.Enabled; DefaultInbound = [string]$_.DefaultInboundAction }
        })
        foreach ($fw in $fwProfiles) {
            if (-not $fw.Enabled) {
                $findings.Add((New-FindingObject -Module "security" -Severity "HIGH" -Category "firewall_posture" -Title "Windows 防火墙 [$($fw.Name)] 配置文件已关闭" -Evidence "Enabled=False, DefaultInbound=$($fw.DefaultInbound)" -Fingerprint ("security:fw_off:" + $fw.Name.ToLowerInvariant()) -SuggestedAction "无第三方安全软件时建议保持公用/专用防火墙开启。" -NeedsAiTriage $true -IsHardRed ($fw.Name -eq "Public")))
            }
        }
    } catch {
        $warnings.Add("读取防火墙状态失败：$($_.Exception.Message)")
    }

    # UAC & RDP
    $uacEnabled = $null
    try {
        $uacKey = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" -ErrorAction Stop
        $uacEnabled = ([int]$uacKey.EnableLUA -eq 1)
        if (-not $uacEnabled) {
            $findings.Add((New-FindingObject -Module "security" -Severity "HIGH" -Category "uac_posture" -Title "UAC（用户账户控制）已被全局关闭" -Evidence "EnableLUA=0" -Fingerprint "security:uac_off" -SuggestedAction "开启 UAC 可阻断大量静默提权尝试。" -NeedsAiTriage $true -IsHardRed $true))
        }
    } catch {}

    $rdpEnabled = $false
    try {
        $rdpKey = Get-ItemProperty -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" -ErrorAction Stop
        $rdpEnabled = ([int]$rdpKey.fDenyTSConnections -eq 0)
        if ($rdpEnabled) {
            $findings.Add((New-FindingObject -Module "security" -Severity "WARN" -Category "rdp_posture" -Title "远程桌面（RDP）处于开启状态" -Evidence "fDenyTSConnections=0" -Fingerprint "security:rdp_on" -SuggestedAction "如不需要远程连接请关闭 RDP；若需要请确认开启 NLA 且未暴露到公网。" -NeedsAiTriage $true -IsHardRed $false))
        }
    } catch {}

    # Local Administrators group members
    $localAdmins = @()
    try {
        $localAdmins = @(Get-LocalGroupMember -SID "S-1-5-32-544" -ErrorAction Stop | ForEach-Object {
            [PSCustomObject]@{ Name = (Protect-LocalPath -Text ([string]$_.Name) -SanitizationConfig $san); ObjectClass = [string]$_.ObjectClass; PrincipalSource = [string]$_.PrincipalSource }
        })
    } catch {
        $warnings.Add("读取本地管理员组成员受限（可尝试管理员终端运行）。")
    }

    # Optional portable tool hook (non-intrusive)
    $optToolsInfo = [PSCustomObject]@{ Enabled = $false; Sigcheck = ""; Autorunsc = "" }
    if ($config.PSObject.Properties.Name -contains "optionalPortableTools" -and $config.optionalPortableTools.enabled) {
        $optToolsInfo.Enabled = $true
        $optToolsInfo.Sigcheck = Resolve-OptionalTool -ConfiguredPath ([string]$config.optionalPortableTools.sigcheckPath) -CommandName "sigcheck64.exe" -ProjectRoot $ProjectRoot
        $optToolsInfo.Autorunsc = Resolve-OptionalTool -ConfiguredPath ([string]$config.optionalPortableTools.autorunscPath) -CommandName "autorunsc64.exe" -ProjectRoot $ProjectRoot
    }

    # Save snapshot
    $snapshotPath = Join-Path (Join-Path $projectRoot "snapshots") ("security_{0}.json" -f $stampSlug)
    $snapshotObj = [PSCustomObject]@{
        schemaVersion      = "1.0"
        module             = "security"
        mode               = $Mode
        timestamp          = $stampHuman
        isAdmin            = $isAdmin
        os                 = [PSCustomObject]@{ Caption = [string]$os.Caption; Version = [string]$os.Version; Build = [string]$os.BuildNumber; LatestHotfix = if ($latestHotfix) { $latestHotfix.HotFixID } else { "" }; HotfixAgeDays = $hotfixAgeDays }
        defenderStatus     = $defenderStatus
        exclusions         = [PSCustomObject]@{
            accessLimited   = $exclAccessLimited
            hideFromAdmins  = $hideExclFlag
            paths           = @($exclPathEntries | ForEach-Object { [PSCustomObject]@{ SafePath = $_.SafePath; ZoneLabel = $_.ZoneLabel; Exists = $_.Exists; IsDangerous = $_.IsDangerous } })
            extensions      = $exclExts
            processes       = @($exclProcs | ForEach-Object { Protect-LocalPath -Text ([string]$_) -SanitizationConfig $san })
            ipAddresses     = $exclIps
            policyPathCount = $policyExclPaths.Count
        }
        firewallProfiles   = $fwProfiles
        uacEnabled         = $uacEnabled
        rdpEnabled         = $rdpEnabled
        localAdmins        = $localAdmins
        defenderEvents     = @($defenderEvents.ToArray())
        newServiceEvents   = @($newServiceEvents.ToArray())
        exclusionLiveProcs = @($exclLiveProcs.ToArray())
        exclusionFileHits  = @($exclFileHits.ToArray())
        unsignedProcesses  = @($unsignedProcs.ToArray())
        suspiciousProcs    = @($suspiciousProcs.ToArray())
        optionalTools      = $optToolsInfo
        warnings           = @($warnings.ToArray())
        findings           = @($findings.ToArray())
    }
    Write-Utf8NoBomFile -Path $snapshotPath -Content ($snapshotObj | ConvertTo-Json -Depth 10)

    # Render Markdown report
    $reportPath = Join-Path (Join-Path $projectRoot "reports") ("security_{0}.md" -f $stampSlug)
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine("# Windows 安全态势与 Defender 排除区只读体检报告")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("- **采集时间**：$stampHuman ｜ **模式**：``$Mode`` ｜ **权限**：$(if ($isAdmin) { '✅ 管理员' } else { '⚠️ 普通用户（部分项受限）' })")
    [void]$md.AppendLine("- **系统版本**：$($os.Caption) (Build $($os.BuildNumber)) ｜ **最新补丁**：$(if ($latestHotfix) { "$($latestHotfix.HotFixID)（距今 $hotfixAgeDays 天）" } else { '未检出' })")
    [void]$md.AppendLine("- **Defender 态势**：实时防护=$(if ($defenderStatus.RealTimeProtection) { '✅ 开' } else { '🔴 关' }) ｜ 防篡改=$(if ($defenderStatus.IsTamperProtected) { '✅ 开' } else { '🔴 关' }) ｜ 病毒库年龄=$($defenderStatus.SignatureAgeDays) 天")
    [void]$md.AppendLine("- **排除区清点**：路径 **$($exclPathEntries.Count)** 条 ｜ 扩展名 **$($exclExts.Count)** 条 ｜ 进程 **$($exclProcs.Count)** 条 ｜ 排除区活体进程 **$($exclLiveProcs.Count)** 个 ｜ 无签名增量/摸底文件 **$($exclFileHits.Count)** 个")
    [void]$md.AppendLine("")

    if ($warnings.Count -gt 0) {
        [void]$md.AppendLine("> [!WARNING]")
        foreach ($w in $warnings) { [void]$md.AppendLine("> - $w") }
        [void]$md.AppendLine("")
    }

    [void]$md.AppendLine("## 一、Defender 排除项审计")
    [void]$md.AppendLine("")
    if ($exclPathEntries.Count -eq 0 -and $exclExts.Count -eq 0 -and $exclProcs.Count -eq 0) {
        $emptyExclNote = if ($exclAccessLimited) { "_当前非管理员权限，Windows 默认对普通用户隐藏排除项；请使用管理员权限复核。_" } else { "🟢 未检出排除项。" }
        [void]$md.AppendLine($emptyExclNote)
    } else {
        [void]$md.AppendLine("| 类型 | 用途标签 | 目标 | 存在/风险 |")
        [void]$md.AppendLine("| :--- | :--- | :--- | :--- |")
        foreach ($e in $exclPathEntries) {
            $riskText = if ($e.IsDangerous) { "🔴 过宽危险排除" } elseif (-not $e.Exists) { "🟡 目录不存在（建议清理）" } else { "存在" }
            [void]$md.AppendLine("| Path | ``$($e.ZoneLabel)`` | ``$(Escape-MarkdownCell $e.SafePath)`` | $riskText |")
        }
        foreach ($x in $exclExts) {
            [void]$md.AppendLine("| Extension | - | ``.$(Escape-MarkdownCell ([string]$x))`` | 🟡 全局后缀跳过 |")
        }
        foreach ($p in $exclProcs) {
            [void]$md.AppendLine("| Process | - | ``$(Escape-MarkdownCell (Protect-LocalPath -Text ([string]$p) -SanitizationConfig $san))`` | 🟡 进程读写跳过 |")
        }
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("## 二、异常行为、排除区活体与无签名进程")
    [void]$md.AppendLine("")
    if ($suspiciousProcs.Count -gt 0) {
        [void]$md.AppendLine("### 2.1 高关注行为进程（伪装/临时目录/LOLBin）")
        [void]$md.AppendLine("| PID | 进程 | 父进程 | 触发原因 | 路径/命令行 |")
        [void]$md.AppendLine("| ---: | :--- | :--- | :--- | :--- |")
        foreach ($sp in $suspiciousProcs) {
            [void]$md.AppendLine("| $($sp.PID) | ``$($sp.Name)`` | ``$($sp.Parent)`` | $($sp.Reason) | ``$(Escape-MarkdownCell $sp.Path)`` / ``$(Escape-MarkdownCell $sp.CommandLine)`` |")
        }
        [void]$md.AppendLine("")
    }

    [void]$md.AppendLine("### 2.2 排除区活跃进程（共 $($exclLiveProcs.Count) 个）")
    if ($exclLiveProcs.Count -eq 0) {
        [void]$md.AppendLine("- 当前未检测到正在排除区内运行的进程。")
    } else {
        [void]$md.AppendLine("| PID | 进程 | 标签 | 签名 | 路径 |")
        [void]$md.AppendLine("| ---: | :--- | :--- | :--- | :--- |")
        foreach ($lp in ($exclLiveProcs | Select-Object -First 40)) {
            [void]$md.AppendLine("| $($lp.PID) | ``$($lp.Name)`` | ``$($lp.ZoneLabel)`` | ``$($lp.SigStatus)`` | ``$(Escape-MarkdownCell $lp.Path)`` |")
        }
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("### 2.3 无有效签名运行中进程（共 $($unsignedProcs.Count) 个，展示前 30）")
    if ($unsignedProcs.Count -eq 0) {
        [void]$md.AppendLine("🟢 所有可访问运行中进程均具备有效数字签名。")
    } else {
        [void]$md.AppendLine("| PID | 进程 | 父进程 | 签名状态 | 路径 |")
        [void]$md.AppendLine("| ---: | :--- | :--- | :--- | :--- |")
        foreach ($up in ($unsignedProcs | Select-Object -First 30)) {
            [void]$md.AppendLine("| $($up.PID) | ``$($up.Name)`` | ``$($up.Parent)`` | ``$($up.SigStatus)`` | ``$(Escape-MarkdownCell $up.Path)`` |")
        }
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("## 三、本模块检出清单（共 $($findings.Count) 项）")
    [void]$md.AppendLine("")
    if ($findings.Count -eq 0) {
        [void]$md.AppendLine("🟢 未检出显著安全告警。")
    } else {
        foreach ($f in ($findings | Select-Object -First 50)) {
            [void]$md.AppendLine("- $(Get-RiskBadge $f.Severity) **[$($f.Category)] $($f.Title)**：$($f.Evidence)")
        }
        if ($findings.Count -gt 50) {
            [void]$md.AppendLine("- _（其余 $($findings.Count - 50) 项已完整保存在脱敏 JSON 快照中供 AI 安全总监批处理）_")
        }
    }
    [void]$md.AppendLine("")
    [void]$md.AppendLine("_原始脱敏快照：``snapshots/security_${stampSlug}.json``_")
    Write-Utf8NoBomFile -Path $reportPath -Content $md.ToString()

    $status = Get-ModuleStatusFromFindings -Findings @($findings.ToArray())
    $summaryText = "RTP=$(if ($defenderStatus.RealTimeProtection) {'ON'} else {'OFF'}), Tamper=$(if ($defenderStatus.IsTamperProtected) {'ON'} else {'OFF'}), ExclPaths=$($exclPathEntries.Count), UnsignedProcs=$($unsignedProcs.Count), Findings=$($findings.Count)"

    return [PSCustomObject]@{
        Module       = "security"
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
