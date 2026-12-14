#Requires -Version 5.1
Set-StrictMode -Version Latest

function Test-SuspiciousCommand {
    param(
        [string]$Command,
        [string[]]$Patterns
    )
    if ([string]::IsNullOrWhiteSpace($Command)) { return $false }
    foreach ($pat in @($Patterns)) {
        if ($Command -match [string]$pat) { return $true }
    }
    return $false
}

function Invoke-StartupCheck {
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
    $disp = $config.display
    $isAdmin = Test-IsAdministrator

    $timestamp = Get-Date
    $stampSlug = $timestamp.ToString("yyyyMMdd_HHmmss")
    $stampHuman = $timestamp.ToString("yyyy-MM-dd HH:mm:ss")

    $findings = New-Object System.Collections.Generic.List[object]
    $warnings = New-Object System.Collections.Generic.List[string]

    # 1. Registry Run / RunOnce
    $runKeys = @(
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run",
        "HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce",
        "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run",
        "HKLM:\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce"
    )
    $runEntries = New-Object System.Collections.Generic.List[object]
    foreach ($rk in $runKeys) {
        if (-not (Test-Path -Path $rk -ErrorAction SilentlyContinue)) { continue }
        try {
            $props = Get-ItemProperty -Path $rk -ErrorAction Stop
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -in @("PSPath", "PSParentPath", "PSChildName", "PSDrive", "PSProvider")) { continue }
                $rawVal = [string]$p.Value
                $exe = Get-ExecutableFromCommand -Command $rawVal
                $sig = Get-SafeFileSignature -FilePath $exe
                $isSusp = Test-SuspiciousCommand -Command $rawVal -Patterns @($config.suspiciousCommandPatterns)
                $safeVal = Protect-CommandLine -CommandLine $rawVal -SanitizationConfig $san -MaxLength ([int]$disp.maxCommandLineLength)

                $runEntries.Add([PSCustomObject]@{
                    Location   = $rk
                    Name       = $p.Name
                    Command    = $safeVal
                    SigStatus  = $sig.Status
                    IsMicrosoft = $sig.IsMicrosoft
                    Suspicious = $isSusp
                })

                if (-not $sig.IsMicrosoft) {
                    $sev = if ($isSusp) { "HIGH" } elseif (-not $sig.IsTrusted) { "WARN" } else { "LOW" }
                    $findings.Add((New-FindingObject -Module "startup" -Severity $sev -Category "registry_run" -Title "自启注册表项 [$($p.Name)]" -Evidence "Key=$rk | Sig=$($sig.Status) | Cmd=$safeVal" -Fingerprint ("startup:run:" + $rk.ToLowerInvariant() + ":" + $p.Name.ToLowerInvariant() + ":" + (Normalize-PathForCompare $safeVal)) -SuggestedAction "确认该自启项是否为常用软件，若无签名或命令行异常须重点排查。" -NeedsAiTriage ($isSusp -or (-not $sig.IsTrusted) -or ($Mode -eq "zero-trust")) -IsHardRed $isSusp))
                }
            }
        } catch {}
    }

    # 2. Startup Folders
    $startupFolders = @(
        (Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs\Startup"),
        (Join-Path $env:ProgramData "Microsoft\Windows\Start Menu\Programs\StartUp")
    )
    $startupFiles = New-Object System.Collections.Generic.List[object]
    $wsh = $null
    try { $wsh = New-Object -ComObject WScript.Shell } catch {}

    foreach ($sf in $startupFolders) {
        if (-not (Test-Path -LiteralPath $sf -PathType Container -ErrorAction SilentlyContinue)) { continue }
        $items = @(Get-ChildItem -LiteralPath $sf -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne "desktop.ini" })
        foreach ($it in $items) {
            $target = $it.FullName
            $args = ""
            if ($it.Extension -ieq ".lnk" -and $null -ne $wsh) {
                try {
                    $sc = $wsh.CreateShortcut($it.FullName)
                    if ($sc.TargetPath) { $target = [string]$sc.TargetPath }
                    if ($sc.Arguments) { $args = [string]$sc.Arguments }
                } catch {}
            }
            $sig = Get-SafeFileSignature -FilePath $target
            $fullCmd = ($target + " " + $args).Trim()
            $isSusp = Test-SuspiciousCommand -Command $fullCmd -Patterns @($config.suspiciousCommandPatterns)
            $safeTarget = Protect-CommandLine -CommandLine $fullCmd -SanitizationConfig $san -MaxLength ([int]$disp.maxCommandLineLength)
            $startupFiles.Add([PSCustomObject]@{
                Folder = Protect-LocalPath -Text $sf -SanitizationConfig $san
                Name = $it.Name; Target = $safeTarget; SigStatus = $sig.Status; Suspicious = $isSusp
            })
            $findings.Add((New-FindingObject -Module "startup" -Severity $(if ($isSusp) { "HIGH" } elseif (-not $sig.IsTrusted) { "WARN" } else { "LOW" }) -Category "startup_folder" -Title "启动目录项 [$($it.Name)]" -Evidence "Target=$safeTarget | Sig=$($sig.Status)" -Fingerprint ("startup:folder:" + $it.Name.ToLowerInvariant() + ":" + (Normalize-PathForCompare $safeTarget)) -SuggestedAction "核对启动目录快捷方式/脚本归属。" -NeedsAiTriage $true -IsHardRed $isSusp))
        }
    }

    # 3. Scheduled Tasks (Non-Microsoft & Active)
    $tasks = New-Object System.Collections.Generic.List[object]
    try {
        $rawTasks = @(Get-ScheduledTask -ErrorAction Stop | Where-Object { $_.State -ne "Disabled" })
        foreach ($t in $rawTasks) {
            $tPath = [string]$t.TaskPath
            $author = if ($t.Author) { [string]$t.Author } else { "" }
            if ($tPath -like "\Microsoft\Windows\*" -and ($author -match "Microsoft" -or [string]::IsNullOrWhiteSpace($author))) {
                continue
            }
            $execCmds = @()
            foreach ($act in @($t.Actions)) {
                if ($act.PSObject.Properties.Name -contains "Execute" -and $act.Execute) {
                    $aStr = ([string]$act.Execute + " " + [string]$act.Arguments).Trim()
                    $execCmds += $aStr
                }
            }
            $joinedRaw = ($execCmds -join " ; ")
            if ([string]::IsNullOrWhiteSpace($joinedRaw)) { continue }
            $firstExe = Get-ExecutableFromCommand -Command $execCmds[0]
            $sig = Get-SafeFileSignature -FilePath $firstExe
            if ($sig.IsMicrosoft -and -not (Test-SuspiciousCommand -Command $joinedRaw -Patterns @($config.suspiciousCommandPatterns))) {
                continue
            }

            $isSusp = Test-SuspiciousCommand -Command $joinedRaw -Patterns @($config.suspiciousCommandPatterns)
            $safeCmd = Protect-CommandLine -CommandLine $joinedRaw -SanitizationConfig $san -MaxLength ([int]$disp.maxCommandLineLength)
            $tasks.Add([PSCustomObject]@{
                TaskPath   = $tPath
                TaskName   = [string]$t.TaskName
                State      = [string]$t.State
                Author     = $author
                Command    = $safeCmd
                SigStatus  = $sig.Status
                Suspicious = $isSusp
            })

            $sev = if ($isSusp) { "HIGH" } elseif (-not $sig.IsTrusted) { "WARN" } else { "LOW" }
            $findings.Add((New-FindingObject -Module "startup" -Severity $sev -Category "scheduled_task" -Title "非系统计划任务：$($t.TaskName)" -Evidence "Path=$tPath | Sig=$($sig.Status) | Cmd=$safeCmd" -Fingerprint ("startup:task:" + $tPath.ToLowerInvariant() + $t.TaskName.ToLowerInvariant() + ":" + (Normalize-PathForCompare $safeCmd)) -SuggestedAction "审查任务执行命令与触发频率，防范计划任务持久化。" -NeedsAiTriage ($isSusp -or (-not $sig.IsTrusted) -or ($Mode -eq "zero-trust")) -IsHardRed $isSusp))
        }
    } catch {
        $warnings.Add("读取计划任务受限：$($_.Exception.Message)")
    }

    # 4. Non-Microsoft Auto-Start Services
    $nonMsServices = New-Object System.Collections.Generic.List[object]
    try {
        $svcs = @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop | Where-Object { $_.StartMode -in @("Auto", "Manual") -and -not [string]::IsNullOrWhiteSpace([string]$_.PathName) })
        foreach ($s in $svcs) {
            if ($s.StartMode -ne "Auto" -and $s.State -ne "Running") { continue }
            $exe = Get-ExecutableFromCommand -Command ([string]$s.PathName)
            $sig = Get-SafeFileSignature -FilePath $exe
            if ($sig.IsMicrosoft) { continue }
            $safeCmd = Protect-CommandLine -CommandLine ([string]$s.PathName) -SanitizationConfig $san -MaxLength ([int]$disp.maxCommandLineLength)
            $isSusp = Test-SuspiciousCommand -Command ([string]$s.PathName) -Patterns @($config.suspiciousCommandPatterns)
            $nonMsServices.Add([PSCustomObject]@{
                Name      = [string]$s.Name
                Display   = [string]$s.DisplayName
                State     = [string]$s.State
                StartMode = [string]$s.StartMode
                Command   = $safeCmd
                SigStatus = $sig.Status
                Signer    = $sig.SignerSubject
            })
            if ($isSusp -or (-not $sig.IsTrusted) -or ($Mode -eq "zero-trust")) {
                $sev = if ($isSusp) { "HIGH" } elseif (-not $sig.IsTrusted) { "WARN" } else { "LOW" }
                $findings.Add((New-FindingObject -Module "startup" -Severity $sev -Category "non_ms_service" -Title "非微软自启/运行服务：$($s.Name) ($($s.DisplayName))" -Evidence "State=$($s.State)/$($s.StartMode) | Sig=$($sig.Status) | Cmd=$safeCmd" -Fingerprint ("startup:service:" + ([string]$s.Name).ToLowerInvariant() + ":" + (Normalize-PathForCompare $safeCmd)) -SuggestedAction "确认服务所属软件；无签名或命令行异常服务须立即排查。" -NeedsAiTriage ($isSusp -or (-not $sig.IsTrusted)) -IsHardRed $isSusp))
            }
        }
    } catch {
        $warnings.Add("读取系统服务受限：$($_.Exception.Message)")
    }

    # 5. High-Stealth Persistence: WMI Subscriptions, IFEO Debuggers, Winlogon Shell/Userinit, PowerShell Profiles, AppInit_DLLs
    $wmiSubs = New-Object System.Collections.Generic.List[object]
    try {
        $consumers = @(Get-CimInstance -Namespace "root\subscription" -ClassName "__EventConsumer" -ErrorAction Stop)
        foreach ($c in $consumers) {
            $cName = if ($c.PSObject.Properties.Name -contains "Name") { [string]$c.Name } else { "Unnamed" }
            $cCmd = ""
            if ($c.PSObject.Properties.Name -contains "CommandLineTemplate") { $cCmd = [string]$c.CommandLineTemplate }
            elseif ($c.PSObject.Properties.Name -contains "ScriptText") { $cCmd = [string]$c.ScriptText }
            elseif ($c.PSObject.Properties.Name -contains "ExecutablePath") { $cCmd = [string]$c.ExecutablePath }
            $safeC = Protect-CommandLine -CommandLine $cCmd -SanitizationConfig $san -MaxLength 200
            $wmiSubs.Add([PSCustomObject]@{ Class = [string]$c.CimClass.CimClassName; Name = $cName; Payload = $safeC })
            if ($cName -ne "SCM Event Log Consumer") {
                $findings.Add((New-FindingObject -Module "startup" -Severity "CRIT" -Category "wmi_persistence" -Title "发现非常规 WMI 永久事件消费者：$cName" -Evidence "Class=$($c.CimClass.CimClassName) | Payload=$safeC" -Fingerprint ("startup:wmi:" + $cName.ToLowerInvariant() + ":" + (Normalize-PathForCompare $safeC)) -SuggestedAction "高隐蔽无文件持久化常用手法（MITRE T1546.003），立刻核查！" -NeedsAiTriage $true -IsHardRed $true))
            }
        }
    } catch {
        $warnings.Add("读取 root\subscription WMI 永久订阅受限（需管理员权限以全量检查）。")
    }

    $ifeoHits = New-Object System.Collections.Generic.List[object]
    $ifeoRoot = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options"
    if (Test-Path -Path $ifeoRoot -ErrorAction SilentlyContinue) {
        foreach ($sub in @(Get-ChildItem -Path $ifeoRoot -ErrorAction SilentlyContinue)) {
            try {
                $p = Get-ItemProperty -Path $sub.PSPath -ErrorAction Stop
                if ($p.PSObject.Properties.Name -contains "Debugger" -and -not [string]::IsNullOrWhiteSpace([string]$p.Debugger)) {
                    $safeDbg = Protect-CommandLine -CommandLine ([string]$p.Debugger) -SanitizationConfig $san
                    $ifeoHits.Add([PSCustomObject]@{ Target = $sub.PSChildName; Debugger = $safeDbg })
                    $findings.Add((New-FindingObject -Module "startup" -Severity "CRIT" -Category "ifeo_hijack" -Title "IFEO 映像劫持（Debugger）：$($sub.PSChildName)" -Evidence "Debugger=$safeDbg" -Fingerprint ("startup:ifeo:" + $sub.PSChildName.ToLowerInvariant() + ":" + (Normalize-PathForCompare $safeDbg)) -SuggestedAction "确认是否为自己配置的 Process Explorer 等替代工具，否则极可能为持久化劫持！" -NeedsAiTriage $true -IsHardRed $true))
                }
            } catch {}
        }
    }

    # Winlogon Shell & Userinit
    $winlogonStatus = [PSCustomObject]@{ Shell = ""; Userinit = "" }
    try {
        $wl = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" -ErrorAction Stop
        $winlogonStatus.Shell = [string]$wl.Shell
        $winlogonStatus.Userinit = [string]$wl.Userinit
        if (@($config.knownSafeWinlogonShell) -notcontains $winlogonStatus.Shell.Trim().ToLowerInvariant()) {
            $findings.Add((New-FindingObject -Module "startup" -Severity "CRIT" -Category "winlogon_hijack" -Title "Winlogon Shell 被修改" -Evidence "Shell=$($winlogonStatus.Shell)" -Fingerprint ("startup:winlogon_shell:" + $winlogonStatus.Shell.ToLowerInvariant()) -SuggestedAction "正常应为 explorer.exe，请立刻核查是否被篡改。" -NeedsAiTriage $true -IsHardRed $true))
        }
        $uiTrim = $winlogonStatus.Userinit.Trim().TrimEnd(",")
        if ($uiTrim.Contains(",") -or ($uiTrim.ToLowerInvariant() -notmatch [regex]::Escape([string]$config.knownSafeUserinitContains))) {
            $findings.Add((New-FindingObject -Module "startup" -Severity "CRIT" -Category "winlogon_hijack" -Title "Winlogon Userinit 存在附加项或异常" -Evidence "Userinit=$($winlogonStatus.Userinit)" -Fingerprint ("startup:winlogon_userinit:" + $winlogonStatus.Userinit.ToLowerInvariant()) -SuggestedAction "核查 Userinit 是否被注入额外启动程序。" -NeedsAiTriage $true -IsHardRed $true))
        }
    } catch {}

    # PowerShell Profiles
    $psProfiles = New-Object System.Collections.Generic.List[object]
    $profCandidates = @(
        $PROFILE.AllUsersAllHosts,
        $PROFILE.AllUsersCurrentHost,
        $PROFILE.CurrentUserAllHosts,
        $PROFILE.CurrentUserCurrentHost
    ) | Select-Object -Unique
    foreach ($pp in $profCandidates) {
        if (-not [string]::IsNullOrWhiteSpace($pp) -and (Test-Path -LiteralPath $pp -PathType Leaf -ErrorAction SilentlyContinue)) {
            $rawContent = [System.IO.File]::ReadAllText($pp, [System.Text.Encoding]::UTF8)
            $isSusp = Test-SuspiciousCommand -Command $rawContent -Patterns @($config.suspiciousCommandPatterns)
            $safePath = Protect-LocalPath -Text $pp -SanitizationConfig $san
            $sha = Get-SafeFileSha256 -FilePath $pp -MaxSizeMB 5
            $psProfiles.Add([PSCustomObject]@{ Path = $safePath; Length = $rawContent.Length; SHA256 = $sha; Suspicious = $isSusp })
            $findings.Add((New-FindingObject -Module "startup" -Severity $(if ($isSusp) { "CRIT" } else { "LOW" }) -Category "ps_profile" -Title "存在 PowerShell Profile 自动执行脚本" -Evidence "Path=$safePath | Len=$($rawContent.Length) | SHA256=$sha" -Fingerprint ("startup:ps_profile:" + (Normalize-PathForCompare $safePath) + ":" + $sha) -SuggestedAction "核对脚本内容是否为你本人编写，防范无文件持久化。" -NeedsAiTriage $true -IsHardRed $isSusp))
        }
    }

    # Save snapshot
    $snapshotPath = Join-Path (Join-Path $projectRoot "snapshots") ("startup_{0}.json" -f $stampSlug)
    $snapshotObj = [PSCustomObject]@{
        schemaVersion    = "1.0"
        module           = "startup"
        mode             = $Mode
        timestamp        = $stampHuman
        isAdmin          = $isAdmin
        registryRun      = @($runEntries.ToArray())
        startupFolders   = @($startupFiles.ToArray())
        scheduledTasks   = @($tasks.ToArray())
        nonMsServices    = @($nonMsServices.ToArray())
        wmiSubscriptions = @($wmiSubs.ToArray())
        ifeoDebuggers    = @($ifeoHits.ToArray())
        winlogon         = $winlogonStatus
        psProfiles       = @($psProfiles.ToArray())
        warnings         = @($warnings.ToArray())
        findings         = @($findings.ToArray())
    }
    Write-Utf8NoBomFile -Path $snapshotPath -Content ($snapshotObj | ConvertTo-Json -Depth 10)

    # Render Markdown report
    $reportPath = Join-Path (Join-Path $projectRoot "reports") ("startup_{0}.md" -f $stampSlug)
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine("# 持久化与自启全景只读体检报告")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("- **采集时间**：$stampHuman ｜ **模式**：``$Mode`` ｜ **权限**：$(if ($isAdmin) { '✅ 管理员' } else { '⚠️ 普通用户' })")
    [void]$md.AppendLine("- **全景计数**：Run 项 **$($runEntries.Count)** ｜ 启动目录 **$($startupFiles.Count)** ｜ 非系统计划任务 **$($tasks.Count)** ｜ 非微软自启/运行服务 **$($nonMsServices.Count)** ｜ WMI 订阅 **$($wmiSubs.Count)** ｜ IFEO 劫持 **$($ifeoHits.Count)** ｜ PS Profile **$($psProfiles.Count)**")
    [void]$md.AppendLine("")

    if ($warnings.Count -gt 0) {
        [void]$md.AppendLine("> [!WARNING]")
        foreach ($w in $warnings) { [void]$md.AppendLine("> - $w") }
        [void]$md.AppendLine("")
    }

    [void]$md.AppendLine("## 一、高隐蔽持久化专项（WMI / IFEO / Winlogon / PowerShell Profile）")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("- **Winlogon**：Shell=``$($winlogonStatus.Shell)`` ｜ Userinit=``$($winlogonStatus.Userinit)``")
    [void]$md.AppendLine("- **WMI 永久事件消费者**：$($wmiSubs.Count) 个")
    [void]$md.AppendLine("- **IFEO Debugger 劫持项**：$($ifeoHits.Count) 个")
    [void]$md.AppendLine("- **PowerShell Profile 文件**：$($psProfiles.Count) 个")
    [void]$md.AppendLine("")

    [void]$md.AppendLine("## 二、注册表 Run 与启动目录")
    [void]$md.AppendLine("")
    if ($runEntries.Count -eq 0 -and $startupFiles.Count -eq 0) {
        [void]$md.AppendLine("🟢 未发现 Run 项或启动目录项。")
    } else {
        [void]$md.AppendLine("| 位置 | 名称 | 签名 | 命令/目标 |")
        [void]$md.AppendLine("| :--- | :--- | :--- | :--- |")
        foreach ($r in $runEntries) {
            [void]$md.AppendLine("| ``$(Escape-MarkdownCell $r.Location)`` | $(Escape-MarkdownCell $r.Name) | ``$($r.SigStatus)`` | ``$(Escape-MarkdownCell $r.Command)`` |")
        }
        foreach ($sf in $startupFiles) {
            [void]$md.AppendLine("| 启动目录 | $(Escape-MarkdownCell $sf.Name) | ``$($sf.SigStatus)`` | ``$(Escape-MarkdownCell $sf.Target)`` |")
        }
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("## 三、非微软活跃计划任务（前 $($disp.maxScheduledTasks) 项）")
    [void]$md.AppendLine("")
    if ($tasks.Count -eq 0) {
        [void]$md.AppendLine("🟢 未发现非微软活跃计划任务。")
    } else {
        [void]$md.AppendLine("| 任务名 | 路径 | 签名 | 执行命令 |")
        [void]$md.AppendLine("| :--- | :--- | :--- | :--- |")
        foreach ($tk in ($tasks | Select-Object -First ([int]$disp.maxScheduledTasks))) {
            [void]$md.AppendLine("| $(Escape-MarkdownCell $tk.TaskName) | ``$(Escape-MarkdownCell $tk.TaskPath)`` | ``$($tk.SigStatus)`` | ``$(Escape-MarkdownCell $tk.Command)`` |")
        }
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("## 四、非微软自启/运行服务（前 $($disp.maxNonSystemServices) 项）")
    [void]$md.AppendLine("")
    if ($nonMsServices.Count -eq 0) {
        [void]$md.AppendLine("🟢 未发现非微软自启/运行服务。")
    } else {
        [void]$md.AppendLine("| 服务名 | 显示名 | 状态 | 签名 | 路径 |")
        [void]$md.AppendLine("| :--- | :--- | :--- | :--- | :--- |")
        foreach ($sv in ($nonMsServices | Select-Object -First ([int]$disp.maxNonSystemServices))) {
            [void]$md.AppendLine("| ``$(Escape-MarkdownCell $sv.Name)`` | $(Escape-MarkdownCell $sv.Display) | $($sv.State)/$($sv.StartMode) | ``$($sv.SigStatus)`` | ``$(Escape-MarkdownCell $sv.Command)`` |")
        }
    }
    [void]$md.AppendLine("")
    [void]$md.AppendLine("_原始脱敏快照：``snapshots/startup_${stampSlug}.json``_")
    Write-Utf8NoBomFile -Path $reportPath -Content $md.ToString()

    $status = Get-ModuleStatusFromFindings -Findings @($findings.ToArray())
    $summaryText = "Run=$($runEntries.Count), Tasks=$($tasks.Count), NonMsSvcs=$($nonMsServices.Count), WMI=$($wmiSubs.Count), IFEO=$($ifeoHits.Count), Findings=$($findings.Count)"

    return [PSCustomObject]@{
        Module       = "startup"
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
