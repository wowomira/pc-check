#Requires -Version 5.1
Set-StrictMode -Version Latest

function Invoke-MemoryCheck {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot,
        [Parameter(Mandatory = $true)]
        [string]$ConfigPath,
        [ValidateSet("diff", "zero-trust")]
        [string]$Mode = "diff"
    )

    $config = Read-JsonConfig -Path $ConfigPath
    $timestamp = Get-Date
    $stampSlug = $timestamp.ToString("yyyyMMdd_HHmmss")
    $stampHuman = $timestamp.ToString("yyyy-MM-dd HH:mm:ss")

    # 1. Hardware & OS Memory Metrics (Locale-independent CIM)
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    $perfMem = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfOS_Memory
    $physSticks = @(Get-CimInstance -ClassName Win32_PhysicalMemory -ErrorAction SilentlyContinue)
    $pageFiles = @(Get-CimInstance -ClassName Win32_PageFileUsage -ErrorAction SilentlyContinue)

    $installedBytes = 0.0
    $stickSummary = @()
    foreach ($st in $physSticks) {
        $cap = [double]$st.Capacity
        $installedBytes += $cap
        $mfg = if ($st.Manufacturer) { [string]$st.Manufacturer } else { "Unknown" }
        $clk = if ($st.ConfiguredClockSpeed) { "$($st.ConfiguredClockSpeed) MHz" } else { "-" }
        $stickSummary += [PSCustomObject]@{
            Slot         = [string]$st.BankLabel
            Manufacturer = $mfg.Trim()
            Capacity_GB  = Convert-BytesToGB $cap
            Speed        = $clk
        }
    }

    $totalVisibleBytes = [double]$os.TotalVisibleMemorySize * 1KB
    $freePhysicalBytes = [double]$os.FreePhysicalMemory * 1KB
    $usedPhysicalBytes = $totalVisibleBytes - $freePhysicalBytes
    $hwReservedBytes = [math]::Max(0.0, $installedBytes - $totalVisibleBytes)
    $physUsagePct = if ($totalVisibleBytes -gt 0) { [math]::Round(($usedPhysicalBytes / $totalVisibleBytes) * 100.0, 1) } else { 0.0 }

    $committedBytes = [double]$perfMem.CommittedBytes
    $commitLimitBytes = [double]$perfMem.CommitLimit
    $commitUsagePct = if ($commitLimitBytes -gt 0) { [math]::Round(($committedBytes / $commitLimitBytes) * 100.0, 1) } else { 0.0 }

    $nonPagedPoolBytes = [double]$perfMem.PoolNonpagedBytes
    $pagedPoolBytes = [double]$perfMem.PoolPagedBytes
    $standbyCoreBytes = [double]$perfMem.StandbyCacheCoreBytes
    $standbyNormalBytes = [double]$perfMem.StandbyCacheNormalPriorityBytes
    $standbyReserveBytes = [double]$perfMem.StandbyCacheReserveBytes
    $standbyTotalBytes = $standbyCoreBytes + $standbyNormalBytes + $standbyReserveBytes
    $modifiedBytes = [double]$perfMem.ModifiedPageListBytes
    $freeZeroBytes = [double]$perfMem.FreeAndZeroPageListBytes
    $availableBytes = [double]$perfMem.AvailableBytes

    $uptimeSpan = $timestamp - $os.LastBootUpTime
    $uptimeText = "{0} 天 {1} 小时 {2} 分钟" -f [int]$uptimeSpan.TotalDays, $uptimeSpan.Hours, $uptimeSpan.Minutes

    $pageFileList = @()
    foreach ($pf in $pageFiles) {
        $pageFileList += [PSCustomObject]@{
            Name            = Protect-LocalPath -Text ([string]$pf.Name) -SanitizationConfig $config.sanitization
            Allocated_GB    = [math]::Round(([double]$pf.AllocatedBaseSize) / 1024.0, 2)
            CurrentUsage_MB = [int]$pf.CurrentUsage
            PeakUsage_MB    = [int]$pf.PeakUsage
        }
    }

    $systemSummary = [PSCustomObject]@{
        Timestamp             = $stampHuman
        OSCaption             = [string]$os.Caption
        OSVersion             = [string]$os.Version
        LastBootTime          = $os.LastBootUpTime.ToString("yyyy-MM-dd HH:mm:ss")
        Uptime                = $uptimeText
        InstalledRAM_GB       = Convert-BytesToGB $installedBytes
        TotalVisibleRAM_GB    = Convert-BytesToGB $totalVisibleBytes
        HardwareReserved_GB   = Convert-BytesToGB $hwReservedBytes
        PhysicalUsed_GB       = Convert-BytesToGB $usedPhysicalBytes
        PhysicalFree_GB       = Convert-BytesToGB $freePhysicalBytes
        PhysicalUsage_Pct     = $physUsagePct
        Available_GB          = Convert-BytesToGB $availableBytes
        StandbyCache_GB       = Convert-BytesToGB $standbyTotalBytes
        ModifiedList_GB       = Convert-BytesToGB $modifiedBytes
        FreeAndZero_GB        = Convert-BytesToGB $freeZeroBytes
        Committed_GB          = Convert-BytesToGB $committedBytes
        CommitLimit_GB        = Convert-BytesToGB $commitLimitBytes
        CommitUsage_Pct       = $commitUsagePct
        NonPagedPool_GB       = Convert-BytesToGB $nonPagedPoolBytes
        PagedPool_GB          = Convert-BytesToGB $pagedPoolBytes
        MemorySticks          = $stickSummary
        PageFiles             = $pageFileList
    }

    # 2. Enriched Process Collection & Attribution
    $processes = Get-EnrichedProcessList -Config $config

    # Build lookup map from process name -> family config
    $procToFamily = @{}
    foreach ($fam in $config.processFamilies) {
        foreach ($pname in $fam.processes) {
            $procToFamily[$pname.ToLowerInvariant()] = $fam
        }
    }

    $familyMap = @{}
    foreach ($p in $processes) {
        $keyLower = $p.Name.ToLowerInvariant()
        $famDef = $null
        if ($procToFamily.ContainsKey($keyLower)) {
            $famDef = $procToFamily[$keyLower]
            $famName = [string]$famDef.family
        } else {
            $famName = $p.Name
        }

        if (-not $familyMap.ContainsKey($famName)) {
            $familyMap[$famName] = [PSCustomObject]@{
                Family           = $famName
                Category         = if ($null -ne $famDef) { [string]$famDef.category } else { "其他进程" }
                Tier             = if ($null -ne $famDef) { [string]$famDef.tier } else { "investigate" }
                Note             = if ($null -ne $famDef) { [string]$famDef.note } else { "" }
                ProcessNames     = New-Object System.Collections.Generic.HashSet[string]
                ProcessCount     = 0
                PrivateWS_MB     = 0.0
                WorkingSet_MB    = 0.0
                PrivateCommit_MB = 0.0
                Handles          = 0
            }
        }
        $agg = $familyMap[$famName]
        [void]$agg.ProcessNames.Add($p.Name)
        $agg.ProcessCount++
        $agg.PrivateWS_MB = [math]::Round($agg.PrivateWS_MB + $p.PrivateWS_MB, 1)
        $agg.WorkingSet_MB = [math]::Round($agg.WorkingSet_MB + $p.WorkingSet_MB, 1)
        $agg.PrivateCommit_MB = [math]::Round($agg.PrivateCommit_MB + $p.PrivateCommit_MB, 1)
        $agg.Handles += $p.Handles
    }

    $familiesSorted = @($familyMap.Values | ForEach-Object {
        $ratio = if ($_.PrivateWS_MB -gt 10) { [math]::Round($_.PrivateCommit_MB / $_.PrivateWS_MB, 2) } else { 0.0 }
        [PSCustomObject]@{
            Family           = $_.Family
            Category         = $_.Category
            Tier             = $_.Tier
            Note             = $_.Note
            ProcessNames     = @($_.ProcessNames)
            ProcessCount     = $_.ProcessCount
            PrivateWS_MB     = $_.PrivateWS_MB
            WorkingSet_MB    = $_.WorkingSet_MB
            PrivateCommit_MB = $_.PrivateCommit_MB
            CommitToWSRatio  = $ratio
            Handles          = $_.Handles
        }
    } | Sort-Object PrivateWS_MB -Descending)

    $topFamilies = @($familiesSorted | Select-Object -First ([int]$config.display.topFamilies))
    $topProcesses = @($processes | Sort-Object PrivateWS_MB -Descending | Select-Object -First ([int]$config.display.topProcesses))
    $topByCommit = @($familiesSorted | Sort-Object PrivateCommit_MB -Descending | Select-Object -First 10)

    # Deep dive slices
    $webView2Hosts = @(Resolve-WebView2Hosts -Processes $processes | Select-Object -First ([int]$config.display.topWebView2Hosts))
    $antigravityProcs = @($processes | Where-Object { $_.Name -match '^(Antigravity|language_server)' } | Sort-Object PrivateCommit_MB -Descending | Select-Object -First ([int]$config.display.topDeepDivePerCategory))
    $javaProcs = @($processes | Where-Object { $_.Name -ieq 'java' -or $_.Name -ieq 'javaw' } | Sort-Object PrivateWS_MB -Descending | Select-Object -First ([int]$config.display.topDeepDivePerCategory))
    $nodeProcs = @($processes | Where-Object { $_.Name -ieq 'node' } | Sort-Object PrivateWS_MB -Descending | Select-Object -First ([int]$config.display.topDeepDivePerCategory))
    $svchostTop = @($processes | Where-Object { $_.Name -ieq 'svchost' } | Sort-Object PrivateWS_MB -Descending | Select-Object -First ([int]$config.display.topSvchostEntries))
    $memCompProc = $processes | Where-Object { $_.Name -ieq 'Memory Compression' } | Select-Object -First 1
    $memCompGB = if ($null -ne $memCompProc) { [math]::Round($memCompProc.WorkingSet_MB / 1024.0, 2) } else { 0.0 }

    # 3. Health Alerts & Diagnostics Evaluation
    $th = $config.thresholds
    $alerts = New-Object System.Collections.Generic.List[object]

    if ($systemSummary.PhysicalUsage_Pct -ge [double]$th.physicalUsageCritPct) {
        $alerts.Add([PSCustomObject]@{ Level = "严重"; Metric = "物理内存占用"; Detail = "$($systemSummary.PhysicalUsage_Pct)% ($($systemSummary.PhysicalUsed_GB) / $($systemSummary.TotalVisibleRAM_GB) GB)，已达临界阈值 $($th.physicalUsageCritPct)%" })
    } elseif ($systemSummary.PhysicalUsage_Pct -ge [double]$th.physicalUsageWarnPct) {
        $alerts.Add([PSCustomObject]@{ Level = "偏高"; Metric = "物理内存占用"; Detail = "$($systemSummary.PhysicalUsage_Pct)% ($($systemSummary.PhysicalUsed_GB) / $($systemSummary.TotalVisibleRAM_GB) GB)，接近或超过警告线 $($th.physicalUsageWarnPct)%" })
    } else {
        $alerts.Add([PSCustomObject]@{ Level = "正常偏温"; Metric = "物理内存占用"; Detail = "$($systemSummary.PhysicalUsage_Pct)% ($($systemSummary.PhysicalUsed_GB) / $($systemSummary.TotalVisibleRAM_GB) GB)，可用物理内存 $($systemSummary.Available_GB) GB（含 Standby 缓存 $($systemSummary.StandbyCache_GB) GB）" })
    }

    if ($systemSummary.CommitUsage_Pct -ge [double]$th.commitUsageCritPct) {
        $alerts.Add([PSCustomObject]@{ Level = "严重"; Metric = "系统提交内存 (Commit)"; Detail = "$($systemSummary.CommitUsage_Pct)% ($($systemSummary.Committed_GB) / $($systemSummary.CommitLimit_GB) GB)，逼近上限，存在程序闪退/黑屏/分配失败风险" })
    } elseif ($systemSummary.CommitUsage_Pct -ge [double]$th.commitUsageWarnPct) {
        $alerts.Add([PSCustomObject]@{ Level = "偏高"; Metric = "系统提交内存 (Commit)"; Detail = "$($systemSummary.CommitUsage_Pct)% ($($systemSummary.Committed_GB) / $($systemSummary.CommitLimit_GB) GB)，已超物理内存总量 ($($systemSummary.TotalVisibleRAM_GB) GB)，迫使系统大量压缩内存并扩展分页文件" })
    } else {
        $alerts.Add([PSCustomObject]@{ Level = "正常"; Metric = "系统提交内存 (Commit)"; Detail = "$($systemSummary.CommitUsage_Pct)% ($($systemSummary.Committed_GB) / $($systemSummary.CommitLimit_GB) GB)" })
    }

    if ($systemSummary.NonPagedPool_GB -ge [double]$th.nonPagedPoolCritGB) {
        $alerts.Add([PSCustomObject]@{ Level = "严重"; Metric = "非分页内核池 (NonPaged Pool)"; Detail = "$($systemSummary.NonPagedPool_GB) GB，明显高于阈值 $($th.nonPagedPoolCritGB) GB，高度怀疑驱动/内核池泄漏" })
    } elseif ($systemSummary.NonPagedPool_GB -ge [double]$th.nonPagedPoolWarnGB) {
        $alerts.Add([PSCustomObject]@{ Level = "偏高"; Metric = "非分页内核池 (NonPaged Pool)"; Detail = "$($systemSummary.NonPagedPool_GB) GB（警告线 $($th.nonPagedPoolWarnGB) GB），32 GB 机器持续开机 $($systemSummary.Uptime) 后略偏暖，建议观察重启后是否回落至 0.4~0.8 GB" })
    } else {
        $alerts.Add([PSCustomObject]@{ Level = "正常"; Metric = "非分页内核池 (NonPaged Pool)"; Detail = "$($systemSummary.NonPagedPool_GB) GB，无明显内核池泄漏迹象" })
    }

    if ($memCompGB -ge [double]$th.memoryCompressionCritGB) {
        $alerts.Add([PSCustomObject]@{ Level = "偏高"; Metric = "Memory Compression"; Detail = "${memCompGB} GB，上游提交压力极大，系统正在拼命压缩冷页" })
    } elseif ($memCompGB -ge [double]$th.memoryCompressionWarnGB) {
        $alerts.Add([PSCustomObject]@{ Level = "注意"; Metric = "Memory Compression"; Detail = "${memCompGB} GB，说明有多个应用累积了数 GB 的冷提交页被压进内存压缩区" })
    }

    $commitBloaters = @($familiesSorted | Where-Object {
        $_.PrivateCommit_MB -ge [double]$th.highCommitMinMB -and $_.CommitToWSRatio -ge [double]$th.highCommitRatioMultiplier -and $_.Family -notmatch 'Memory Compression'
    } | Select-Object -First 6)

    # 4. Build Snapshot JSON Object (strip internal helper property)
    $cleanProcesses = @($processes | Select-Object PID, ParentPID, ParentName, Name, PrivateWS_MB, WorkingSet_MB, PrivateCommit_MB, PagedMem_MB, NonPagedMem_KB, Handles, HasExactPrivateWS, StartTime, FeatureTag, ExecutablePath, CommandLine, Services)

    $snapshotObj = [PSCustomObject]@{
        schemaVersion    = $config.schemaVersion
        module           = "memory"
        generatedAt      = $stampHuman
        systemSummary    = $systemSummary
        memoryCompressionGB = $memCompGB
        alerts           = @($alerts.ToArray())
        commitBloaters   = $commitBloaters
        topFamilies      = $topFamilies
        topByCommit      = $topByCommit
        webView2Hosts    = $webView2Hosts
        deepDive         = [PSCustomObject]@{
            antigravity = @($antigravityProcs | Select-Object PID, ParentPID, Name, PrivateWS_MB, WorkingSet_MB, PrivateCommit_MB, FeatureTag, CommandLine)
            java        = @($javaProcs | Select-Object PID, ParentPID, ParentName, Name, PrivateWS_MB, WorkingSet_MB, PrivateCommit_MB, FeatureTag, ExecutablePath, CommandLine)
            node        = @($nodeProcs | Select-Object PID, ParentPID, ParentName, Name, PrivateWS_MB, WorkingSet_MB, PrivateCommit_MB, FeatureTag, CommandLine)
            svchost     = @($svchostTop | Select-Object PID, PrivateWS_MB, WorkingSet_MB, PrivateCommit_MB, Handles, Services)
        }
        topProcesses     = @($topProcesses | Select-Object PID, ParentName, Name, PrivateWS_MB, WorkingSet_MB, PrivateCommit_MB, Handles, FeatureTag)
        allProcessCount  = $cleanProcesses.Count
    }

    $snapshotPath = Join-Path (Join-Path $ProjectRoot "snapshots") "memory_${stampSlug}.json"
    $reportPath = Join-Path (Join-Path $ProjectRoot "reports") "memory_${stampSlug}.md"

    $jsonContent = $snapshotObj | ConvertTo-Json -Depth 6
    Write-Utf8NoBomFile -Path $snapshotPath -Content $jsonContent

    # 5. Render Structured Markdown Report
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine("# 电脑运行内存深度排查报告")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("> 采集时间：$stampHuman ｜ 系统：$($systemSummary.OSCaption) ($($systemSummary.OSVersion)) ｜ 持续开机：**$($systemSummary.Uptime)** ｜ 模式：**纯只读诊断（未改动任何进程或系统配置）**")
    [void]$md.AppendLine("")

    # Section 1: TL;DR
    [void]$md.AppendLine("## 一、一页结论（TL;DR）")
    [void]$md.AppendLine("")
    $top3Text = (@($topFamilies | Select-Object -First 3 | ForEach-Object { "**$($_.Family)**（专用工作集 $([math]::Round($_.PrivateWS_MB/1024,2)) GB / 私有提交 $([math]::Round($_.PrivateCommit_MB/1024,2)) GB）" }) -join "、")
    [void]$md.AppendLine("- **当前物理水位**：总可用物理内存 **$($systemSummary.TotalVisibleRAM_GB) GB**（硬件安装 $($systemSummary.InstalledRAM_GB) GB），当前已用 **$($systemSummary.PhysicalUsed_GB) GB（$($systemSummary.PhysicalUsage_Pct)%）**，剩余可用 **$($systemSummary.Available_GB) GB**。")
    [void]$md.AppendLine("- **真正值得盯紧的隐性指标**：系统**提交内存（Commit Charge）已达 $($systemSummary.Committed_GB) / $($systemSummary.CommitLimit_GB) GB（$($systemSummary.CommitUsage_Pct)%）**，已超过物理内存总量。这正是 Windows 把 **${memCompGB} GB** 塞进 ``Memory Compression`` 并分配 **$($pageFileList | ForEach-Object { $_.Allocated_GB } | Measure-Object -Sum | Select-Object -ExpandProperty Sum) GB** 分页文件的根本原因。")
    [void]$md.AppendLine("- **头号吃内存大户**：$top3Text。")
    if ($commitBloaters.Count -gt 0) {
        $bloatText = (@($commitBloaters | ForEach-Object { "**$($_.Family)**（提交 $([math]::Round($_.PrivateCommit_MB/1024,2)) GB，是物理专用工作集的 $($_.CommitToWSRatio) 倍）" }) -join "、")
        [void]$md.AppendLine("- **高提交膨胀告警（Commit >> 物理工作集）**：$bloatText —— 这些应用在后台申请了大量虚拟提交页，虽被 Windows 压缩/换出，但持续推高系统提交水位。")
    }
    [void]$md.AppendLine("- **内核与驱动健康度**：非分页内核池 **$($systemSummary.NonPagedPool_GB) GB**、分页内核池 **$($systemSummary.PagedPool_GB) GB**。")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("### 健康度速览")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("| 状态 | 检查项 | 实测结论 |")
    [void]$md.AppendLine("| :--- | :--- | :--- |")
    foreach ($a in $alerts) {
        [void]$md.AppendLine("| **$($a.Level)** | $($a.Metric) | $(Escape-MarkdownCell $a.Detail) |")
    }
    [void]$md.AppendLine("")

    # Section 2: System Memory Panorama
    [void]$md.AppendLine("## 二、内存全景拆解")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("| 维度 | 数值 | 说明 |")
    [void]$md.AppendLine("| :--- | :---: | :--- |")
    [void]$md.AppendLine("| 物理内存条总容量 | $($systemSummary.InstalledRAM_GB) GB | $(($stickSummary | ForEach-Object { "$($_.Slot): $($_.Capacity_GB)GB $($_.Speed) ($($_.Manufacturer))" }) -join ' + ') |")
    [void]$md.AppendLine("| OS 可见物理内存 / 硬件保留 | $($systemSummary.TotalVisibleRAM_GB) GB / $($systemSummary.HardwareReserved_GB) GB | 硬件保留通常用于核显/UEFI 映射，< 1 GB 属正常 |")
    [void]$md.AppendLine("| 物理已用 / 占用率 | **$($systemSummary.PhysicalUsed_GB) GB ($($systemSummary.PhysicalUsage_Pct)%)** | 对应任务管理器「使用中」近似水位 |")
    [void]$md.AppendLine("| 物理可用（Available） | $($systemSummary.Available_GB) GB | = Standby 缓存 ($($systemSummary.StandbyCache_GB) GB) + Free/Zero ($($systemSummary.FreeAndZero_GB) GB) |")
    [void]$md.AppendLine("| 已修改页（Modified） | $($systemSummary.ModifiedList_GB) GB | 等待回写或可被压缩的脏页 |")
    [void]$md.AppendLine("| **系统提交（Committed / Limit）** | **$($systemSummary.Committed_GB) / $($systemSummary.CommitLimit_GB) GB ($($systemSummary.CommitUsage_Pct)%)** | 虚拟提交上限 = 物理内存 + 分页文件；超过 85% 需尽快减负 |")
    [void]$md.AppendLine("| 内存压缩（Memory Compression） | **${memCompGB} GB** | 系统压缩冷页占用；治本需关上游高提交应用 |")
    [void]$md.AppendLine("| 非分页内核池 / 分页内核池 | $($systemSummary.NonPagedPool_GB) GB / $($systemSummary.PagedPool_GB) GB | 驱动与内核元数据占用 |")
    foreach ($pf in $pageFileList) {
        [void]$md.AppendLine("| 分页文件 ($($pf.Name)) | 已分配 $($pf.Allocated_GB) GB | 当前实占 $($pf.CurrentUsage_MB) MB / 峰值 $($pf.PeakUsage_MB) MB |")
    }
    [void]$md.AppendLine("")

    # Section 3: Application Family Leaderboard
    [void]$md.AppendLine("## 三、应用家族占用榜（Top $($topFamilies.Count)）")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("> **口径说明**：``专用工作集`` 最贴近 Windows 任务管理器「内存」列；``私有提交`` 代表应用真正向系统申请的总内存（含被压缩和分页部分），二者差距越大越说明后台堆了大量未释放内存。")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("| 排名 | 应用家族 | 类别 | 进程数 | 专用工作集 (MB) | 总工作集 (MB) | 私有提交 (MB) | 提交/物理比 |")
    [void]$md.AppendLine("| :---: | :--- | :--- | :---: | :---: | :---: | :---: | :---: |")
    $rank = 1
    foreach ($f in $topFamilies) {
        $ratioStr = if ($f.CommitToWSRatio -gt 0) { "$($f.CommitToWSRatio)x" } else { "-" }
        [void]$md.AppendLine("| $rank | **$(Escape-MarkdownCell $f.Family)** | $(Escape-MarkdownCell $f.Category) | $($f.ProcessCount) | **$($f.PrivateWS_MB)** | $($f.WorkingSet_MB) | $($f.PrivateCommit_MB) | $ratioStr |")
        $rank++
    }
    [void]$md.AppendLine("")

    # Section 4: Deep Dive into Black-Box Processes
    [void]$md.AppendLine("## 四、重点黑盒进程溯源")
    [void]$md.AppendLine("")

    # 4.1 Antigravity
    [void]$md.AppendLine("### 4.1 Antigravity IDE 及语言服务拆解（为何私有提交极高）")
    [void]$md.AppendLine("")
    if ($antigravityProcs.Count -gt 0) {
        $agWS = [math]::Round(($antigravityProcs | Measure-Object PrivateWS_MB -Sum).Sum / 1024.0, 2)
        $agCommit = [math]::Round(($antigravityProcs | Measure-Object PrivateCommit_MB -Sum).Sum / 1024.0, 2)
        [void]$md.AppendLine("共统计 Top $($antigravityProcs.Count) 个高提交进程（专用工作集汇总约 **${agWS} GB**，私有提交汇总高达 **${agCommit} GB**）：")
        [void]$md.AppendLine("")
        [void]$md.AppendLine("| PID | 进程名 | 专用工作集 (MB) | 私有提交 (MB) | 角色特征 |")
        [void]$md.AppendLine("| :---: | :--- | :---: | :---: | :--- |")
        foreach ($ap in $antigravityProcs) {
            [void]$md.AppendLine("| $($ap.PID) | $($ap.Name) | $($ap.PrivateWS_MB) | **$($ap.PrivateCommit_MB)** | $(Escape-MarkdownCell $ap.FeatureTag) |")
        }
    } else {
        [void]$md.AppendLine("当前未检测到运行中的 Antigravity 进程。")
    }
    [void]$md.AppendLine("")

    # 4.2 WebView2
    [void]$md.AppendLine("### 4.2 ``msedgewebview2`` 宿主归属分布")
    [void]$md.AppendLine("")
    if ($webView2Hosts.Count -gt 0) {
        $wvTotalCount = ($webView2Hosts | Measure-Object ProcessCount -Sum).Sum
        $wvTotalWS = [math]::Round(($webView2Hosts | Measure-Object PrivateWS_MB -Sum).Sum, 1)
        $wvTotalCommit = [math]::Round(($webView2Hosts | Measure-Object PrivateCommit_MB -Sum).Sum, 1)
        [void]$md.AppendLine("当前共有 **$wvTotalCount 个** ``msedgewebview2`` 进程（专用工作集总计 **${wvTotalWS} MB**，私有提交 **${wvTotalCommit} MB**），按真实宿主溯源如下：")
        [void]$md.AppendLine("")
        [void]$md.AppendLine("| 宿主应用 | 溯源依据 | WebView2 进程数 | 专用工作集 (MB) | 私有提交 (MB) | 脱敏数据目录 |")
        [void]$md.AppendLine("| :--- | :--- | :---: | :---: | :---: | :--- |")
        foreach ($wh in $webView2Hosts) {
            $uddDisplay = if ($wh.UserDataDir) { $wh.UserDataDir } else { "-" }
            [void]$md.AppendLine("| **$(Escape-MarkdownCell $wh.HostApp)** | $(Escape-MarkdownCell $wh.Evidence) | $($wh.ProcessCount) | **$($wh.PrivateWS_MB)** | $($wh.PrivateCommit_MB) | ``$(Escape-MarkdownCell $uddDisplay)`` |")
        }
    } else {
        [void]$md.AppendLine("当前无运行中的 ``msedgewebview2`` 进程。")
    }
    [void]$md.AppendLine("")

    # 4.3 Java
    [void]$md.AppendLine("### 4.3 ``java / javaw`` 进程真实身份溯源")
    [void]$md.AppendLine("")
    if ($javaProcs.Count -gt 0) {
        [void]$md.AppendLine("| PID | 父进程 | 专用工作集 (MB) | 私有提交 (MB) | 特征定位 | 脱敏命令行摘要 |")
        [void]$md.AppendLine("| :---: | :--- | :---: | :---: | :--- | :--- |")
        foreach ($jp in $javaProcs) {
            [void]$md.AppendLine("| $($jp.PID) | $(Escape-MarkdownCell $jp.ParentName) | **$($jp.PrivateWS_MB)** | $($jp.PrivateCommit_MB) | $(Escape-MarkdownCell $jp.FeatureTag) | ``$(Escape-MarkdownCell $jp.CommandLine)`` |")
        }
    } else {
        [void]$md.AppendLine("当前无运行中的 Java 进程。")
    }
    [void]$md.AppendLine("")

    # 4.4 Node
    [void]$md.AppendLine("### 4.4 ``node`` 进程明细（Top $($nodeProcs.Count)）")
    [void]$md.AppendLine("")
    if ($nodeProcs.Count -gt 0) {
        [void]$md.AppendLine("| PID | 父进程 | 专用工作集 (MB) | 私有提交 (MB) | 特征定位 |")
        [void]$md.AppendLine("| :---: | :--- | :---: | :---: | :--- |")
        foreach ($np in $nodeProcs) {
            [void]$md.AppendLine("| $($np.PID) | $(Escape-MarkdownCell $np.ParentName) | **$($np.PrivateWS_MB)** | $($np.PrivateCommit_MB) | $(Escape-MarkdownCell $np.FeatureTag) |")
        }
    } else {
        [void]$md.AppendLine("当前无运行中的 Node.js 进程。")
    }
    [void]$md.AppendLine("")

    # 4.5 svchost
    [void]$md.AppendLine("### 4.5 高占用 ``svchost`` 对应系统服务（Top $($svchostTop.Count)）")
    [void]$md.AppendLine("")
    if ($svchostTop.Count -gt 0) {
        [void]$md.AppendLine("| PID | 专用工作集 (MB) | 总工作集 (MB) | 私有提交 (MB) | 句柄数 | 承载 Windows 服务 |")
        [void]$md.AppendLine("| :---: | :---: | :---: | :---: | :---: | :--- |")
        foreach ($sp in $svchostTop) {
            $svcText = if ($sp.Services -and $sp.Services.Count -gt 0) { ($sp.Services -join "; ") } else { "受保护/未公开映射系统服务" }
            [void]$md.AppendLine("| $($sp.PID) | **$($sp.PrivateWS_MB)** | $($sp.WorkingSet_MB) | $($sp.PrivateCommit_MB) | $($sp.Handles) | $(Escape-MarkdownCell $svcText) |")
        }
    }
    [void]$md.AppendLine("")

    # Section 5: 3-Tier Actionable Recommendations
    [void]$md.AppendLine("## 五、三级处置建议清单（纯只读建议，需老板确认后手动或另行执行）")
    [void]$md.AppendLine("")

    $tierNow = @($familiesSorted | Where-Object { $_.Tier -eq 'actionable_now' -and ($_.PrivateWS_MB -ge 150 -or $_.PrivateCommit_MB -ge 300) })
    $tierInvestigate = @($familiesSorted | Where-Object { $_.Tier -eq 'investigate' -and ($_.PrivateWS_MB -ge 200 -or $_.PrivateCommit_MB -ge 400) })
    $tierLongTerm = @($familiesSorted | Where-Object { $_.Tier -eq 'long_term' -and ($_.PrivateWS_MB -ge 150 -or $_.PrivateCommit_MB -ge 250) })
    $tierKeep = @($familiesSorted | Where-Object { $_.Tier -eq 'normal_keep' -and $_.PrivateWS_MB -ge 150 })

    [void]$md.AppendLine("### 🔴 第一级：优先检查与高占用待核实（见效最快，关闭前请确认无未保存工作）")
    [void]$md.AppendLine("")
    if ($tierNow.Count -gt 0 -or $tierInvestigate.Count -gt 0) {
        foreach ($item in $tierNow) {
            [void]$md.AppendLine("- **$($item.Family)**（当前专用工作集 **$($item.PrivateWS_MB) MB** / 私有提交 **$($item.PrivateCommit_MB) MB**，共 $($item.ProcessCount) 进程）：$($item.Note)")
        }
        foreach ($item in $tierInvestigate) {
            $noteText = if ($item.Note) { $item.Note } else { "非核心系统进程，可结合上文溯源表确认当前是否在使用；如已闲置可直接关闭释放。" }
            [void]$md.AppendLine("- **$($item.Family)**（待确认用途，当前专用工作集 **$($item.PrivateWS_MB) MB** / 私有提交 **$($item.PrivateCommit_MB) MB**，共 $($item.ProcessCount) 进程）：$noteText")
        }
    } else {
        [void]$md.AppendLine("- 当前未发现超过阈值的高占可立即关闭应用。")
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("### 🟡 第二级：建议长期减负与配置优化（治本压低常驻基线）")
    [void]$md.AppendLine("")
    if ($tierLongTerm.Count -gt 0) {
        foreach ($item in $tierLongTerm) {
            [void]$md.AppendLine("- **$($item.Family)**（当前专用工作集 **$($item.PrivateWS_MB) MB** / 私有提交 **$($item.PrivateCommit_MB) MB**，共 $($item.ProcessCount) 进程）：$($item.Note)")
        }
    }
    if ($uptimeSpan.TotalDays -ge 3) {
        [void]$md.AppendLine("- **定期完整重启系统**：当前机器已连续开机 **$($systemSummary.Uptime)**，长时间不重启（或仅依赖 Windows 快速启动关机）会累积内核池与 Electron 提交碎片；建议每隔数天做一次「重新启动」以彻底清零内核池与提交膨胀。")
    }
    if ($systemSummary.CommitUsage_Pct -ge [double]$th.commitUsageWarnPct) {
        [void]$md.AppendLine("- **控制同时常驻的 Chromium/Electron 全家桶数量**：当前 Antigravity + ChatGPT + 微信 + 钉钉 + Edge + WebView2 叠加了数十个 Chromium 渲染进程，建议给浏览器开启「休眠标签页」，并在非办公时段退出不需要的客户端托盘。")
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("### 🟢 第三级：正常系统机制 / 缓存，无需焦虑也不必强行清理")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("- **Standby 缓存（当前 $($systemSummary.StandbyCache_GB) GB）**：Windows 预读常用程序和文件留下的加速缓存，已经算在「可用内存（$($systemSummary.Available_GB) GB）」里，程序需要时毫秒级自动让出，千万别装所谓「内存清理大师」去强清。")
    [void]$md.AppendLine("- **硬件保留内存（当前 $($systemSummary.HardwareReserved_GB) GB）**：BIOS/核显/硬件映射正常占用，32 GB 机器保留 0.5~1 GB 完全正常。")
    foreach ($item in $tierKeep) {
        [void]$md.AppendLine("- **$($item.Family)**（当前专用工作集 **$($item.PrivateWS_MB) MB**，共 $($item.ProcessCount) 进程）：$($item.Note)")
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("---")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("_原始脱敏快照：``snapshots/memory_${stampSlug}.json``（已按 ``.gitignore`` 规则不入 Git）_")

    Write-Utf8NoBomFile -Path $reportPath -Content $md.ToString()

    $memFindings = New-Object System.Collections.Generic.List[object]
    $isAdmin = Test-IsAdministrator
    if ($systemSummary.PhysicalUsage_Pct -ge [double]$th.physicalUsageCritPct) {
        $memFindings.Add((New-FindingObject -Module "memory" -Severity "CRIT" -Category "high_ram_usage" -Title "物理内存占用严重偏高：$($systemSummary.PhysicalUsage_Pct)%" -Evidence "已用 $($systemSummary.PhysicalUsed_GB) / $($systemSummary.TotalVisibleRAM_GB) GB" -Fingerprint "memory:phys_crit" -SuggestedAction "优先关闭或重启 Top 家族高占客户端。" -NeedsAiTriage $false -IsHardRed $false))
    } elseif ($systemSummary.PhysicalUsage_Pct -ge [double]$th.physicalUsageWarnPct) {
        $memFindings.Add((New-FindingObject -Module "memory" -Severity "WARN" -Category "high_ram_usage" -Title "物理内存占用偏高：$($systemSummary.PhysicalUsage_Pct)%" -Evidence "已用 $($systemSummary.PhysicalUsed_GB) / $($systemSummary.TotalVisibleRAM_GB) GB" -Fingerprint "memory:phys_warn" -SuggestedAction "关注常驻浏览器与 Electron 客户端占用。" -NeedsAiTriage $false -IsHardRed $false))
    }
    if ($systemSummary.CommitUsage_Pct -ge [double]$th.commitUsageCritPct) {
        $memFindings.Add((New-FindingObject -Module "memory" -Severity "CRIT" -Category "high_commit_charge" -Title "系统总提交逼近上限：$($systemSummary.CommitUsage_Pct)%" -Evidence "已提交 $($systemSummary.Committed_GB) / $($systemSummary.CommitLimit_GB) GB" -Fingerprint "memory:commit_crit" -SuggestedAction "尽快重启高提交 IDE/客户端或重启系统，防止程序崩溃。" -NeedsAiTriage $false -IsHardRed $false))
    } elseif ($systemSummary.CommitUsage_Pct -ge [double]$th.commitUsageWarnPct) {
        $memFindings.Add((New-FindingObject -Module "memory" -Severity "WARN" -Category "high_commit_charge" -Title "系统总提交偏高：$($systemSummary.CommitUsage_Pct)%" -Evidence "已提交 $($systemSummary.Committed_GB) / $($systemSummary.CommitLimit_GB) GB" -Fingerprint "memory:commit_warn" -SuggestedAction "关闭闲置标签页与后台托盘。" -NeedsAiTriage $false -IsHardRed $false))
    }
    if ($systemSummary.NonPagedPool_GB -ge [double]$th.nonPagedPoolCritGB) {
        $memFindings.Add((New-FindingObject -Module "memory" -Severity "HIGH" -Category "nonpaged_pool_leak" -Title "内核非分页池异常偏高：$($systemSummary.NonPagedPool_GB) GB" -Evidence "疑似驱动内存泄漏，阈值 $($th.nonPagedPoolCritGB) GB" -Fingerprint "memory:nonpaged_crit" -SuggestedAction "核查网卡/显卡/虚拟化驱动并考虑完整重启。" -NeedsAiTriage $true -IsHardRed $false))
    }

    $memStatus = Get-ModuleStatusFromFindings -Findings @($memFindings.ToArray())
    $memSummary = "RAM=$($systemSummary.PhysicalUsed_GB)/$($systemSummary.TotalVisibleRAM_GB)GB ($($systemSummary.PhysicalUsage_Pct)%), Commit=$($systemSummary.CommitUsage_Pct)%, NonPaged=$($systemSummary.NonPagedPool_GB)GB"

    return [PSCustomObject]@{
        Module              = "memory"
        Timestamp           = $stampHuman
        Status              = $memStatus
        IsAdmin             = $isAdmin
        SummaryText         = $memSummary
        SnapshotPath        = $snapshotPath
        ReportPath          = $reportPath
        Findings            = @($memFindings.ToArray())
        Warnings            = @()
        PhysicalUsage_Pct   = $systemSummary.PhysicalUsage_Pct
        PhysicalUsed_GB     = $systemSummary.PhysicalUsed_GB
        TotalVisibleRAM_GB  = $systemSummary.TotalVisibleRAM_GB
        CommitUsage_Pct     = $systemSummary.CommitUsage_Pct
        Committed_GB        = $systemSummary.Committed_GB
        CommitLimit_GB      = $systemSummary.CommitLimit_GB
        MemoryCompressionGB = $memCompGB
        NonPagedPool_GB     = $systemSummary.NonPagedPool_GB
        TopFamilies         = @($topFamilies | Select-Object -First 5)
    }
}
