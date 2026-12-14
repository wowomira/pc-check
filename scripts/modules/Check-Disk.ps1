#Requires -Version 5.1
Set-StrictMode -Version Latest

function Measure-DirectoryBounded {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [int]$MaxFiles = 80000
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Container -ErrorAction SilentlyContinue)) {
        return [PSCustomObject]@{ Exists = $false; Bytes = 0.0; FileCount = 0; Partial = $false; AccessErrors = 0 }
    }

    $totalBytes = 0.0
    $fileCount = 0
    $partial = $false
    $accessErrors = 0

    $stack = New-Object System.Collections.Stack
    $stack.Push($Path)

    while ($stack.Count -gt 0 -and -not $partial) {
        $dir = [string]$stack.Pop()
        try {
            $files = [System.IO.Directory]::GetFiles($dir)
            foreach ($f in $files) {
                $fileCount++
                try {
                    $fi = New-Object System.IO.FileInfo($f)
                    $totalBytes += [double]$fi.Length
                } catch {
                    $accessErrors++
                }
                if ($fileCount -ge $MaxFiles) {
                    $partial = $true
                    break
                }
            }
            if ($partial) { break }
            $subDirs = [System.IO.Directory]::GetDirectories($dir)
            foreach ($sd in $subDirs) {
                try {
                    $di = New-Object System.IO.DirectoryInfo($sd)
                    if (($di.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                    $stack.Push($sd)
                } catch {
                    $accessErrors++
                }
            }
        } catch {
            $accessErrors++
        }
    }

    if ($accessErrors -gt 0) { $partial = $true }
    return [PSCustomObject]@{
        Exists       = $true
        Bytes        = $totalBytes
        FileCount    = $fileCount
        Partial      = $partial
        AccessErrors = $accessErrors
    }
}

function Invoke-DiskCheck {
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
    $maxFiles = if ($config.PSObject.Properties.Name -contains "scanLimits" -and $config.scanLimits.maxFilesPerHotspot) { [int]$config.scanLimits.maxFilesPerHotspot } else { 80000 }
    $isAdmin = Test-IsAdministrator

    $timestamp = Get-Date
    $stampSlug = $timestamp.ToString("yyyyMMdd_HHmmss")
    $stampHuman = $timestamp.ToString("yyyy-MM-dd HH:mm:ss")

    $findings = New-Object System.Collections.Generic.List[object]
    $warnings = New-Object System.Collections.Generic.List[string]

    # 1. Logical Drive Watermark
    $sysDrive = if ($env:SystemDrive) { $env:SystemDrive.ToUpperInvariant() } else { "C:" }
    $drives = New-Object System.Collections.Generic.List[object]
    $sysFreeGB = 0.0

    foreach ($ld in @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction SilentlyContinue | Sort-Object DeviceID)) {
        $sizeGB = Convert-BytesToGB ([double]$ld.Size)
        $freeGB = Convert-BytesToGB ([double]$ld.FreeSpace)
        $usedGB = [math]::Round($sizeGB - $freeGB, 2)
        $freePct = if ([double]$ld.Size -gt 0) { [math]::Round(([double]$ld.FreeSpace / [double]$ld.Size) * 100.0, 1) } else { 0.0 }
        $isSys = ([string]$ld.DeviceID).ToUpperInvariant() -eq $sysDrive
        if ($isSys) { $sysFreeGB = $freeGB }

        $drives.Add([PSCustomObject]@{
            Drive   = [string]$ld.DeviceID
            Label   = [string]$ld.VolumeName
            IsSys   = $isSys
            Size_GB = $sizeGB
            Used_GB = $usedGB
            Free_GB = $freeGB
            FreePct = $freePct
        })

        if ($isSys) {
            if ($freeGB -lt [double]$th.systemDriveFreeCritGB) {
                $findings.Add((New-FindingObject -Module "disk" -Severity "CRIT" -Category "low_disk_space" -Title "系统盘 $($ld.DeviceID) 剩余空间严重告急：仅剩 ${freeGB} GB (${freePct}%)" -Evidence "总计 ${sizeGB} GB，已用 ${usedGB} GB" -Fingerprint ("disk:low_space:" + ([string]$ld.DeviceID).ToLowerInvariant()) -SuggestedAction "优先通过 Windows 存储清理临时文件、核查下表热点缓存或将模型/开发数据迁移至非系统盘。" -NeedsAiTriage $false -IsHardRed $false))
            } elseif ($freeGB -lt [double]$th.systemDriveFreeWarnGB) {
                $findings.Add((New-FindingObject -Module "disk" -Severity "WARN" -Category "low_disk_space" -Title "系统盘 $($ld.DeviceID) 剩余空间偏紧：${freeGB} GB (${freePct}%)" -Evidence "总计 ${sizeGB} GB，已用 ${usedGB} GB" -Fingerprint ("disk:warn_space:" + ([string]$ld.DeviceID).ToLowerInvariant()) -SuggestedAction "建议预留 35 GB 以上以防系统更新与分页文件受阻。" -NeedsAiTriage $false -IsHardRed $false))
            }
        } else {
            if ($freePct -lt [double]$th.otherDriveFreeCritPct) {
                $findings.Add((New-FindingObject -Module "disk" -Severity "HIGH" -Category "low_disk_space" -Title "数据盘 $($ld.DeviceID) 剩余空间告急：${freeGB} GB (${freePct}%)" -Evidence "总计 ${sizeGB} GB" -Fingerprint ("disk:low_space:" + ([string]$ld.DeviceID).ToLowerInvariant()) -SuggestedAction "建议清理大体积历史包或冷数据。" -NeedsAiTriage $false -IsHardRed $false))
            } elseif ($freePct -lt [double]$th.otherDriveFreeWarnPct) {
                $findings.Add((New-FindingObject -Module "disk" -Severity "WARN" -Category "low_disk_space" -Title "数据盘 $($ld.DeviceID) 剩余空间偏低：${freeGB} GB (${freePct}%)" -Evidence "总计 ${sizeGB} GB" -Fingerprint ("disk:warn_space:" + ([string]$ld.DeviceID).ToLowerInvariant()) -SuggestedAction "关注空间趋势。" -NeedsAiTriage $false -IsHardRed $false))
            }
        }
    }

    # 2. Hotspot Directories (Dynamic Env Var Expansion, Bounded Logical Size)
    $hotspotRows = New-Object System.Collections.Generic.List[object]
    foreach ($hs in @($config.hotspots)) {
        $expanded = Expand-DynamicPath ([string]$hs.path)
        $m = Measure-DirectoryBounded -Path $expanded -MaxFiles $maxFiles
        if (-not $m.Exists) { continue }
        $gb = Convert-BytesToGB $m.Bytes
        $safePath = Protect-LocalPath -Text $expanded -SanitizationConfig $san
        $hotspotRows.Add([PSCustomObject]@{
            Name      = [string]$hs.name
            Path      = $safePath
            Tier      = [string]$hs.tier
            Size_GB   = $gb
            FileCount = $m.FileCount
            Partial   = $m.Partial
            Note      = [string]$hs.note
        })

        if (($hs.name -match "转储|Dump|LiveKernel") -and $gb -ge [double]$th.dumpWarnGB) {
            $findings.Add((New-FindingObject -Module "disk" -Severity "WARN" -Category "large_dump_dir" -Title "系统/应用崩溃转储目录偏大：$($hs.name) (${gb} GB)" -Evidence "Path=$safePath | Files=$($m.FileCount)" -Fingerprint ("disk:dump:" + (Normalize-PathForCompare $safePath)) -SuggestedAction ([string]$hs.note) -NeedsAiTriage $false -IsHardRed $false))
        } elseif ($hs.tier -eq "actionable_now" -and $gb -ge [double]$th.hotspotWarnGB) {
            $findings.Add((New-FindingObject -Module "disk" -Severity "WARN" -Category "disk_hotspot" -Title "可核查清理热点偏大：$($hs.name) (${gb} GB)" -Evidence "Path=$safePath | Partial=$($m.Partial)" -Fingerprint ("disk:hotspot:" + (Normalize-PathForCompare $safePath)) -SuggestedAction ([string]$hs.note) -NeedsAiTriage $false -IsHardRed $false))
        }
    }

    $sortedHotspots = @($hotspotRows | Sort-Object Size_GB -Descending)

    # Save snapshot
    $snapshotPath = Join-Path (Join-Path $projectRoot "snapshots") ("disk_{0}.json" -f $stampSlug)
    $snapshotObj = [PSCustomObject]@{
        schemaVersion = "1.0"
        module        = "disk"
        mode          = $Mode
        timestamp     = $stampHuman
        isAdmin       = $isAdmin
        drives        = @($drives.ToArray())
        hotspots      = $sortedHotspots
        warnings      = @($warnings.ToArray())
        findings      = @($findings.ToArray())
    }
    Write-Utf8NoBomFile -Path $snapshotPath -Content ($snapshotObj | ConvertTo-Json -Depth 10)

    # Render Markdown report
    $reportPath = Join-Path (Join-Path $projectRoot "reports") ("disk_{0}.md" -f $stampSlug)
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine("# 磁盘空间与热点缓存只读体检报告")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("- **采集时间**：$stampHuman ｜ **原则**：严格只读，未删除或移动任何文件")
    [void]$md.AppendLine("- **口径声明**：目录体积为文件逻辑大小之和；硬链接、稀疏文件、重解析点或受权限保护目录标记为 ``PARTIAL``，不可简单相加当作可释放承诺量。")
    [void]$md.AppendLine("")

    [void]$md.AppendLine("## 一、各逻辑分区水位")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("| 盘符 | 卷标 | 总容量 (GB) | 已用 (GB) | 剩余 (GB) | 剩余占比 |")
    [void]$md.AppendLine("| :--- | :--- | ---: | ---: | ---: | ---: |")
    foreach ($d in $drives) {
        $mark = if ($d.IsSys) { "（系统盘）" } else { "" }
        [void]$md.AppendLine("| **$($d.Drive)**$mark | $(Escape-MarkdownCell $d.Label) | $($d.Size_GB) | $($d.Used_GB) | **$($d.Free_GB)** | $($d.FreePct)% |")
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("## 二、配置热点目录体积排行（按逻辑大小降序）")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("| 热点名称 | 逻辑大小 (GB) | 文件数 | 完整性 | 建议级别 | 路径与处置提示 |")
    [void]$md.AppendLine("| :--- | ---: | ---: | :---: | :---: | :--- |")
    foreach ($h in $sortedHotspots) {
        $tierLabel = switch ($h.Tier) {
            "actionable_now" { "🔴 优先核查" }
            "long_term"      { "🟡 可建缓存" }
            "investigate"    { "🟡 确认后迁移" }
            default          { "🟢 系统/数据保留" }
        }
        $pTag = if ($h.Partial) { "PARTIAL" } else { "FULL" }
        [void]$md.AppendLine("| $(Escape-MarkdownCell $h.Name) | **$($h.Size_GB)** | $($h.FileCount) | ``$pTag`` | $tierLabel | ``$(Escape-MarkdownCell $h.Path)`` — $(Escape-MarkdownCell $h.Note) |")
    }
    [void]$md.AppendLine("")
    [void]$md.AppendLine("_原始脱敏快照：``snapshots/disk_${stampSlug}.json``_")
    Write-Utf8NoBomFile -Path $reportPath -Content $md.ToString()

    $status = Get-ModuleStatusFromFindings -Findings @($findings.ToArray())
    $topHs = if ($sortedHotspots.Count -gt 0) { "$($sortedHotspots[0].Name)=$($sortedHotspots[0].Size_GB)GB" } else { "-" }
    $summaryText = "${sysDrive} Free=${sysFreeGB}GB, Drives=$($drives.Count), TopHotspot=$topHs, Findings=$($findings.Count)"

    return [PSCustomObject]@{
        Module       = "disk"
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
