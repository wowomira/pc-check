#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet("all", "memory", "security", "startup", "network", "disk", "hardware")]
    [string]$Module = "all",

    [ValidateSet("diff", "zero-trust")]
    [string]$Mode = "diff",

    [string]$ConfigPath = "",

    [switch]$RunTriage,

    [switch]$NotifyOnAlert,

    [switch]$Quiet
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Load shared libraries
$libDir = Join-Path $PSScriptRoot "lib"
. (Join-Path $libDir "Common.ps1")
. (Join-Path $libDir "ProcessTree.ps1")
. (Join-Path $libDir "Baseline.ps1")

$projectRoot = Get-ProjectRoot -StartPath $PSScriptRoot
$isAdmin = Test-IsAdministrator

# Ordered module registry
$ModuleOrder = @("security", "startup", "network", "memory", "disk", "hardware")
$ModuleRegistry = @{
    "security" = @{
        ScriptPath    = Join-Path (Join-Path $PSScriptRoot "modules") "Check-Security.ps1"
        DefaultConfig = Join-Path (Join-Path $projectRoot "config") "security-check.json"
        EntryFunction = "Invoke-SecurityCheck"
        DisplayName   = "安全态势与排除区防线"
    }
    "startup" = @{
        ScriptPath    = Join-Path (Join-Path $PSScriptRoot "modules") "Check-Startup.ps1"
        DefaultConfig = Join-Path (Join-Path $projectRoot "config") "startup-check.json"
        EntryFunction = "Invoke-StartupCheck"
        DisplayName   = "持久化与自启全景"
    }
    "network" = @{
        ScriptPath    = Join-Path (Join-Path $PSScriptRoot "modules") "Check-Network.ps1"
        DefaultConfig = Join-Path (Join-Path $projectRoot "config") "network-check.json"
        EntryFunction = "Invoke-NetworkCheck"
        DisplayName   = "网络端口与外联审计"
    }
    "memory" = @{
        ScriptPath    = Join-Path (Join-Path $PSScriptRoot "modules") "Check-Memory.ps1"
        DefaultConfig = Join-Path (Join-Path $projectRoot "config") "memory-check.json"
        EntryFunction = "Invoke-MemoryCheck"
        DisplayName   = "内存深度诊断"
    }
    "disk" = @{
        ScriptPath    = Join-Path (Join-Path $PSScriptRoot "modules") "Check-Disk.ps1"
        DefaultConfig = Join-Path (Join-Path $projectRoot "config") "disk-check.json"
        EntryFunction = "Invoke-DiskCheck"
        DisplayName   = "磁盘与空间热点"
    }
    "hardware" = @{
        ScriptPath    = Join-Path (Join-Path $PSScriptRoot "modules") "Check-Hardware.ps1"
        DefaultConfig = Join-Path (Join-Path $projectRoot "config") "hardware-check.json"
        EntryFunction = "Invoke-HardwareCheck"
        DisplayName   = "硬件健康与系统稳定"
    }
}

$targets = if ($Module -eq "all") { $ModuleOrder } else { @($Module) }
if ($Module -eq "all" -and -not [string]::IsNullOrWhiteSpace($ConfigPath)) {
    Write-Warning "运行 -Module all 时将忽略单一 -ConfigPath 参数，各模块使用 config/<module>-check.json。"
}

$baseline = Read-GoldenBaseline -ProjectRoot $projectRoot
$effectiveMode = $Mode
$autoZeroTrustHint = $false
if ($Mode -eq "diff" -and $null -eq $baseline) {
    $autoZeroTrustHint = $true
}

$timestamp = Get-Date
$stampSlug = $timestamp.ToString("yyyyMMdd_HHmmss")
$stampHuman = $timestamp.ToString("yyyy-MM-dd HH:mm:ss")

$moduleResults = New-Object System.Collections.Generic.List[object]
$allFindings = New-Object System.Collections.Generic.List[object]

foreach ($modName in $targets) {
    $spec = $ModuleRegistry[$modName]
    $cfgPath = if ($Module -ne "all" -and -not [string]::IsNullOrWhiteSpace($ConfigPath)) { $ConfigPath } else { $spec.DefaultConfig }

    if (-not (Test-Path -Path $spec.ScriptPath -PathType Leaf)) {
        throw "Module script not found: $($spec.ScriptPath)"
    }
    . $spec.ScriptPath

    $res = & $spec.EntryFunction -ProjectRoot $projectRoot -ConfigPath $cfgPath -Mode $effectiveMode
    $moduleResults.Add($res)

    if ($res.PSObject.Properties.Name -contains "Findings" -and $res.Findings) {
        foreach ($f in @($res.Findings)) {
            $allFindings.Add($f)
        }
    }
}

# Compare aggregated findings against Golden Baseline
$diffOutcome = Compare-FindingsWithBaseline -Findings @($allFindings.ToArray()) -Baseline $baseline -Mode $effectiveMode
$activeFindings = @($diffOutcome.ActiveFindings)
$suppressedFindings = @($diffOutcome.SuppressedFindings)
$needsTriageFindings = @($activeFindings | Where-Object { $_.NeedsAiTriage })
$hardRedFindings = @($activeFindings | Where-Object { $_.IsHardRed })

# Persist unified anomalies bundle for AI Security Director & Baseline Sealing
$anomaliesPath = Join-Path (Join-Path $projectRoot "snapshots") ("anomalies_{0}.json" -f $stampSlug)
$anomaliesPayload = [PSCustomObject]@{
    schemaVersion      = "1.0"
    timestamp          = $stampHuman
    scope              = $Module
    mode               = $effectiveMode
    isAdmin            = $isAdmin
    hasBaseline        = $diffOutcome.HasBaseline
    baselineSealedAt   = $diffOutcome.BaselineSealedAt
    autoZeroTrustHint  = $autoZeroTrustHint
    modules            = @($moduleResults | ForEach-Object {
        [PSCustomObject]@{
            module       = $_.Module
            status       = $_.Status
            summaryText  = $_.SummaryText
            reportPath   = $_.ReportPath
            snapshotPath = $_.SnapshotPath
            findingCount = if ($_.PSObject.Properties.Name -contains "Findings") { @($_.Findings).Count } else { 0 }
        }
    })
    counts             = [PSCustomObject]@{
        totalRaw        = $allFindings.Count
        active          = $activeFindings.Count
        suppressed      = $suppressedFindings.Count
        needsAiTriage   = $needsTriageFindings.Count
        hardRed         = $hardRedFindings.Count
    }
    activeFindings     = $activeFindings
    suppressedFindings = $suppressedFindings
    allFindings        = @($allFindings.ToArray())
}
Write-Utf8NoBomFile -Path $anomaliesPath -Content ($anomaliesPayload | ConvertTo-Json -Depth 10)

# Write consolidated summary report when running -Module all
$summaryReportPath = ""
if ($Module -eq "all") {
    $summaryReportPath = Join-Path (Join-Path $projectRoot "reports") ("all_{0}.md" -f $stampSlug)
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine("# 电脑全维度只读体检总览报告")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("- **体检时间**：$stampHuman")
    [void]$md.AppendLine("- **运行模式**：``$effectiveMode``（$(if ($effectiveMode -eq 'zero-trust') { '首次/强制零信任全量摸底，不自动放过任何现有项' } else { '常态化基线漂移比对' })）")
    [void]$md.AppendLine("- **执行权限**：$(if ($isAdmin) { '✅ 管理员权限（全量覆盖）' } else { '⚠️ 普通用户权限（部分 Defender 排除项、安全事件日志与系统路径受限，建议首次零信任时以管理员终端重跑）' })")
    [void]$md.AppendLine("- **黄金基线**：$(if ($diffOutcome.HasBaseline) { "已封存（封存时间：$($diffOutcome.BaselineSealedAt)）" } else { '未封存（首次审查确认安全后请执行 Manage-Baseline.ps1 -Action Seal）' })")
    [void]$md.AppendLine("- **异常统计**：原始检出 **$($allFindings.Count)** 项｜基线静默 **$($suppressedFindings.Count)** 项｜**待关注/漂移 $($activeFindings.Count) 项**（其中需 AI 安全总监研判 **$($needsTriageFindings.Count)** 项，硬红灯 **$($hardRedFindings.Count)** 项）")
    [void]$md.AppendLine("")

    if ($autoZeroTrustHint) {
        [void]$md.AppendLine("> [!IMPORTANT]")
        [void]$md.AppendLine("> 尚未建立本机黄金基线。建议先使用 ``-Module all -Mode zero-trust`` 完成首次零信任初审并经 AI 安全总监复核后，再封存基线进入低噪常态化巡检。")
        [void]$md.AppendLine("")
    }

    [void]$md.AppendLine("## 一、六大模块健康仪表盘")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("| 模块 | 维度 | 状态 | 核心摘要 | 详报文件 |")
    [void]$md.AppendLine("| :--- | :--- | :---: | :--- | :--- |")
    foreach ($r in $moduleResults) {
        $badge = Get-RiskBadge $r.Status
        if ($r.Status -eq "OK") { $badge = "🟢" }
        $disp = $ModuleRegistry[$r.Module].DisplayName
        $repLeaf = Split-Path -Path $r.ReportPath -Leaf
        [void]$md.AppendLine("| ``$($r.Module)`` | $disp | $badge $($r.Status) | $(Escape-MarkdownCell $r.SummaryText) | ``reports/$repLeaf`` |")
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("## 二、待 AI 安全总监研判与基线漂移清单")
    [void]$md.AppendLine("")
    if ($activeFindings.Count -eq 0) {
        [void]$md.AppendLine("🟢 本次体检未发现相对黄金基线的新增异常或硬红灯告警。")
    } else {
        [void]$md.AppendLine("| 等级 | 模块 | 类别 | 漂移状态 | 事项 | 证据摘要 |")
        [void]$md.AppendLine("| :---: | :--- | :--- | :--- | :--- | :--- |")
        foreach ($f in ($activeFindings | Sort-Object @{Expression={ switch ($_.Severity) { "CRIT"{1} "HIGH"{2} "WARN"{3} "MEDIUM"{4} "LOW"{5} default{6} } }}, Module)) {
            $b = Get-RiskBadge $f.Severity
            [void]$md.AppendLine("| $b $($f.Severity) | ``$($f.Module)`` | $(Escape-MarkdownCell $f.Category) | ``$($f.DriftStatus)`` | $(Escape-MarkdownCell $f.Title) | $(Escape-MarkdownCell $f.Evidence) |")
        }
    }
    [void]$md.AppendLine("")
    [void]$md.AppendLine("---")
    [void]$md.AppendLine("_聚合异常包：``snapshots/anomalies_${stampSlug}.json``（供「AI 安全总监」深度研判与基线封存使用，已由 ``.gitignore`` 保护不入库）_")
    Write-Utf8NoBomFile -Path $summaryReportPath -Content $md.ToString()
}

# Optional AI Security Director headless triage gate
$triageResult = $null
if ($RunTriage) {
    $triageScript = Join-Path (Join-Path $projectRoot "triage") "Invoke-AiTriage.ps1"
    if (Test-Path -Path $triageScript -PathType Leaf) {
        $triageArgs = @{
            AnomaliesPath = $anomaliesPath
        }
        if ($NotifyOnAlert) { $triageArgs["NotifyOnAlert"] = $true }
        $triageResult = & $triageScript @triageArgs
    } else {
        Write-Warning "未找到无人值守初审脚本: $triageScript"
    }
}

$finalResult = if ($Module -eq "all") {
    [PSCustomObject]@{
        Module             = "all"
        Mode               = $effectiveMode
        Timestamp          = $stampHuman
        IsAdmin            = $isAdmin
        Status             = Get-ModuleStatusFromFindings -Findings $activeFindings
        ReportPath         = $summaryReportPath
        AnomaliesPath      = $anomaliesPath
        ActiveCount        = $activeFindings.Count
        SuppressedCount    = $suppressedFindings.Count
        NeedsTriageCount   = $needsTriageFindings.Count
        HardRedCount       = $hardRedFindings.Count
        ModuleResults      = @($moduleResults.ToArray())
        TriageResult       = $triageResult
    }
} else {
    $single = $moduleResults[0]
    $single | Add-Member -NotePropertyName "Mode" -NotePropertyValue $effectiveMode -Force
    $single | Add-Member -NotePropertyName "AnomaliesPath" -NotePropertyValue $anomaliesPath -Force
    $single | Add-Member -NotePropertyName "ActiveCount" -NotePropertyValue $activeFindings.Count -Force
    $single | Add-Member -NotePropertyName "SuppressedCount" -NotePropertyValue $suppressedFindings.Count -Force
    $single | Add-Member -NotePropertyName "TriageResult" -NotePropertyValue $triageResult -Force
    $single
}

if (-not $Quiet) {
    Write-Output ("=== PC Check [{0} | mode={1} | admin={2}] Completed ({3}) ===" -f $Module, $effectiveMode, $isAdmin, $stampHuman)
    foreach ($r in $moduleResults) {
        Write-Output ("  [{0,-8}] {1,-4} | {2}" -f $r.Module, $r.Status, $r.SummaryText)
    }
    Write-Output ("Findings : raw={0}, active={1}, suppressed={2}, needsAiTriage={3}, hardRed={4}" -f $allFindings.Count, $activeFindings.Count, $suppressedFindings.Count, $needsTriageFindings.Count, $hardRedFindings.Count)
    if ($summaryReportPath) {
        Write-Output "Summary  : $summaryReportPath"
    } else {
        Write-Output "Report   : $($moduleResults[0].ReportPath)"
    }
    Write-Output "Anomalies: $anomaliesPath"
}

return $finalResult
