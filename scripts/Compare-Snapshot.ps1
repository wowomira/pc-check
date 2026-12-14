#Requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet("all", "memory", "disk", "network")]
    [string]$Module = "all",
    [string]$BaselinePath = "",
    [string]$CurrentPath = "",
    [string]$ConfigPath = "",
    [switch]$Quiet
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path (Join-Path $PSScriptRoot "lib") "Common.ps1")

$projectRoot = Get-ProjectRoot -StartPath $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($ConfigPath)) {
    $ConfigPath = Join-Path (Join-Path $projectRoot "config") "compare-snapshot.json"
}
$cfg = Read-JsonConfig -Path $ConfigPath
$snapDir = Join-Path $projectRoot "snapshots"
$reportDir = Join-Path $projectRoot "reports"
New-Item -ItemType Directory -Force -Path $snapDir | Out-Null
New-Item -ItemType Directory -Force -Path $reportDir | Out-Null

function Format-SignedNumber {
    param([double]$Value, [string]$Unit = "", [int]$Digits = 2)
    $rounded = [math]::Round($Value, $Digits)
    $sign = if ($rounded -gt 0) { "+" } else { "" }
    if ($Unit) { return "{0}{1} {2}" -f $sign, $rounded, $Unit }
    return "{0}{1}" -f $sign, $rounded
}

function Resolve-SnapshotPair {
    param(
        [string]$ModName,
        [string]$SnapDirectory,
        [string]$ExplicitBase,
        [string]$ExplicitCurr
    )
    if (-not [string]::IsNullOrWhiteSpace($ExplicitBase) -and -not [string]::IsNullOrWhiteSpace($ExplicitCurr)) {
        if (-not (Test-Path -LiteralPath $ExplicitBase)) { throw "基线快照不存在: $ExplicitBase" }
        if (-not (Test-Path -LiteralPath $ExplicitCurr)) { throw "当前快照不存在: $ExplicitCurr" }
        return [PSCustomObject]@{
            Found        = $true
            BaselineFile = (Get-Item -LiteralPath $ExplicitBase)
            CurrentFile  = (Get-Item -LiteralPath $ExplicitCurr)
            Reason       = ""
        }
    }
    $files = @(Get-ChildItem -Path $SnapDirectory -Filter ("{0}_*.json" -f $ModName) -File -ErrorAction SilentlyContinue | Sort-Object Name)
    if ($files.Count -lt 2) {
        return [PSCustomObject]@{
            Found        = $false
            BaselineFile = $null
            CurrentFile  = $null
            Reason       = "snapshots/ 下仅找到 $($files.Count) 份 ${ModName}_*.json 快照，至少需要 2 份才能执行跨时间对比（证据不足）。"
        }
    }
    return [PSCustomObject]@{
        Found        = $true
        BaselineFile = $files[$files.Count - 2]
        CurrentFile  = $files[$files.Count - 1]
        Reason       = ""
    }
}

function Compare-MemorySnapshots {
    param($BaseObj, $CurrObj, $BaseFileName, $CurrFileName, $Thresh)

    $bSys = $BaseObj.systemSummary
    $cSys = $CurrObj.systemSummary

    $facts = New-Object System.Collections.Generic.List[object]
    $rules = New-Object System.Collections.Generic.List[object]
    $gaps = New-Object System.Collections.Generic.List[string]
    $nextChecks = New-Object System.Collections.Generic.List[string]

    $availDelta = [double]$cSys.Available_GB - [double]$bSys.Available_GB
    $physUsedDelta = [double]$cSys.PhysicalUsed_GB - [double]$bSys.PhysicalUsed_GB
    $physPctDelta = [double]$cSys.PhysicalUsage_Pct - [double]$bSys.PhysicalUsage_Pct
    $commitDelta = [double]$cSys.Committed_GB - [double]$bSys.Committed_GB
    $commitPctDelta = [double]$cSys.CommitUsage_Pct - [double]$bSys.CommitUsage_Pct
    $compDelta = [double]$CurrObj.memoryCompressionGB - [double]$BaseObj.memoryCompressionGB
    $npDelta = [double]$cSys.NonPagedPool_GB - [double]$bSys.NonPagedPool_GB

    $facts.Add([PSCustomObject]@{ Metric = "可用内存 (Available)"; Baseline = "$($bSys.Available_GB) GB"; Current = "$($cSys.Available_GB) GB"; Delta = (Format-SignedNumber $availDelta "GB"); Status = if ($availDelta -le -$Thresh.availableDropCritGB) { "🔴 明显恶化" } elseif ($availDelta -le -$Thresh.availableDropWarnGB) { "🟡 下降关注" } elseif ($availDelta -ge 1.0) { "🟢 改善释放" } else { "🟢 平稳" } })
    $facts.Add([PSCustomObject]@{ Metric = "物理已用 (Physical Used)"; Baseline = "$($bSys.PhysicalUsed_GB) GB ($($bSys.PhysicalUsage_Pct)%)"; Current = "$($cSys.PhysicalUsed_GB) GB ($($cSys.PhysicalUsage_Pct)%)"; Delta = "$(Format-SignedNumber $physUsedDelta 'GB') / $(Format-SignedNumber $physPctDelta '%' 1)"; Status = if ($physPctDelta -ge 10) { "🟡 上升明显" } else { "🟢 平稳" } })
    $facts.Add([PSCustomObject]@{ Metric = "系统提交 (Committed)"; Baseline = "$($bSys.Committed_GB) GB ($($bSys.CommitUsage_Pct)%)"; Current = "$($cSys.Committed_GB) GB ($($cSys.CommitUsage_Pct)%)"; Delta = "$(Format-SignedNumber $commitDelta 'GB') / $(Format-SignedNumber $commitPctDelta '%' 1)"; Status = if ($commitPctDelta -ge $Thresh.commitPctRiseCrit) { "🔴 提交激增" } elseif ($commitPctDelta -ge $Thresh.commitPctRiseWarn) { "🟡 提交上升" } else { "🟢 平稳" } })
    $facts.Add([PSCustomObject]@{ Metric = "内存压缩 (Compression)"; Baseline = "$($BaseObj.memoryCompressionGB) GB"; Current = "$($CurrObj.memoryCompressionGB) GB"; Delta = (Format-SignedNumber $compDelta "GB"); Status = if ($compDelta -ge 1.0) { "🟡 压缩增大" } else { "🟢 平稳" } })
    $facts.Add([PSCustomObject]@{ Metric = "非分页内核池 (NonPaged)"; Baseline = "$($bSys.NonPagedPool_GB) GB"; Current = "$($cSys.NonPagedPool_GB) GB"; Delta = (Format-SignedNumber $npDelta "GB"); Status = if ($npDelta -ge 0.5) { "🟡 池持续增长" } else { "🟢 平稳" } })

    $bBoot = [datetime]::MinValue; $cBoot = [datetime]::MinValue
    if ([datetime]::TryParse([string]$bSys.LastBootTime, [ref]$bBoot) -and [datetime]::TryParse([string]$cSys.LastBootTime, [ref]$cBoot)) {
        if ([math]::Abs(($cBoot - $bBoot).TotalSeconds) -gt 60) {
            $gaps.Add("两次内存快照跨越了系统重启（基线启动于 $($bSys.LastBootTime)，当前启动于 $($cSys.LastBootTime)），不能直接推导出单次开机内的内存泄漏结论。")
        }
    } elseif ([string]$bSys.LastBootTime -ne [string]$cSys.LastBootTime) {
        $gaps.Add("两次内存快照的启动时间记录不一致（基线 $($bSys.LastBootTime)，当前 $($cSys.LastBootTime)），请结合是否重启复核。")
    }

    # Family delta analysis
    $bFamMap = @{}
    foreach ($f in @($BaseObj.topFamilies)) { $bFamMap[[string]$f.Family] = $f }
    $famDeltas = New-Object System.Collections.Generic.List[object]
    foreach ($f in @($CurrObj.topFamilies)) {
        $name = [string]$f.Family
        $bWS = if ($bFamMap.ContainsKey($name)) { [double]$bFamMap[$name].PrivateWS_MB } else { 0.0 }
        $bCom = if ($bFamMap.ContainsKey($name)) { [double]$bFamMap[$name].PrivateCommit_MB } else { 0.0 }
        $isNew = -not $bFamMap.ContainsKey($name)
        $dWS = [math]::Round([double]$f.PrivateWS_MB - $bWS, 1)
        $dCom = [math]::Round([double]$f.PrivateCommit_MB - $bCom, 1)
        $famDeltas.Add([PSCustomObject]@{
            Family         = $name
            State          = if ($isNew) { "新入榜" } else { "存量对比" }
            BaseCommit_MB  = [math]::Round($bCom, 1)
            CurrCommit_MB  = [math]::Round([double]$f.PrivateCommit_MB, 1)
            DeltaCommit_MB = $dCom
            DeltaWS_MB     = $dWS
            ProcessCount   = [int]$f.ProcessCount
        })
    }
    $topRisers = @($famDeltas | Sort-Object -Property DeltaCommit_MB -Descending | Select-Object -First ([int]$Thresh.topDeltaCount))
    $bigRisers = @($topRisers | Where-Object { $_.DeltaCommit_MB -ge [double]$Thresh.familyCommitDeltaWarnMB })

    if ($availDelta -le -$Thresh.availableDropCritGB -or $commitPctDelta -ge $Thresh.commitPctRiseCrit) {
        $rules.Add([PSCustomObject]@{ Level = "🔴 高关注"; Summary = "内存压力显著上升：可用内存 $(Format-SignedNumber $availDelta 'GB')，系统提交率 $(Format-SignedNumber $commitPctDelta '%' 1)。" })
        $nextChecks.Add("优先检查下方提交增长 Top 家族是否堆积了未关闭浏览器页签、IDE 会话或本地推理进程（请先确认无未保存工作再决定重启/关闭）。")
    } elseif ($bigRisers.Count -gt 0) {
        $names = ($bigRisers | Select-Object -First 3 | ForEach-Object { "$($_.Family)(+$($_.DeltaCommit_MB)MB)" }) -join "、"
        $rules.Add([PSCustomObject]@{ Level = "🟡 关注"; Summary = "整体水位尚可，但个别进程家族私有提交增长超过 $($Thresh.familyCommitDeltaWarnMB) MB：$names。" })
        $nextChecks.Add("在相同负载下再隔 30~60 分钟复采一次 memory 快照，确认增长是业务峰值还是持续单调上涨。")
    } else {
        $rules.Add([PSCustomObject]@{ Level = "🟢 平稳"; Summary = "两次快照间内存核心指标无显著恶化。" })
    }

    $gaps.Add("进程家族对比仅覆盖各快照记录的 Top 20 家族；标为『新入榜』的家族可能是此前未进 Top 20，并非必然等于新启动进程。")

    return [PSCustomObject]@{
        Module       = "memory"
        BaselineFile = $BaseFileName
        CurrentFile  = $CurrFileName
        BaselineTime = [string]$bSys.Timestamp
        CurrentTime  = [string]$cSys.Timestamp
        Facts        = @($facts.ToArray())
        TopRisers    = $topRisers
        Rules        = @($rules.ToArray())
        EvidenceGaps = @($gaps.ToArray())
        NextChecks   = @($nextChecks.ToArray())
    }
}

function Compare-DiskSnapshots {
    param($BaseObj, $CurrObj, $BaseFileName, $CurrFileName, $Thresh)

    $facts = New-Object System.Collections.Generic.List[object]
    $rules = New-Object System.Collections.Generic.List[object]
    $gaps = New-Object System.Collections.Generic.List[string]
    $nextChecks = New-Object System.Collections.Generic.List[string]

    if ([bool]$BaseObj.isAdmin -ne [bool]$CurrObj.isAdmin) {
        $gaps.Add("两次磁盘快照采集权限不一致（基线 isAdmin=$($BaseObj.isAdmin)，当前 isAdmin=$($CurrObj.isAdmin)），受保护系统目录体积差异可能由权限边界变化导致。")
    }

    $bDrv = @{}
    foreach ($d in @($BaseObj.drives)) { $bDrv[[string]$d.Drive] = $d }
    foreach ($d in @($CurrObj.drives)) {
        $key = [string]$d.Drive
        if ($bDrv.ContainsKey($key)) {
            $bd = $bDrv[$key]
            $dFree = [double]$d.Free_GB - [double]$bd.Free_GB
            $dUsed = [double]$d.Used_GB - [double]$bd.Used_GB
            $st = if ($dFree -le -$Thresh.freeDropCritGB) { "🔴 剩余锐减" } elseif ($dFree -le -$Thresh.freeDropWarnGB) { "🟡 剩余下降" } elseif ($dFree -ge 2.0) { "🟢 空间释放" } else { "🟢 平稳" }
            $facts.Add([PSCustomObject]@{
                Metric   = "分区 $key ($(if($d.IsSys){'系统盘'}else{'数据盘'}))"
                Baseline = "剩余 $($bd.Free_GB) GB ($($bd.FreePct)%)"
                Current  = "剩余 $($d.Free_GB) GB ($($d.FreePct)%)"
                Delta    = "剩余 $(Format-SignedNumber $dFree 'GB') / 已用 $(Format-SignedNumber $dUsed 'GB')"
                Status   = $st
            })
            if ($dFree -le -$Thresh.freeDropWarnGB) {
                $rules.Add([PSCustomObject]@{ Level = if ($dFree -le -$Thresh.freeDropCritGB) { "🔴 高关注" } else { "🟡 关注" }; Summary = "分区 $key 剩余空间减少 $([math]::Round(-$dFree,2)) GB。" })
                $nextChecks.Add("核对分区 $key 近期新增下载、镜像缓存、临时文件或 LiveKernelReports 增长来源。")
            }
        } else {
            $facts.Add([PSCustomObject]@{ Metric = "分区 $key"; Baseline = "未挂载/未采集"; Current = "剩余 $($d.Free_GB) GB ($($d.FreePct)%)"; Delta = "新增挂载卷"; Status = "ℹ️ 新增卷" })
        }
    }

    $bHot = @{}
    foreach ($h in @($BaseObj.hotspots)) { $bHot[[string]$h.Name] = $h }
    $hotDeltas = New-Object System.Collections.Generic.List[object]
    $partialSeen = $false
    foreach ($h in @($CurrObj.hotspots)) {
        $name = [string]$h.Name
        $bSize = if ($bHot.ContainsKey($name)) { [double]$bHot[$name].Size_GB } else { 0.0 }
        $bPart = if ($bHot.ContainsKey($name)) { [bool]$bHot[$name].Partial } else { $false }
        $cPart = [bool]$h.Partial
        if ($bPart -or $cPart) { $partialSeen = $true }
        $dSize = [math]::Round([double]$h.Size_GB - $bSize, 3)
        $hotDeltas.Add([PSCustomObject]@{
            Name        = $name
            Base_GB     = [math]::Round($bSize, 3)
            Curr_GB     = [math]::Round([double]$h.Size_GB, 3)
            Delta_GB    = $dSize
            PartialFlag = if ($bPart -or $cPart) { "⚠️ PARTIAL" } else { "FULL" }
        })
    }
    $topHot = @($hotDeltas | Sort-Object -Property Delta_GB -Descending | Select-Object -First ([int]$Thresh.topDeltaCount))
    if ($partialSeen) {
        $gaps.Add("部分热点目录标记为 PARTIAL（受文件数/深度上限截断），其前后体积差值不能作为全目录精确增量，仅作下界参考。")
    }
    if ($rules.Count -eq 0) {
        $rules.Add([PSCustomObject]@{ Level = "🟢 平稳"; Summary = "各分区与热点目录空间水位无明显恶化。" })
    }

    return [PSCustomObject]@{
        Module       = "disk"
        BaselineFile = $BaseFileName
        CurrentFile  = $CurrFileName
        BaselineTime = [string]$BaseObj.timestamp
        CurrentTime  = [string]$CurrObj.timestamp
        Facts        = @($facts.ToArray())
        TopHotspots  = $topHot
        Rules        = @($rules.ToArray())
        EvidenceGaps = @($gaps.ToArray())
        NextChecks   = @($nextChecks.ToArray())
    }
}

function Compare-NetworkSnapshots {
    param($BaseObj, $CurrObj, $BaseFileName, $CurrFileName, $Thresh)

    $facts = New-Object System.Collections.Generic.List[object]
    $rules = New-Object System.Collections.Generic.List[object]
    $gaps = New-Object System.Collections.Generic.List[string]
    $nextChecks = New-Object System.Collections.Generic.List[string]

    if ([bool]$BaseObj.isAdmin -ne [bool]$CurrObj.isAdmin) {
        $gaps.Add("两次网络快照采集权限不一致（基线 isAdmin=$($BaseObj.isAdmin)，当前 isAdmin=$($CurrObj.isAdmin)），部分进程路径或签名校验结果可能不具可比性。")
    }

    $bListenMap = @{}
    foreach ($p in @($BaseObj.listeningPorts)) {
        $k = "$($p.LocalAddress):$($p.LocalPort)|$($p.ProcessName)"
        $bListenMap[$k] = $p
    }
    $cListenMap = @{}
    foreach ($p in @($CurrObj.listeningPorts)) {
        $k = "$($p.LocalAddress):$($p.LocalPort)|$($p.ProcessName)"
        $cListenMap[$k] = $p
    }

    $addedPorts = New-Object System.Collections.Generic.List[object]
    foreach ($k in $cListenMap.Keys) {
        if (-not $bListenMap.ContainsKey($k)) { $addedPorts.Add($cListenMap[$k]) }
    }
    $removedPorts = New-Object System.Collections.Generic.List[object]
    foreach ($k in $bListenMap.Keys) {
        if (-not $cListenMap.ContainsKey($k)) { $removedPorts.Add($bListenMap[$k]) }
    }

    $bEst = @($BaseObj.establishedConns).Count
    $cEst = @($CurrObj.establishedConns).Count
    $dEst = $cEst - $bEst

    $bFw = @($BaseObj.suspiciousFwRules).Count
    $cFw = @($CurrObj.suspiciousFwRules).Count
    $dFw = $cFw - $bFw

    $bProxy = "$($BaseObj.proxy.ProxyEnable)|$($BaseObj.proxy.ProxyServer)|$($BaseObj.proxy.AutoConfigURL)"
    $cProxy = "$($CurrObj.proxy.ProxyEnable)|$($CurrObj.proxy.ProxyServer)|$($CurrObj.proxy.AutoConfigURL)"
    $proxyChanged = ($bProxy -ne $cProxy)

    $bDnsText = (@($BaseObj.dnsServers) | Sort-Object Interface | ForEach-Object { "$($_.Interface)=$($_.Servers)" }) -join "; "
    $cDnsText = (@($CurrObj.dnsServers) | Sort-Object Interface | ForEach-Object { "$($_.Interface)=$($_.Servers)" }) -join "; "
    $dnsChanged = ($bDnsText -ne $cDnsText)

    $facts.Add([PSCustomObject]@{ Metric = "监听端口总数"; Baseline = "$($bListenMap.Count)"; Current = "$($cListenMap.Count)"; Delta = "新增 $($addedPorts.Count) / 关闭 $($removedPorts.Count)"; Status = if (@($addedPorts | Where-Object { $_.Exposed }).Count -gt 0) { "🔴 新增对外暴露端口" } elseif ($addedPorts.Count -gt 0) { "🟡 有新增监听" } else { "🟢 平稳" } })
    $facts.Add([PSCustomObject]@{ Metric = "活跃外联连接数"; Baseline = "$bEst"; Current = "$cEst"; Delta = (Format-SignedNumber $dEst "" 0); Status = if ([math]::Abs($dEst) -ge [int]$Thresh.establishedDeltaWarn) { "🟡 波动较大" } else { "🟢 平稳" } })
    $facts.Add([PSCustomObject]@{ Metric = "系统代理配置"; Baseline = "Enable=$($BaseObj.proxy.ProxyEnable)"; Current = "Enable=$($CurrObj.proxy.ProxyEnable)"; Delta = if ($proxyChanged) { "配置已变化" } else { "未变化" }; Status = if ($proxyChanged) { "🟡 代理变更" } else { "🟢 平稳" } })
    $facts.Add([PSCustomObject]@{ Metric = "网卡 DNS 配置"; Baseline = "$(@($BaseObj.dnsServers).Count) 接口"; Current = "$(@($CurrObj.dnsServers).Count) 接口"; Delta = if ($dnsChanged) { "DNS 已变化" } else { "未变化" }; Status = if ($dnsChanged) { "🟡 DNS 变更" } else { "🟢 平稳" } })
    $facts.Add([PSCustomObject]@{ Metric = "关注类防火墙入站规则"; Baseline = "$bFw"; Current = "$cFw"; Delta = (Format-SignedNumber $dFw "" 0); Status = if ($dFw -gt 0) { "🟡 新增放行规则" } else { "🟢 平稳" } })

    $newExposed = @($addedPorts | Where-Object { $_.Exposed })
    if ($newExposed.Count -gt 0) {
        $portStr = ($newExposed | Select-Object -First 5 | ForEach-Object { "$($_.LocalAddress):$($_.LocalPort)($($_.ProcessName))" }) -join "、"
        $rules.Add([PSCustomObject]@{ Level = "🔴 高关注"; Summary = "新增 $($newExposed.Count) 个对外（0.0.0.0/::）监听端口：$portStr。" })
        $nextChecks.Add("核查新增对外监听端口对应进程是否为预期自用服务，并检查 Windows 防火墙对该端口的 Profile 放行范围。")
    }
    if ($proxyChanged) {
        $rules.Add([PSCustomObject]@{ Level = "🟡 关注"; Summary = "系统代理配置发生变更（ProxyEnable: $($BaseObj.proxy.ProxyEnable) -> $($CurrObj.proxy.ProxyEnable)）。" })
        $nextChecks.Add("确认代理变更是否由本人手动开关代理工具引起。")
    }
    if ($dnsChanged) {
        $rules.Add([PSCustomObject]@{ Level = "🟡 关注"; Summary = "本机网卡 DNS 配置发生变化（可能由切换 Wi-Fi、VPN 或 TUN 代理导致）。" })
    }
    if ($rules.Count -eq 0) {
        $rules.Add([PSCustomObject]@{ Level = "🟢 平稳"; Summary = "网络暴露面、代理、DNS 与关注类防火墙规则未见高危变化。" })
    }

    $gaps.Add("网络快照属于时间点瞬时采样，短生命周期外联或两次采样间隙内的短暂端口监听不会被捕获。")

    return [PSCustomObject]@{
        Module       = "network"
        BaselineFile = $BaseFileName
        CurrentFile  = $CurrFileName
        BaselineTime = [string]$BaseObj.timestamp
        CurrentTime  = [string]$CurrObj.timestamp
        Facts        = @($facts.ToArray())
        AddedPorts   = @($addedPorts.ToArray() | Select-Object -First 15)
        RemovedPorts = @($removedPorts.ToArray() | Select-Object -First 15)
        Rules        = @($rules.ToArray())
        EvidenceGaps = @($gaps.ToArray())
        NextChecks   = @($nextChecks.ToArray())
    }
}

$targetModules = if ($Module -eq "all") { @("memory", "disk", "network") } else { @($Module) }
if ($Module -eq "all" -and (-not [string]::IsNullOrWhiteSpace($BaselinePath) -or -not [string]::IsNullOrWhiteSpace($CurrentPath))) {
    throw "指定 -BaselinePath/-CurrentPath 时请配合单一模块（memory / disk / network），不要传 -Module all。"
}

$now = Get-Date
$stampSlug = $now.ToString("yyyyMMdd_HHmmss")
$stampHuman = $now.ToString("yyyy-MM-dd HH:mm:ss")

$results = New-Object System.Collections.Generic.List[object]
$skippedNotes = New-Object System.Collections.Generic.List[string]

foreach ($m in $targetModules) {
    $pair = Resolve-SnapshotPair -ModName $m -SnapDirectory $snapDir -ExplicitBase $BaselinePath -ExplicitCurr $CurrentPath
    if (-not $pair.Found) {
        $skippedNotes.Add("[$m] $($pair.Reason)")
        continue
    }
    $bObj = Read-JsonConfig -Path $pair.BaselineFile.FullName
    $cObj = Read-JsonConfig -Path $pair.CurrentFile.FullName
    switch ($m) {
        "memory"  { $results.Add((Compare-MemorySnapshots -BaseObj $bObj -CurrObj $cObj -BaseFileName $pair.BaselineFile.Name -CurrFileName $pair.CurrentFile.Name -Thresh $cfg.thresholds.memory)) }
        "disk"    { $results.Add((Compare-DiskSnapshots -BaseObj $bObj -CurrObj $cObj -BaseFileName $pair.BaselineFile.Name -CurrFileName $pair.CurrentFile.Name -Thresh $cfg.thresholds.disk)) }
        "network" { $results.Add((Compare-NetworkSnapshots -BaseObj $bObj -CurrObj $cObj -BaseFileName $pair.BaselineFile.Name -CurrFileName $pair.CurrentFile.Name -Thresh $cfg.thresholds.network)) }
    }
}

$outJsonPath = Join-Path $snapDir ("diff_{0}_{1}.json" -f $Module, $stampSlug)
$outMdPath = Join-Path $reportDir ("diff_{0}_{1}.md" -f $Module, $stampSlug)

$payload = [PSCustomObject]@{
    schemaVersion = "1.0"
    generatedAt   = $stampHuman
    requested     = $Module
    comparisons   = @($results.ToArray())
    evidenceInsufficient = @($skippedNotes.ToArray())
}
Write-Utf8NoBomFile -Path $outJsonPath -Content ($payload | ConvertTo-Json -Depth 10)

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# 电脑检查 · 跨时间快照变化对比报告（$Module）")
[void]$md.AppendLine("")
[void]$md.AppendLine("- **生成时间**：$stampHuman ｜ **对比范围**：``$Module``")
[void]$md.AppendLine("- **证据原则**：严格区分「已确认事实」「确定性规则判断」「证据不足声明」与「建议只读复核」，不编造未采集原因。")
[void]$md.AppendLine("")

if ($skippedNotes.Count -gt 0) {
    [void]$md.AppendLine("## ⚠️ 证据不足 / 无法对比的模块")
    [void]$md.AppendLine("")
    foreach ($sn in $skippedNotes) { [void]$md.AppendLine("- $sn") }
    [void]$md.AppendLine("")
}

foreach ($res in $results) {
    [void]$md.AppendLine("---")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("## 模块：``$($res.Module)``（$($res.BaselineTime) → $($res.CurrentTime)）")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("- **基线快照**：``$($res.BaselineFile)`` ｜ **当前快照**：``$($res.CurrentFile)``")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("### 1. 已确认事实（指标前后对比）")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("| 指标 | 基线状态 | 当前状态 | 变化量 (Δ) | 规则标定 |")
    [void]$md.AppendLine("| :--- | :--- | :--- | :--- | :---: |")
    foreach ($f in @($res.Facts)) {
        [void]$md.AppendLine("| $($f.Metric) | $($f.Baseline) | $($f.Current) | $($f.Delta) | $($f.Status) |")
    }
    [void]$md.AppendLine("")

    if ($res.Module -eq "memory" -and @($res.TopRisers).Count -gt 0) {
        [void]$md.AppendLine("#### 进程家族私有提交变化 Top $(@($res.TopRisers).Count)")
        [void]$md.AppendLine("")
        [void]$md.AppendLine("| 进程家族 | 对比口径 | 基线 Commit (MB) | 当前 Commit (MB) | Δ Commit (MB) | Δ 专用工作集 (MB) |")
        [void]$md.AppendLine("| :--- | :---: | ---: | ---: | ---: | ---: |")
        foreach ($r in @($res.TopRisers)) {
            [void]$md.AppendLine("| $($r.Family) | $($r.State) | $($r.BaseCommit_MB) | $($r.CurrCommit_MB) | $(Format-SignedNumber $r.DeltaCommit_MB '' 1) | $(Format-SignedNumber $r.DeltaWS_MB '' 1) |")
        }
        [void]$md.AppendLine("")
    }

    if ($res.Module -eq "disk" -and @($res.TopHotspots).Count -gt 0) {
        [void]$md.AppendLine("#### 热点目录体积变化 Top $(@($res.TopHotspots).Count)")
        [void]$md.AppendLine("")
        [void]$md.AppendLine("| 热点目录 | 基线 (GB) | 当前 (GB) | Δ 变化 (GB) | 采样完整性 |")
        [void]$md.AppendLine("| :--- | ---: | ---: | ---: | :---: |")
        foreach ($h in @($res.TopHotspots)) {
            [void]$md.AppendLine("| $($h.Name) | $($h.Base_GB) | $($h.Curr_GB) | $(Format-SignedNumber $h.Delta_GB '' 3) | $($h.PartialFlag) |")
        }
        [void]$md.AppendLine("")
    }

    if ($res.Module -eq "network" -and (@($res.AddedPorts).Count -gt 0 -or @($res.RemovedPorts).Count -gt 0)) {
        [void]$md.AppendLine("#### 监听端口增减明细")
        [void]$md.AppendLine("")
        if (@($res.AddedPorts).Count -gt 0) {
            [void]$md.AppendLine("- **新增监听（展示前 $(@($res.AddedPorts).Count) 条）**：")
            foreach ($ap in @($res.AddedPorts)) {
                $expTag = if ($ap.Exposed) { "🔴对外暴露" } else { "仅本机" }
                [void]$md.AppendLine("  - ``$($ap.LocalAddress):$($ap.LocalPort)`` | 进程=``$($ap.ProcessName)`` | $expTag | 签名=$($ap.SigStatus)")
            }
        }
        if (@($res.RemovedPorts).Count -gt 0) {
            [void]$md.AppendLine("- **已关闭监听（展示前 $(@($res.RemovedPorts).Count) 条）**：")
            foreach ($rp in @($res.RemovedPorts)) {
                [void]$md.AppendLine("  - ``$($rp.LocalAddress):$($rp.LocalPort)`` | 进程=``$($rp.ProcessName)``")
            }
        }
        [void]$md.AppendLine("")
    }

    [void]$md.AppendLine("### 2. 确定性规则判断")
    [void]$md.AppendLine("")
    foreach ($ru in @($res.Rules)) {
        [void]$md.AppendLine("- **$($ru.Level)**：$($ru.Summary)")
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("### 3. 证据不足与采集边界声明")
    [void]$md.AppendLine("")
    foreach ($g in @($res.EvidenceGaps)) {
        [void]$md.AppendLine("- ⚠️ $g")
    }
    [void]$md.AppendLine("")

    if (@($res.NextChecks).Count -gt 0) {
        [void]$md.AppendLine("### 4. 建议下一步只读复核")
        [void]$md.AppendLine("")
        foreach ($nc in @($res.NextChecks)) {
            [void]$md.AppendLine("- $nc")
        }
        [void]$md.AppendLine("")
    }
}

Write-Utf8NoBomFile -Path $outMdPath -Content $md.ToString()

if (-not $Quiet) {
    Write-Output "=== Snapshot Diff Completed ($Module) ==="
    Write-Output "Compared : $($results.Count) module(s) | Skipped(insufficient): $($skippedNotes.Count)"
    Write-Output "Report   : $outMdPath"
    Write-Output "Snapshot : $outJsonPath"
}

return [PSCustomObject]@{
    ComparedCount = $results.Count
    SkippedCount  = $skippedNotes.Count
    ReportPath    = $outMdPath
    SnapshotPath  = $outJsonPath
}
