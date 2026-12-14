#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Seal", "Approve", "Ignore", "FlagHigh", "ListPending", "Status")]
    [string]$Action,

    [string]$SnapshotPath = "",
    [string]$DecisionId = "",
    [string]$Note = "",
    [int]$IgnoreDays = 30,
    [string]$DecidedBy = "local_cli"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$libDir = Join-Path $PSScriptRoot "lib"
. (Join-Path $libDir "Common.ps1")
. (Join-Path $libDir "Baseline.ps1")

$projectRoot = Get-ProjectRoot -StartPath $PSScriptRoot

function Ensure-BaselineObject {
    param([string]$Root)
    $b = Read-GoldenBaseline -ProjectRoot $Root
    if ($null -eq $b) {
        return [PSCustomObject]@{
            schemaVersion        = "1.0"
            sealedAt             = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
            sealedBy             = $DecidedBy
            sourceSnapshot       = ""
            approvedFingerprints = @()
            ignoredFingerprints  = @()
        }
    }
    if (-not ($b.PSObject.Properties.Name -contains "approvedFingerprints") -or $null -eq $b.approvedFingerprints) {
        $b | Add-Member -NotePropertyName "approvedFingerprints" -NotePropertyValue @() -Force
    }
    if (-not ($b.PSObject.Properties.Name -contains "ignoredFingerprints") -or $null -eq $b.ignoredFingerprints) {
        $b | Add-Member -NotePropertyName "ignoredFingerprints" -NotePropertyValue @() -Force
    }
    return $b
}

switch ($Action) {
    "Status" {
        $b = Read-GoldenBaseline -ProjectRoot $projectRoot
        $q = Read-PendingDecisions -ProjectRoot $projectRoot
        $openItems = @($q.items | Where-Object { $_.status -in @("pending", "flagged_high") })
        if ($null -eq $b) {
            Write-Output "Golden Baseline: NOT SEALED (首次运行请使用 -Mode zero-trust 并审查后封存)"
        } else {
            Write-Output ("Golden Baseline: SEALED at {0} (approved={1}, ignored={2})" -f $b.sealedAt, @($b.approvedFingerprints).Count, @($b.ignoredFingerprints).Count)
        }
        Write-Output ("Pending Decisions: {0} open / {1} total" -f $openItems.Count, @($q.items).Count)
    }

    "ListPending" {
        $q = Read-PendingDecisions -ProjectRoot $projectRoot
        $openItems = @($q.items | Where-Object { $_.status -in @("pending", "flagged_high") })
        if ($openItems.Count -eq 0) {
            Write-Output "当前无待定夺项。"
            return
        }
        foreach ($it in $openItems) {
            $badge = Get-RiskBadge $it.severity
            Write-Output ("[{0}] {1} ({2}/{3}) {4} | 状态={5}" -f $it.id, $badge, $it.module, $it.category, $it.title, $it.status)
            if ($it.aiReasoning) {
                Write-Output ("    依据: {0}" -f $it.aiReasoning)
            }
            if ($it.suggestedAction) {
                Write-Output ("    建议: {0}" -f $it.suggestedAction)
            }
        }
    }

    "Seal" {
        if ([string]::IsNullOrWhiteSpace($SnapshotPath)) {
            $snapDir = Join-Path $projectRoot "snapshots"
            $latest = Get-ChildItem -Path $snapDir -Filter "anomalies_*.json" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if ($null -eq $latest) {
                throw "未指定 -SnapshotPath，且在 snapshots/ 下未找到 anomalies_*.json。"
            }
            $SnapshotPath = $latest.FullName
        }
        $snap = Read-JsonConfig -Path $SnapshotPath
        $baseline = Ensure-BaselineObject -Root $projectRoot
        $existingMap = @{}
        $approvedList = New-Object System.Collections.Generic.List[object]

        foreach ($entry in @($baseline.approvedFingerprints)) {
            $fp = if ($entry -is [string]) { $entry } else { [string]$entry.fingerprint }
            if (-not [string]::IsNullOrWhiteSpace($fp) -and -not $existingMap.ContainsKey($fp.ToLowerInvariant())) {
                $existingMap[$fp.ToLowerInvariant()] = $true
                $approvedList.Add($entry)
            }
        }

        $sourceFindings = @()
        if ($snap.PSObject.Properties.Name -contains "allFindings") {
            $sourceFindings = @($snap.allFindings)
        } elseif ($snap.PSObject.Properties.Name -contains "activeFindings") {
            $sourceFindings = @($snap.activeFindings)
        }

        $addedCount = 0
        $nowStr = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        foreach ($f in $sourceFindings) {
            if ($null -eq $f) { continue }
            if ($f.PSObject.Properties.Name -contains "IsHardRed" -and [bool]$f.IsHardRed) {
                # Hard red findings (e.g. Defender disabled, IFEO hijacking) are NEVER auto-sealed into baseline
                continue
            }
            $fp = [string]$f.Fingerprint
            if ([string]::IsNullOrWhiteSpace($fp)) { continue }
            $k = $fp.ToLowerInvariant()
            if (-not $existingMap.ContainsKey($k)) {
                $existingMap[$k] = $true
                $approvedList.Add([PSCustomObject]@{
                    fingerprint = $fp
                    module      = [string]$f.Module
                    category    = [string]$f.Category
                    title       = [string]$f.Title
                    approvedAt  = $nowStr
                    approvedBy  = $DecidedBy
                    note        = if ($Note) { $Note } else { "Sealed from reviewed snapshot" }
                })
                $addedCount++
            }
        }

        $baseline.sealedAt = $nowStr
        $baseline.sealedBy = $DecidedBy
        $baseline.sourceSnapshot = Split-Path -Path $SnapshotPath -Leaf
        $baseline.approvedFingerprints = @($approvedList.ToArray())
        $savedPath = Save-GoldenBaseline -ProjectRoot $projectRoot -BaselineObject $baseline
        Write-Output ("已封存黄金基线: {0}（本次新增认可指纹 {1} 条，总计 {2} 条；硬红灯项已自动跳过）" -f $savedPath, $addedCount, $approvedList.Count)
    }

    { $_ -in @("Approve", "Ignore", "FlagHigh") } {
        if ([string]::IsNullOrWhiteSpace($DecisionId)) {
            throw "执行 $Action 必须指定 -DecisionId（例如 SEC-20261214-01）。"
        }
        $cleanId = $DecisionId.Trim().TrimStart("#").ToUpperInvariant()
        $queue = Read-PendingDecisions -ProjectRoot $projectRoot
        $target = $null
        foreach ($it in @($queue.items)) {
            if (([string]$it.id).ToUpperInvariant() -eq $cleanId) {
                $target = $it
                break
            }
        }
        if ($null -eq $target) {
            throw "在待定夺队列中未找到编号: $cleanId"
        }

        $nowStr = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
        $target.decidedAt = $nowStr
        $target.decidedBy = $DecidedBy
        if ($Note) { $target.decisionNote = $Note }

        if ($Action -eq "Approve") {
            $target.status = "approved_whitelist"
            $baseline = Ensure-BaselineObject -Root $projectRoot
            $approvedList = New-Object System.Collections.Generic.List[object]
            $exists = $false
            foreach ($e in @($baseline.approvedFingerprints)) {
                $approvedList.Add($e)
                $efp = if ($e -is [string]) { $e } else { [string]$e.fingerprint }
                if ($efp.ToLowerInvariant() -eq ([string]$target.fingerprint).ToLowerInvariant()) {
                    $exists = $true
                }
            }
            if (-not $exists) {
                $approvedList.Add([PSCustomObject]@{
                    fingerprint = [string]$target.fingerprint
                    module      = [string]$target.module
                    category    = [string]$target.category
                    title       = [string]$target.title
                    approvedAt  = $nowStr
                    approvedBy  = $DecidedBy
                    note        = if ($Note) { $Note } else { "Approved via $cleanId" }
                })
            }
            $baseline.approvedFingerprints = @($approvedList.ToArray())
            $null = Save-GoldenBaseline -ProjectRoot $projectRoot -BaselineObject $baseline
            Write-Output ("已将 [{0}] 加白并写入黄金基线: {1}" -f $cleanId, $target.title)
        } elseif ($Action -eq "Ignore") {
            $target.status = "ignored"
            $baseline = Ensure-BaselineObject -Root $projectRoot
            $ignoredList = New-Object System.Collections.Generic.List[object]
            foreach ($e in @($baseline.ignoredFingerprints)) { $ignoredList.Add($e) }
            $expStr = (Get-Date).AddDays([math]::Max(1, $IgnoreDays)).ToString("yyyy-MM-dd HH:mm:ss")
            $ignoredList.Add([PSCustomObject]@{
                fingerprint = [string]$target.fingerprint
                title       = [string]$target.title
                ignoredAt   = $nowStr
                expiresAt   = $expStr
                ignoredBy   = $DecidedBy
                note        = if ($Note) { $Note } else { "Ignored for $IgnoreDays days via $cleanId" }
            })
            $baseline.ignoredFingerprints = @($ignoredList.ToArray())
            $null = Save-GoldenBaseline -ProjectRoot $projectRoot -BaselineObject $baseline
            Write-Output ("已将 [{0}] 临时忽略 {1} 天（至 {2}）: {3}" -f $cleanId, $IgnoreDays, $expStr, $target.title)
        } elseif ($Action -eq "FlagHigh") {
            $target.status = "flagged_high"
            Write-Output ("已将 [{0}] 置顶标记为高危待处置: {1}（本工具严格只读，请确认处置方案后再上机操作）" -f $cleanId, $target.title)
        }

        $null = Save-PendingDecisions -ProjectRoot $projectRoot -QueueObject $queue
    }
}
