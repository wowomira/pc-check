#Requires -Version 5.1
Set-StrictMode -Version Latest

function Get-BaselinePath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot
    )
    return (Join-Path (Join-Path $ProjectRoot "baselines") "golden-baseline.json")
}

function Get-DecisionQueuePath {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot
    )
    return (Join-Path (Join-Path $ProjectRoot "state") "pending-decisions.json")
}

function Read-GoldenBaseline {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot
    )
    $path = Get-BaselinePath -ProjectRoot $ProjectRoot
    if (-not (Test-Path -Path $path -PathType Leaf)) {
        return $null
    }
    try {
        return (Read-JsonConfig -Path $path)
    } catch {
        return $null
    }
}

function Get-BaselineFingerprintSet {
    param(
        [PSCustomObject]$Baseline
    )
    $set = @{}
    if ($null -eq $Baseline) { return $set }

    if ($Baseline.PSObject.Properties.Name -contains "approvedFingerprints" -and $Baseline.approvedFingerprints) {
        foreach ($item in @($Baseline.approvedFingerprints)) {
            $fp = ""
            if ($item -is [string]) {
                $fp = $item
            } elseif ($item.PSObject.Properties.Name -contains "fingerprint") {
                $fp = [string]$item.fingerprint
            }
            if (-not [string]::IsNullOrWhiteSpace($fp)) {
                $set[$fp.ToLowerInvariant()] = $true
            }
        }
    }

    if ($Baseline.PSObject.Properties.Name -contains "ignoredFingerprints" -and $Baseline.ignoredFingerprints) {
        $now = Get-Date
        foreach ($item in @($Baseline.ignoredFingerprints)) {
            if ($null -eq $item) { continue }
            $fp = [string]$item.fingerprint
            if ([string]::IsNullOrWhiteSpace($fp)) { continue }
            $expired = $false
            if (($item.PSObject.Properties.Name -contains "expiresAt") -and -not [string]::IsNullOrWhiteSpace([string]$item.expiresAt)) {
                try {
                    $expDate = [datetime]::Parse([string]$item.expiresAt)
                    if ($expDate -lt $now) { $expired = $true }
                } catch {}
            }
            if (-not $expired) {
                $set[$fp.ToLowerInvariant()] = $true
            }
        }
    }

    return $set
}

function Compare-FindingsWithBaseline {
    param(
        [object[]]$Findings,
        [PSCustomObject]$Baseline,
        [ValidateSet("diff", "zero-trust")]
        [string]$Mode = "diff"
    )
    $fpSet = Get-BaselineFingerprintSet -Baseline $Baseline
    $active = New-Object System.Collections.Generic.List[object]
    $suppressed = New-Object System.Collections.Generic.List[object]

    foreach ($f in @($Findings)) {
        if ($null -eq $f) { continue }
        $key = ([string]$f.Fingerprint).ToLowerInvariant()
        $inBaseline = (-not [string]::IsNullOrWhiteSpace($key)) -and $fpSet.ContainsKey($key)

        if ($Mode -eq "zero-trust") {
            $f.DriftStatus = if ($inBaseline) { "ZERO_TRUST_REAUDIT" } else { "ZERO_TRUST_UNTRUSTED" }
            $active.Add($f)
        } else {
            if ($inBaseline -and (-not $f.IsHardRed)) {
                $f.DriftStatus = "BASELINE_APPROVED"
                $suppressed.Add($f)
            } else {
                $f.DriftStatus = if ($null -eq $Baseline) { "NO_BASELINE" } elseif ($f.IsHardRed) { "HARD_RED_ALWAYS_ALERT" } else { "NEW_DRIFT" }
                $active.Add($f)
            }
        }
    }

    return [PSCustomObject]@{
        Mode               = $Mode
        HasBaseline        = ($null -ne $Baseline)
        BaselineSealedAt   = if ($null -ne $Baseline -and ($Baseline.PSObject.Properties.Name -contains "sealedAt")) { [string]$Baseline.sealedAt } else { "" }
        ActiveFindings     = @($active.ToArray())
        SuppressedFindings = @($suppressed.ToArray())
    }
}

function Save-GoldenBaseline {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot,
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$BaselineObject
    )
    $path = Get-BaselinePath -ProjectRoot $ProjectRoot
    $dir = Split-Path -Path $path -Parent
    if (-not (Test-Path -Path $dir -PathType Container)) {
        New-Item -Path $dir -ItemType Directory -Force | Out-Null
    }
    if (Test-Path -Path $path -PathType Leaf) {
        $archiveDir = Join-Path $dir "archive"
        if (-not (Test-Path -Path $archiveDir -PathType Container)) {
            New-Item -Path $archiveDir -ItemType Directory -Force | Out-Null
        }
        $backupName = "golden-baseline_{0}.json" -f (Get-Date -Format "yyyyMMdd_HHmmss")
        Copy-Item -Path $path -Destination (Join-Path $archiveDir $backupName) -Force
    }
    Write-Utf8NoBomFile -Path $path -Content ($BaselineObject | ConvertTo-Json -Depth 10)
    return $path
}

function Read-PendingDecisions {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot
    )
    $path = Get-DecisionQueuePath -ProjectRoot $ProjectRoot
    if (-not (Test-Path -Path $path -PathType Leaf)) {
        return [PSCustomObject]@{
            schemaVersion = "1.0"
            updatedAt     = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
            items         = @()
        }
    }
    try {
        $obj = Read-JsonConfig -Path $path
        if ($null -eq $obj.items) {
            $obj | Add-Member -NotePropertyName "items" -NotePropertyValue @() -Force
        }
        return $obj
    } catch {
        return [PSCustomObject]@{
            schemaVersion = "1.0"
            updatedAt     = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
            items         = @()
        }
    }
}

function Save-PendingDecisions {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot,
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$QueueObject
    )
    $QueueObject.updatedAt = (Get-Date -Format "yyyy-MM-dd HH:mm:ss")
    $path = Get-DecisionQueuePath -ProjectRoot $ProjectRoot
    Write-Utf8NoBomFile -Path $path -Content ($QueueObject | ConvertTo-Json -Depth 10)
    return $path
}

function Add-FindingsToDecisionQueue {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot,
        [Parameter(Mandatory = $true)]
        [object[]]$Items,
        [string]$SourceReport = ""
    )
    $queue = Read-PendingDecisions -ProjectRoot $ProjectRoot
    $existingList = New-Object System.Collections.Generic.List[object]
    $openFpMap = @{}

    foreach ($it in @($queue.items)) {
        $existingList.Add($it)
        if ($it.status -in @("pending", "flagged_high")) {
            $openFpMap[([string]$it.fingerprint).ToLowerInvariant()] = $it
        }
    }

    $dateSlug = Get-Date -Format "yyyyMMdd"
    $todayPrefix = "SEC-$dateSlug-"
    $maxSeq = 0
    foreach ($it in $existingList) {
        $idStr = [string]$it.id
        if ($idStr.StartsWith($todayPrefix)) {
            $tail = $idStr.Substring($todayPrefix.Length)
            $num = 0
            if ([int]::TryParse($tail, [ref]$num) -and $num -gt $maxSeq) {
                $maxSeq = $num
            }
        }
    }

    $added = New-Object System.Collections.Generic.List[object]
    $nowStr = Get-Date -Format "yyyy-MM-dd HH:mm:ss"

    foreach ($cand in @($Items)) {
        if ($null -eq $cand) { continue }
        $fpKey = ([string]$cand.Fingerprint).ToLowerInvariant()
        if ($openFpMap.ContainsKey($fpKey)) {
            $openFpMap[$fpKey].lastSeenAt = $nowStr
            $openFpMap[$fpKey].seenCount = ([int]$openFpMap[$fpKey].seenCount) + 1
            continue
        }

        $maxSeq++
        $newId = "{0}{1:D2}" -f $todayPrefix, $maxSeq
        $verdict = if ($cand.PSObject.Properties.Name -contains "AiVerdict") { [string]$cand.AiVerdict } else { "needs_review" }
        $reasoning = if ($cand.PSObject.Properties.Name -contains "AiReasoning") { [string]$cand.AiReasoning } else { [string]$cand.Evidence }
        $actionText = if ($cand.PSObject.Properties.Name -contains "SuggestedAction") { [string]$cand.SuggestedAction } else { "" }

        $entry = [PSCustomObject]@{
            id              = $newId
            status          = "pending"
            module          = [string]$cand.Module
            severity        = [string]$cand.Severity
            category        = [string]$cand.Category
            title           = [string]$cand.Title
            evidence        = [string]$cand.Evidence
            fingerprint     = [string]$cand.Fingerprint
            aiVerdict       = $verdict
            aiReasoning     = $reasoning
            suggestedAction = $actionText
            sourceReport    = $SourceReport
            createdAt       = $nowStr
            lastSeenAt      = $nowStr
            seenCount       = 1
            decisionNote    = ""
            decidedAt       = ""
            decidedBy       = ""
        }
        $existingList.Add($entry)
        $openFpMap[$fpKey] = $entry
        $added.Add($entry)
    }

    $queue.items = @($existingList.ToArray())
    $savedPath = Save-PendingDecisions -ProjectRoot $ProjectRoot -QueueObject $queue

    return [PSCustomObject]@{
        QueuePath    = $savedPath
        AddedItems   = @($added.ToArray())
        PendingCount = @($queue.items | Where-Object { $_.status -in @("pending", "flagged_high") }).Count
    }
}
