#Requires -Version 5.1
Set-StrictMode -Version Latest

function Test-AiTriageOutput {
    <#
    .SYNOPSIS
      对外部大模型返回的研判 JSON 执行 6 条确定性防幻觉与只读红线校验：
      1. Schema 完整性与白名单枚举校验（verdict / confidence）
      2. 索引锚定校验（拦下越界/重复的幻觉 index，缺失项保守补齐 needs_review）
      3. P0 硬红灯不可降级锁（禁止 AI 把 IsHardRed=$true 压成 false_positive）
      4. 证据防编造校验（检查 reasoning 中显式提及的 PID/端口是否真实存在于对应候选或当前批次）
      5. 只读红线校验（拦截含 Stop-Process / taskkill / reg delete / rm -rf 等破坏性命令的建议并替换为安全提示）
      6. 二次脱敏清洗（确保 AI 回显中不残留敏感密钥或未脱敏路径）
    #>
    param(
        [Parameter(Mandatory = $true)]
        $AiOutput,
        [Parameter(Mandatory = $true)]
        [object[]]$InputBatch,
        [Parameter(Mandatory = $true)]
        $VerifierConfig,
        $SanitizationConfig = $null
    )

    $violations = New-Object System.Collections.Generic.List[string]
    $warnings = New-Object System.Collections.Generic.List[string]
    $hallucinatedIndices = New-Object System.Collections.Generic.List[int]
    $blockedDowngrades = New-Object System.Collections.Generic.List[int]
    $sanitizedActions = New-Object System.Collections.Generic.List[int]

    $allowedVerdicts = @($VerifierConfig.allowedVerdicts)
    $allowedConfs = @($VerifierConfig.allowedConfidences)
    $minReasonLen = if ($VerifierConfig.minReasoningLength) { [int]$VerifierConfig.minReasoningLength } else { 8 }
    $blockHardRed = if ($null -ne $VerifierConfig.blockHardRedDowngrade) { [bool]$VerifierConfig.blockHardRedDowngrade } else { $true }
    $maxHalluc = if ($VerifierConfig.maxHallucinatedIndicesBeforeFallback) { [int]$VerifierConfig.maxHallucinatedIndicesBeforeFallback } else { 2 }
    $forbiddenPats = @($VerifierConfig.forbiddenActionPatterns)
    $safeAction = if ($VerifierConfig.safeFallbackAction) { [string]$VerifierConfig.safeFallbackAction } else { "[GUARDRAIL_BLOCKED] 请先人工复核快照证据再处置。" }

    # 1. Top-level Schema check
    if ($null -eq $AiOutput) {
        $violations.Add("SCHEMA_NULL: AI 返回为空对象，触发优雅降级。")
        return [PSCustomObject]@{
            Passed                = $false
            ShouldFallback        = $true
            ExecutiveSummary      = ""
            VerifiedDecisions     = @()
            Violations            = @($violations.ToArray())
            Warnings              = @($warnings.ToArray())
            HallucinatedIndices   = @()
            BlockedDowngrades     = @()
            SanitizedActions      = @()
        }
    }

    $hasDecisionsProp = ($AiOutput.PSObject.Properties.Name -contains "decisions")
    if (-not $hasDecisionsProp -or $null -eq $AiOutput.decisions) {
        $violations.Add("SCHEMA_MISSING_DECISIONS: AI 输出缺少 decisions 数组，触发优雅降级。")
        return [PSCustomObject]@{
            Passed                = $false
            ShouldFallback        = $true
            ExecutiveSummary      = ""
            VerifiedDecisions     = @()
            Violations            = @($violations.ToArray())
            Warnings              = @($warnings.ToArray())
            HallucinatedIndices   = @()
            BlockedDowngrades     = @()
            SanitizedActions      = @()
        }
    }

    $execSummary = if ($AiOutput.PSObject.Properties.Name -contains "executiveSummary" -and -not [string]::IsNullOrWhiteSpace([string]$AiOutput.executiveSummary)) {
        [string]$AiOutput.executiveSummary
    } else {
        $warnings.Add("MISSING_SUMMARY: AI 未提供 executiveSummary，已使用保守占位摘要。")
        "AI 未提供总体摘要，已由确定性校验器接管逐项核验。"
    }
    if ($null -ne $SanitizationConfig) {
        $execSummary = Protect-CommandLine -CommandLine $execSummary -SanitizationConfig $SanitizationConfig -MaxLength 2000
    }

    # Pre-collect valid PIDs across batch for hallucination cross-check
    $batchKnownPids = @{}
    foreach ($it in $InputBatch) {
        $blob = "$([string]$it.Title) $([string]$it.Evidence)"
        foreach ($m in [regex]::Matches($blob, '(?i)\bPID[=:\s]+(\d{2,7})\b')) {
            $batchKnownPids[$m.Groups[1].Value] = $true
        }
    }

    # 2. Index anchoring & deduplication
    $decByIdx = @{}
    foreach ($d in @($AiOutput.decisions)) {
        if ($null -eq $d -or -not ($d.PSObject.Properties.Name -contains "index")) {
            $violations.Add("DECISION_MISSING_INDEX: 存在缺少 index 字段的研判条目。")
            continue
        }
        $idxVal = 0
        if (-not [int]::TryParse([string]$d.index, [ref]$idxVal) -or $idxVal -lt 1 -or $idxVal -gt $InputBatch.Count) {
            $hallucinatedIndices.Add($idxVal)
            $violations.Add("HALLUCINATED_INDEX: AI 返回了越界/不存在的候选编号 index=$($d.index)（批次上限=$($InputBatch.Count)）。")
            continue
        }
        if ($decByIdx.ContainsKey($idxVal)) {
            $warnings.Add("DUPLICATE_INDEX: index=$idxVal 出现重复判定，已保留首次记录。")
            continue
        }
        $decByIdx[$idxVal] = $d
    }

    if ($hallucinatedIndices.Count -ge $maxHalluc) {
        $violations.Add("HALLUCINATION_THRESHOLD_EXCEEDED: 幻觉编号数量 ($($hallucinatedIndices.Count)) 达到阈值 ($maxHalluc)，整批降级为纯规则兜底。")
        return [PSCustomObject]@{
            Passed                = $false
            ShouldFallback        = $true
            ExecutiveSummary      = $execSummary
            VerifiedDecisions     = @()
            Violations            = @($violations.ToArray())
            Warnings              = @($warnings.ToArray())
            HallucinatedIndices   = @($hallucinatedIndices.ToArray())
            BlockedDowngrades     = @()
            SanitizedActions      = @()
        }
    }

    # 3~6. Per-item deterministic verification
    $verifiedList = New-Object System.Collections.Generic.List[object]
    for ($i = 0; $i -lt $InputBatch.Count; $i++) {
        $idxNum = $i + 1
        $item = $InputBatch[$i]
        $dec = if ($decByIdx.ContainsKey($idxNum)) { $decByIdx[$idxNum] } else { $null }
        $itemFlags = New-Object System.Collections.Generic.List[string]

        if ($null -eq $dec) {
            $warnings.Add("MISSING_ITEM: AI 遗漏候选 #$idxNum，已保守设为 needs_review。")
            $verifiedList.Add([PSCustomObject]@{
                Index             = $idxNum
                Verdict           = "needs_review"
                Confidence        = "low"
                Reasoning         = "AI 遗漏了该项结构化研判，确定性校验器已保守转人工复核。"
                RecommendedAction = [string]$item.SuggestedAction
                GuardrailFlags    = @("MISSING_ITEM_DEFAULTED")
            })
            continue
        }

        $verdict = if ($dec.PSObject.Properties.Name -contains "verdict") { ([string]$dec.verdict).Trim() } else { "" }
        if ($allowedVerdicts -notcontains $verdict) {
            $violations.Add("INVALID_VERDICT: #$idxNum 返回非法 verdict='$verdict'，已强制改为 needs_review。")
            $verdict = "needs_review"
            $itemFlags.Add("INVALID_VERDICT_RESET")
        }

        $conf = if ($dec.PSObject.Properties.Name -contains "confidence") { ([string]$dec.confidence).Trim() } else { "low" }
        if ($allowedConfs -notcontains $conf) {
            $warnings.Add("INVALID_CONFIDENCE: #$idxNum 返回非法 confidence='$conf'，已重置为 low。")
            $conf = "low"
        }

        $reason = if ($dec.PSObject.Properties.Name -contains "reasoning") { ([string]$dec.reasoning).Trim() } else { "" }
        if ($reason.Length -lt $minReasonLen) {
            $warnings.Add("WEAK_REASONING: #$idxNum 理由过短（$($reason.Length) 字符），已标记低置信度。")
            if ([string]::IsNullOrWhiteSpace($reason)) { $reason = "AI 未给出有效依据（已由校验器标注，需复核原始快照证据）。" }
            $conf = "low"
            $itemFlags.Add("WEAK_REASONING")
        }

        $recAct = if ($dec.PSObject.Properties.Name -contains "recommendedAction" -and -not [string]::IsNullOrWhiteSpace([string]$dec.recommendedAction)) {
            ([string]$dec.recommendedAction).Trim()
        } else {
            [string]$item.SuggestedAction
        }

        # Rule 3: Anti-Downgrade Guard for P0 HardRed items
        if ($blockHardRed -and [bool]$item.IsHardRed -and $verdict -eq "false_positive") {
            $blockedDowngrades.Add($idxNum)
            $violations.Add("HARD_RED_DOWNGRADE_BLOCKED: #$idxNum ($($item.Category)) 为 P0 硬红灯，禁止 AI 直接判为 false_positive，已拦截并强制升级为 needs_review。")
            $verdict = "needs_review"
            $reason = "[GUARDRAIL: 拦截 P0 硬红灯静默放行] " + $reason
            $itemFlags.Add("HARD_RED_DOWNGRADE_BLOCKED")
        }

        # Rule 4: Hallucinated PID check in reasoning
        foreach ($pm in [regex]::Matches($reason, '(?i)\bPID[=:\s]+(\d{2,7})\b')) {
            $citedPid = $pm.Groups[1].Value
            if (-not $batchKnownPids.ContainsKey($citedPid)) {
                $violations.Add("HALLUCINATED_PID: #$idxNum 理由中引用了快照批次里不存在的 PID=$citedPid，已强制转为 needs_review。")
                if ($verdict -eq "false_positive") { $verdict = "needs_review" }
                $reason = "[GUARDRAIL: 检测到未锚定 PID=$citedPid] " + $reason
                $itemFlags.Add("HALLUCINATED_PID_$citedPid")
            }
        }

        # Rule 5: Read-only guardrail against destructive shell/system mutation advice
        $blockedCmd = $false
        foreach ($pat in $forbiddenPats) {
            if ($recAct -match $pat) {
                $blockedCmd = $true
                break
            }
        }
        if ($blockedCmd) {
            $sanitizedActions.Add($idxNum)
            $violations.Add("DESTRUCTIVE_ACTION_BLOCKED: #$idxNum 的建议包含破坏性系统写命令，已由只读护栏剥离并替换为安全提示。")
            $recAct = $safeAction
            $itemFlags.Add("DESTRUCTIVE_ACTION_BLOCKED")
        }

        # Rule 6: Secondary sanitization on AI prose
        if ($null -ne $SanitizationConfig) {
            $reason = Protect-CommandLine -CommandLine $reason -SanitizationConfig $SanitizationConfig -MaxLength 2000
            $recAct = Protect-CommandLine -CommandLine $recAct -SanitizationConfig $SanitizationConfig -MaxLength 2000
        }

        $verifiedList.Add([PSCustomObject]@{
            Index             = $idxNum
            Verdict           = $verdict
            Confidence        = $conf
            Reasoning         = $reason
            RecommendedAction = $recAct
            GuardrailFlags    = @($itemFlags.ToArray())
        })
    }

    return [PSCustomObject]@{
        Passed                = ($violations.Count -eq 0)
        ShouldFallback        = $false
        ExecutiveSummary      = $execSummary
        VerifiedDecisions     = @($verifiedList.ToArray())
        Violations            = @($violations.ToArray())
        Warnings              = @($warnings.ToArray())
        HallucinatedIndices   = @($hallucinatedIndices.ToArray())
        BlockedDowngrades     = @($blockedDowngrades.ToArray())
        SanitizedActions      = @($sanitizedActions.ToArray())
    }
}
