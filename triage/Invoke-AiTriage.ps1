#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$AnomaliesPath = "",
    [string]$MockAiResponsePath = "",
    [switch]$NotifyOnAlert,
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptsDir = Join-Path (Split-Path -Path $PSScriptRoot -Parent) "scripts"
. (Join-Path (Join-Path $scriptsDir "lib") "Common.ps1")
. (Join-Path (Join-Path $scriptsDir "lib") "Baseline.ps1")
. (Join-Path (Join-Path $scriptsDir "lib") "TriageVerifier.ps1")

$projectRoot = Get-ProjectRoot -StartPath $scriptsDir
$workspaceRoot = Get-WorkspaceRoot -ProjectRoot $projectRoot
$triageCfg = Read-JsonConfig -Path (Join-Path (Join-Path $projectRoot "config") "triage.json")
$envMap = Read-DotEnvFile -Path (Join-Path $projectRoot ".env")

function Get-SecretSetting {
    param([string]$Key, [string]$Default = "")
    $procVal = [Environment]::GetEnvironmentVariable($Key)
    if (-not [string]::IsNullOrWhiteSpace($procVal)) { return $procVal.Trim() }
    if ($envMap.ContainsKey($Key) -and -not [string]::IsNullOrWhiteSpace([string]$envMap[$Key])) {
        return ([string]$envMap[$Key]).Trim()
    }
    return $Default
}

# Locate latest anomalies bundle if not explicitly specified
if ([string]::IsNullOrWhiteSpace($AnomaliesPath)) {
    $snapDir = Join-Path $projectRoot "snapshots"
    $latest = Get-ChildItem -Path $snapDir -Filter "anomalies_*.json" -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1
    if ($null -eq $latest) {
        throw "未找到 snapshots/anomalies_*.json，请先运行 Invoke-PcCheck.ps1。"
    }
    $AnomaliesPath = $latest.FullName
}

$bundle = Read-JsonConfig -Path $AnomaliesPath
$candidates = @($bundle.activeFindings | Where-Object { $_.NeedsAiTriage })
$hardReds = @($bundle.activeFindings | Where-Object { $_.IsHardRed })

$timestamp = Get-Date
$stampSlug = $timestamp.ToString("yyyyMMdd_HHmmss")
$stampHuman = $timestamp.ToString("yyyy-MM-dd HH:mm:ss")

if ($candidates.Count -eq 0) {
    Write-Output "=== AI Security Director Triage: 0 candidates need AI review. Silent exit (no DingTalk push). ==="
    return [PSCustomObject]@{
        Status        = "CLEAN_NO_CANDIDATES"
        PushedToDing  = $false
        Escalated     = 0
        FalsePositive = 0
        ReportPath    = ""
    }
}

$batchLimit = if ($triageCfg.maxFindingsPerBatch) { [int]$triageCfg.maxFindingsPerBatch } else { 40 }
$batch = @($candidates | Select-Object -First $batchLimit)

$provider = (Get-SecretSetting -Key "TRIAGE_PROVIDER" -Default "").ToLowerInvariant()
$apiKey = Get-SecretSetting -Key "TRIAGE_API_KEY" -Default ""
$apiBase = Get-SecretSetting -Key "TRIAGE_API_BASE" -Default ""
$model = Get-SecretSetting -Key "TRIAGE_MODEL" -Default ""

function Invoke-LlmSecurityTriage {
    param(
        [string]$Provider,
        [string]$ApiKey,
        [string]$ApiBase,
        [string]$Model,
        [object[]]$Items,
        [string]$UserContext,
        [int]$TimeoutSec = 60
    )

    $compactItems = @()
    $idx = 0
    foreach ($it in $Items) {
        $idx++
        $compactItems += [PSCustomObject]@{
            index       = $idx
            module      = [string]$it.Module
            severity    = [string]$it.Severity
            category    = [string]$it.Category
            driftStatus = [string]$it.DriftStatus
            isHardRed   = [bool]$it.IsHardRed
            title       = [string]$it.Title
            evidence    = [string]$it.Evidence
            fingerprint = [string]$it.Fingerprint
        }
    }

    $systemPrompt = @"
你是用户的专属「AI 安全总监」，负责审计 Windows 11 主机只读体检采集到的异常候选。
背景：$UserContext

任务铁律：
1. 严格区分「合法开发/游戏/AI/安全研究工具误报」与「真实木马/后门/挖矿/防御被篡改/高危暴露漏洞」。
2. 仅输出合法 JSON 对象，不要包含 Markdown 代码块围栏之外的任何多余文字。
3. 输出 JSON Schema：
{
  "executiveSummary": "一句话总结本次研判结论",
  "decisions": [
    {
      "index": 1,
      "verdict": "false_positive | needs_review | confirmed_risk | critical_threat",
      "confidence": "low | medium | high",
      "reasoning": "简明证据链判断（为什么是误报或真风险）",
      "recommendedAction": "给老板的具体决策建议"
    }
  ]
}
"@
    $userPayloadJson = ($compactItems | ConvertTo-Json -Depth 6)
    $userPrompt = "请研判以下 $($compactItems.Count) 条脱敏异常候选并严格按 JSON Schema 返回：`n$userPayloadJson"

    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

    $rawText = ""
    if ($Provider -eq "gemini") {
        $useModel = if ($Model) { $Model } else { "gemini-2.5-flash" }
        $base = if ($ApiBase) { $ApiBase.TrimEnd("/") } else { "https://generativelanguage.googleapis.com/v1beta" }
        $uri = "$base/models/${useModel}:generateContent"
        $headers = @{
            "Content-Type"   = "application/json"
            "x-goog-api-key" = $ApiKey
        }
        $bodyObj = @{
            systemInstruction = @{ parts = @(@{ text = $systemPrompt }) }
            contents          = @(@{ role = "user"; parts = @(@{ text = $userPrompt }) })
            generationConfig  = @{ temperature = 0.1; responseMimeType = "application/json" }
        }
        $resp = Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -Body ($bodyObj | ConvertTo-Json -Depth 10) -TimeoutSec $TimeoutSec -ErrorAction Stop
        $rawText = [string]$resp.candidates[0].content.parts[0].text
    } else {
        # OpenAI-compatible chat completions
        $useModel = if ($Model) { $Model } else { "gpt-4o-mini" }
        $base = if ($ApiBase) { $ApiBase.TrimEnd("/") } else { "https://api.openai.com/v1" }
        $uri = "$base/chat/completions"
        $headers = @{
            "Content-Type"  = "application/json"
            "Authorization" = "Bearer $ApiKey"
        }
        $bodyObj = @{
            model           = $useModel
            temperature     = 0.1
            response_format = @{ type = "json_object" }
            messages        = @(
                @{ role = "system"; content = $systemPrompt },
                @{ role = "user"; content = $userPrompt }
            )
        }
        $resp = Invoke-RestMethod -Method Post -Uri $uri -Headers $headers -Body ($bodyObj | ConvertTo-Json -Depth 10) -TimeoutSec $TimeoutSec -ErrorAction Stop
        $rawText = [string]$resp.choices[0].message.content
    }

    $cleanJson = $rawText.Trim()
    if ($cleanJson -match '(?s)```json\s*(.*?)\s*```') {
        $cleanJson = $Matches[1].Trim()
    } elseif ($cleanJson -match '(?s)```\s*(.*?)\s*```') {
        $cleanJson = $Matches[1].Trim()
    }
    return ($cleanJson | ConvertFrom-Json)
}

$triageMode = ""
$execSummary = ""
$escalated = New-Object System.Collections.Generic.List[object]
$falsePositives = New-Object System.Collections.Generic.List[object]
$pendingManualTriage = $false
$verifierReport = $null

$useMock = (-not [string]::IsNullOrWhiteSpace($MockAiResponsePath))
$useLiveLlm = (-not [string]::IsNullOrWhiteSpace($apiKey) -and -not [string]::IsNullOrWhiteSpace($provider) -and -not $DryRun)

if ($useMock -or $useLiveLlm) {
    $triageMode = if ($useMock) { "MOCK_LLM_VERIFIED" } else { "LLM_API ($provider)" }
    try {
        $aiOut = if ($useMock) {
            Read-JsonConfig -Path $MockAiResponsePath
        } else {
            Invoke-LlmSecurityTriage -Provider $provider -ApiKey $apiKey -ApiBase $apiBase -Model $model -Items $batch -UserContext ([string]$triageCfg.userContextSummary) -TimeoutSec ([int]$triageCfg.httpTimeoutSeconds)
        }

        $verifierReport = Test-AiTriageOutput -AiOutput $aiOut -InputBatch $batch -VerifierConfig $triageCfg.verifier
        if ($verifierReport.ShouldFallback) {
            $triageMode = if ($useMock) { "MOCK_VERIFIER_FALLBACK" } else { "LLM_VERIFIER_FALLBACK" }
            $pendingManualTriage = $true
            $execSummary = "AI 输出未通过确定性校验护栏（$($verifierReport.Violations -join '; ')），已自动降级回纯规则 P0 硬红灯兜底报告。"
        } else {
            $execSummary = [string]$verifierReport.ExecutiveSummary
            $verByIdx = @{}
            foreach ($vd in @($verifierReport.VerifiedDecisions)) {
                $verByIdx[[int]$vd.Index] = $vd
            }
            for ($i = 0; $i -lt $batch.Count; $i++) {
                $item = $batch[$i]
                $vd = $verByIdx[$i + 1]
                $enriched = [PSCustomObject]@{
                    Module          = $item.Module
                    Severity        = $item.Severity
                    Category        = $item.Category
                    Title           = $item.Title
                    Evidence        = $item.Evidence
                    Fingerprint     = $item.Fingerprint
                    AiVerdict       = [string]$vd.Verdict
                    AiReasoning     = [string]$vd.Reasoning
                    SuggestedAction = [string]$vd.RecommendedAction
                    GuardrailFlags  = @($vd.GuardrailFlags)
                }
                if (@($triageCfg.notifyVerdicts) -contains $enriched.AiVerdict) {
                    $escalated.Add($enriched)
                } else {
                    $falsePositives.Add($enriched)
                }
            }
        }
    } catch {
        $triageMode = "LLM_API_FAILED_FALLBACK"
        $pendingManualTriage = $true
        $execSummary = "无人值守 LLM API 调用失败（$($_.Exception.Message)），已落盘待前台 AI 安全总监复核；仅对 P0 硬红灯执行兜底上报。"
    }
} else {
    $triageMode = if ($DryRun) { "DRY_RUN_SIMULATION" } else { "NO_API_LOCAL_QUEUE_FALLBACK" }
    $pendingManualTriage = $true
    $execSummary = if ($DryRun) {
        "Dry-Run 演练模式：未调用外部模型，按 P0 硬红灯门禁模拟筛选。"
    } else {
        "尚未在 projects/电脑检查/.env 配置无人值守大模型 API；普通异常已静默写入本地待检队列（不轰炸钉钉），仅 P0 硬红灯触发兜底提醒。"
    }
}

# Fallback path: never spam raw noise; write pending-triage.json and only escalate HardRed items
if ($pendingManualTriage) {
    $pendingTriagePath = Join-Path (Join-Path $projectRoot "state") "pending-triage.json"
    Write-Utf8NoBomFile -Path $pendingTriagePath -Content ([PSCustomObject]@{
        updatedAt     = $stampHuman
        sourceBundle  = Split-Path -Path $AnomaliesPath -Leaf
        reason        = $execSummary
        candidateCount = $candidates.Count
        candidates    = $batch
    } | ConvertTo-Json -Depth 10)

    foreach ($hr in $hardReds) {
        $escalated.Add([PSCustomObject]@{
            Module          = $hr.Module
            Severity        = $hr.Severity
            Category        = $hr.Category
            Title           = $hr.Title
            Evidence        = $hr.Evidence
            Fingerprint     = $hr.Fingerprint
            AiVerdict       = "critical_threat"
            AiReasoning     = "命中 P0 硬红灯规则（高危防御篡改/伪装/隐蔽持久化），请立即由前台 AI 安全总监核验。"
            SuggestedAction = $hr.SuggestedAction
        })
    }
}

# Write triage report
$triageReportPath = Join-Path (Join-Path $projectRoot "reports") ("triage_{0}.md" -f $stampSlug)
$queueResult = $null
if ($escalated.Count -gt 0 -and -not $DryRun) {
    $queueResult = Add-FindingsToDecisionQueue -ProjectRoot $projectRoot -Items @($escalated.ToArray()) -SourceReport (Split-Path -Path $triageReportPath -Leaf)
}

$md = New-Object System.Text.StringBuilder
[void]$md.AppendLine("# AI 安全总监研判汇总")
[void]$md.AppendLine("")
[void]$md.AppendLine("- **研判时间**：$stampHuman ｜ **引擎**：``$triageMode``")
[void]$md.AppendLine("- **总体结论**：$execSummary")
[void]$md.AppendLine("- **研判漏斗**：待审候选 **$($batch.Count)** → 判定误报过滤 **$($falsePositives.Count)** → **升级需定夺 $($escalated.Count)**")
if ($null -ne $verifierReport) {
    $vStatus = if ($verifierReport.ShouldFallback) { "🔴 触发优雅降级" } elseif ($verifierReport.Passed) { "🟢 全部通过" } else { "🟡 拦截纠偏 ($(@($verifierReport.Violations).Count) 项)" }
    [void]$md.AppendLine("- **确定性校验护栏**：$vStatus ｜ P0 防降级拦截=$(@($verifierReport.BlockedDowngrades).Count) ｜ 破坏性建议剥离=$(@($verifierReport.SanitizedActions).Count) ｜ 幻觉编号=$(@($verifierReport.HallucinatedIndices).Count)")
}
[void]$md.AppendLine("")

if ($null -ne $verifierReport -and (@($verifierReport.Violations).Count -gt 0 -or @($verifierReport.Warnings).Count -gt 0)) {
    [void]$md.AppendLine("## 确定性防幻觉校验审计记录")
    [void]$md.AppendLine("")
    foreach ($v in @($verifierReport.Violations)) { [void]$md.AppendLine("- 🔴 $v") }
    foreach ($w in @($verifierReport.Warnings)) { [void]$md.AppendLine("- 🟡 $w") }
    [void]$md.AppendLine("")
}

if ($escalated.Count -gt 0) {
    [void]$md.AppendLine("## 需老板定夺事项")
    [void]$md.AppendLine("")
    $idxDisp = 0
    foreach ($e in $escalated) {
        $idxDisp++
        $idTag = if ($null -ne $queueResult -and $queueResult.AddedItems.Count -ge $idxDisp) {
            $queueResult.AddedItems[$idxDisp - 1].id
        } else {
            "DRY-$idxDisp"
        }
        [void]$md.AppendLine("- **[#$idTag] $(Get-RiskBadge $e.Severity) $($e.Title)**（判定：``$($e.AiVerdict)``）")
        [void]$md.AppendLine("  - 依据：$($e.AiReasoning)")
        [void]$md.AppendLine("  - 建议：$($e.SuggestedAction)")
    }
    [void]$md.AppendLine("")
    [void]$md.AppendLine("> 定夺方式：回到电脑对「电脑安全总监」说「加白/忽略/处置 #编号」，或开启钉钉 Stream 桥后直接回复编号指令。")
} else {
    [void]$md.AppendLine("🟢 本轮无须打扰老板的真实风险项，已静默归档。")
}

if ($falsePositives.Count -gt 0) {
    [void]$md.AppendLine("")
    [void]$md.AppendLine("## 已静默过滤的误报/合法工具（共 $($falsePositives.Count) 项）")
    [void]$md.AppendLine("")
    foreach ($fp in ($falsePositives | Select-Object -First 20)) {
        [void]$md.AppendLine("- 🟢 **$($fp.Title)**：$($fp.AiReasoning)")
    }
}
Write-Utf8NoBomFile -Path $triageReportPath -Content $md.ToString()

# Push to DingTalk ONLY if escalated items exist AND NotifyOnAlert is requested
$pushed = $false
$pushNote = "No alert to push"
if ($escalated.Count -gt 0 -and ($NotifyOnAlert -or $DryRun)) {
    $notifyScript = if ($workspaceRoot) { Join-Path (Join-Path (Join-Path $workspaceRoot "workspace") "tools") "notify.py" } else { "" }
    if ($notifyScript -and (Test-Path -Path $notifyScript -PathType Leaf)) {
        $title = "【电脑安全总监】发现 $($escalated.Count) 项需定夺风险"
        $pyArgs = @($notifyScript, "--title", $title, "--content-file", $triageReportPath, "--markdown")
        if ($DryRun) { $pyArgs += "--dry-run" }
        try {
            $pyOut = & python @pyArgs 2>&1
            $pushed = ($LASTEXITCODE -eq 0)
            $pushNote = ($pyOut -join " ").Trim()
        } catch {
            $pushNote = "调用 notify.py 失败：$($_.Exception.Message)"
        }
    } else {
        $pushNote = "未找到工作区统一推送脚本 workspace/tools/notify.py"
    }
}

Write-Output ("=== AI Security Director Triage Done ({0}) | escalated={1}, falsePositive={2}, pushed={3} ===" -f $triageMode, $escalated.Count, $falsePositives.Count, $pushed)
Write-Output "Report : $triageReportPath"
if ($pushNote) { Write-Output "Notify : $pushNote" }

return [PSCustomObject]@{
    Status        = $triageMode
    PushedToDing  = $pushed
    PushNote      = $pushNote
    Escalated     = $escalated.Count
    FalsePositive = $falsePositives.Count
    ReportPath    = $triageReportPath
}
