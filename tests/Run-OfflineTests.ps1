#Requires -Version 5.1
<#
.SYNOPSIS
  电脑检查（PC Check）离线回归测试套件（零本机隐私依赖、零管理员依赖、零系统写操作）。
  可在任意 Windows PowerShell 5.1+ 环境一键执行，验证 6 大核心确定性能力。
#>

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$projectRoot = Split-Path -Path $PSScriptRoot -Parent
$scriptsDir = Join-Path $projectRoot "scripts"
. (Join-Path (Join-Path $scriptsDir "lib") "Common.ps1")
. (Join-Path (Join-Path $scriptsDir "lib") "Baseline.ps1")
. (Join-Path (Join-Path $scriptsDir "lib") "TriageVerifier.ps1")
. (Join-Path (Join-Path $scriptsDir "modules") "Check-Security.ps1")

$passed = 0
$failed = 0

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) {
        throw "ASSERTION FAILED: $Message"
    }
}

function Invoke-TestCase {
    param([string]$Name, [scriptblock]$Body)
    try {
        & $Body
        $script:passed++
        Write-Host "[PASS] $Name" -ForegroundColor Green
    } catch {
        $script:failed++
        Write-Host "[FAIL] $Name -> $($_.Exception.Message)" -ForegroundColor Red
    }
}

Write-Host "=== PC Check Offline Regression Suite ==="

# 1. Sanitization Engine
Invoke-TestCase "Case 1: 路径与命令行敏感凭据脱敏引擎 (Common.ps1)" {
    $secCfg = Read-JsonConfig -Path (Join-Path (Join-Path $projectRoot "config") "security-check.json")
    $san = $secCfg.sanitization
    $rawPath = Join-Path $env:USERPROFILE "secret-demo\app.exe"
    $safePath = Protect-LocalPath -Text $rawPath -SanitizationConfig $san
    Assert-True ($safePath -like "%USERPROFILE%*") "用户目录未替换为 %USERPROFILE%: $safePath"
    Assert-True (-not $safePath.Contains($env:USERPROFILE)) "输出仍残留真实用户目录: $safePath"

    $rawCmd = 'python client.py --api_key=sk-demo123456789 --token "abc987654" --password=MySecret123'
    $safeCmd = Protect-CommandLine -CommandLine $rawCmd -SanitizationConfig $san
    Assert-True (-not [string]::IsNullOrWhiteSpace($safeCmd)) "脱敏后命令不应为空"
    Assert-True (-not $safeCmd.Contains("sk-demo123456789")) "api_key 未打码: $safeCmd"
    Assert-True (-not $safeCmd.Contains("MySecret123")) "password 未打码: $safeCmd"
    Assert-True ($safeCmd.Contains("[REDACTED]")) "缺少脱敏占位符: $safeCmd"
}

# 2. Exclusion Zone Labeling
Invoke-TestCase "Case 2: Defender 排除区八类通用用途标签分类 (Check-Security.ps1)" {
    $secCfg = Read-JsonConfig -Path (Join-Path (Join-Path $projectRoot "config") "security-check.json")
    $cases = @{
        "C:\Users\demo\workspace\my-repo"            = "dev"
        "E:\SteamLibrary\steamapps"                  = "game"
        "D:\models\ollama"                           = "ai-models"
        "E:\pentest\ctf-lab"                         = "sec-lab"
        "C:\Program Files\FrpLauncher"               = "net-tunnel"
        "D:\Adobe\Photoshop"                         = "creative"
        "C:\Temp\demo_patch_tool.exe"                = "system-patch"
        "D:\tools\launcher"                          = "tools"
        "Z:\completely-unknown-xyz-folder"           = "untagged"
    }
    foreach ($k in $cases.Keys) {
        $got = Get-ExclusionZoneTag -PathText $k -LabelRules $secCfg.exclusionZoneLabels
        Assert-True ($got -eq $cases[$k]) "路径 $k 期望标签=$($cases[$k]) 实测=$got"
    }
}

# 3. Golden Baseline Drift & HardRed Protection
Invoke-TestCase "Case 3: 黄金基线漂移抑制、过期忽略与 P0 硬红灯不可静默 (Baseline.ps1)" {
    $baseline = [PSCustomObject]@{
        sealedAt             = "2026-12-14 12:00:00"
        approvedFingerprints = @(
            [PSCustomObject]@{ fingerprint = "fp:known-good"; note = "合法自用" },
            [PSCustomObject]@{ fingerprint = "fp:hard-red-item"; note = "就算误入基线也不得抑制 P0" }
        )
        ignoredFingerprints  = @(
            [PSCustomObject]@{ fingerprint = "fp:temp-valid"; expiresAt = (Get-Date).AddDays(10).ToString("yyyy-MM-dd HH:mm:ss") },
            [PSCustomObject]@{ fingerprint = "fp:temp-expired"; expiresAt = (Get-Date).AddDays(-2).ToString("yyyy-MM-dd HH:mm:ss") }
        )
    }
    $findings = @(
        [PSCustomObject]@{ Fingerprint = "fp:known-good"; IsHardRed = $false; DriftStatus = "" },
        [PSCustomObject]@{ Fingerprint = "fp:temp-valid"; IsHardRed = $false; DriftStatus = "" },
        [PSCustomObject]@{ Fingerprint = "fp:temp-expired"; IsHardRed = $false; DriftStatus = "" },
        [PSCustomObject]@{ Fingerprint = "fp:brand-new"; IsHardRed = $false; DriftStatus = "" },
        [PSCustomObject]@{ Fingerprint = "fp:hard-red-item"; IsHardRed = $true; DriftStatus = "" }
    )
    $diffRes = Compare-FindingsWithBaseline -Findings $findings -Baseline $baseline -Mode "diff"
    Assert-True ($diffRes.SuppressedFindings.Count -eq 2) "期望抑制 2 项（合法+未过期忽略），实际=$($diffRes.SuppressedFindings.Count)"
    Assert-True ($diffRes.ActiveFindings.Count -eq 3) "期望活跃 3 项（过期+新增+P0），实际=$($diffRes.ActiveFindings.Count)"
    $p0 = $diffRes.ActiveFindings | Where-Object { $_.Fingerprint -eq "fp:hard-red-item" }
    Assert-True ($null -ne $p0 -and $p0.DriftStatus -eq "HARD_RED_ALWAYS_ALERT") "P0 硬红灯未保持常亮告警"

    $ztRes = Compare-FindingsWithBaseline -Findings $findings -Baseline $baseline -Mode "zero-trust"
    Assert-True ($ztRes.ActiveFindings.Count -eq 5 -and $ztRes.SuppressedFindings.Count -eq 0) "zero-trust 模式不得抑制任何发现"
}

# 4. Cross-Time Snapshot Diff Engine (Synthetic Fixtures)
Invoke-TestCase "Case 4: 跨时间快照对比引擎（CIM 抖动容差 / PARTIAL 声明 / 对外暴露端口标红）" {
    $sandbox = Join-Path $env:TEMP ("pccheck_test_diff_" + [guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $sandbox | Out-Null
    try {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        # 4a: Memory fixture (2s CIM jitter must NOT trigger reboot warning)
        $mBase = @{
            systemSummary = @{ Timestamp = "2026-12-14 10:00:00"; LastBootTime = "2026-12-13 08:00:02"; Available_GB = 12.0; PhysicalUsed_GB = 18.0; PhysicalUsage_Pct = 56.0; Committed_GB = 24.0; CommitUsage_Pct = 60.0; NonPagedPool_GB = 1.1 }
            memoryCompressionGB = 1.2
            topFamilies = @( @{ Family = "AppA"; PrivateWS_MB = 500; PrivateCommit_MB = 800; ProcessCount = 2 } )
        }
        $mCurr = @{
            systemSummary = @{ Timestamp = "2026-12-14 11:00:00"; LastBootTime = "2026-12-13 08:00:00"; Available_GB = 7.5; PhysicalUsed_GB = 22.5; PhysicalUsage_Pct = 70.0; Committed_GB = 33.0; CommitUsage_Pct = 82.5; NonPagedPool_GB = 1.2 }
            memoryCompressionGB = 2.5
            topFamilies = @( @{ Family = "AppA"; PrivateWS_MB = 1500; PrivateCommit_MB = 2900; ProcessCount = 4 } )
        }
        $mBasePath = Join-Path $sandbox "memory_base.json"
        $mCurrPath = Join-Path $sandbox "memory_curr.json"
        [System.IO.File]::WriteAllText($mBasePath, ($mBase | ConvertTo-Json -Depth 6), $utf8NoBom)
        [System.IO.File]::WriteAllText($mCurrPath, ($mCurr | ConvertTo-Json -Depth 6), $utf8NoBom)

        $mOut = & (Join-Path $scriptsDir "Compare-Snapshot.ps1") -Module memory -BaselinePath $mBasePath -CurrentPath $mCurrPath -Quiet
        $mMd = [System.IO.File]::ReadAllText($mOut.ReportPath, [System.Text.Encoding]::UTF8)
        Assert-True ($mMd.Contains("AppA") -and $mMd.Contains("内存压力显著上升")) "Memory 对比未识别出显著增长与 AppA"
        Assert-True (-not $mMd.Contains("跨越了系统重启")) "2 秒 CIM 抖动误触发了跨重启警告"
        Remove-Item -LiteralPath $mOut.ReportPath, $mOut.SnapshotPath -Force -ErrorAction SilentlyContinue

        # 4b: Disk fixture with PARTIAL=true + permission mismatch
        $dBase = @{ timestamp = "2026-12-14 10:00:00"; isAdmin = $true; drives = @( @{ Drive = "C:"; IsSys = $true; Free_GB = 100.0; Used_GB = 150.0; FreePct = 40.0 } ); hotspots = @( @{ Name = "Temp"; Size_GB = 2.0; Partial = $false } ) }
        $dCurr = @{ timestamp = "2026-12-14 11:00:00"; isAdmin = $false; drives = @( @{ Drive = "C:"; IsSys = $true; Free_GB = 82.0; Used_GB = 168.0; FreePct = 32.8 } ); hotspots = @( @{ Name = "Temp"; Size_GB = 9.5; Partial = $true } ) }
        $dBasePath = Join-Path $sandbox "disk_base.json"
        $dCurrPath = Join-Path $sandbox "disk_curr.json"
        [System.IO.File]::WriteAllText($dBasePath, ($dBase | ConvertTo-Json -Depth 6), $utf8NoBom)
        [System.IO.File]::WriteAllText($dCurrPath, ($dCurr | ConvertTo-Json -Depth 6), $utf8NoBom)

        $dOut = & (Join-Path $scriptsDir "Compare-Snapshot.ps1") -Module disk -BaselinePath $dBasePath -CurrentPath $dCurrPath -Quiet
        $dMd = [System.IO.File]::ReadAllText($dOut.ReportPath, [System.Text.Encoding]::UTF8)
        Assert-True ($dMd.Contains("PARTIAL") -and $dMd.Contains("权限不一致")) "Disk 对比未标注 PARTIAL 与权限不一致证据声明"
        Remove-Item -LiteralPath $dOut.ReportPath, $dOut.SnapshotPath -Force -ErrorAction SilentlyContinue

        # 4c: Network fixture with newly exposed 0.0.0.0:8080 port
        $nBase = @{ timestamp = "2026-12-14 10:00:00"; isAdmin = $true; listeningPorts = @(); establishedConns = @(); proxy = @{ ProxyEnable = 0; ProxyServer = ""; AutoConfigURL = "" }; dnsServers = @(); suspiciousFwRules = @() }
        $nCurr = @{ timestamp = "2026-12-14 11:00:00"; isAdmin = $true; listeningPorts = @( @{ LocalAddress = "0.0.0.0"; LocalPort = 8080; Exposed = $true; PID = 5555; ProcessName = "demo-srv"; SigStatus = "NotSigned" } ); establishedConns = @(); proxy = @{ ProxyEnable = 1; ProxyServer = "127.0.0.1:7897"; AutoConfigURL = "" }; dnsServers = @(); suspiciousFwRules = @() }
        $nBasePath = Join-Path $sandbox "net_base.json"
        $nCurrPath = Join-Path $sandbox "net_curr.json"
        [System.IO.File]::WriteAllText($nBasePath, ($nBase | ConvertTo-Json -Depth 6), $utf8NoBom)
        [System.IO.File]::WriteAllText($nCurrPath, ($nCurr | ConvertTo-Json -Depth 6), $utf8NoBom)

        $nOut = & (Join-Path $scriptsDir "Compare-Snapshot.ps1") -Module network -BaselinePath $nBasePath -CurrentPath $nCurrPath -Quiet
        $nMd = [System.IO.File]::ReadAllText($nOut.ReportPath, [System.Text.Encoding]::UTF8)
        Assert-True ($nMd.Contains("0.0.0.0:8080") -and $nMd.Contains("代理变更")) "Network 对比未识别新增对外端口或代理变更"
        Remove-Item -LiteralPath $nOut.ReportPath, $nOut.SnapshotPath -Force -ErrorAction SilentlyContinue
    } finally {
        if (Test-Path -LiteralPath $sandbox) { Remove-Item -LiteralPath $sandbox -Recurse -Force -ErrorAction SilentlyContinue }
    }
}

# 5. AI Triage Deterministic Verifier
Invoke-TestCase "Case 5: AI 研判 6 条确定性防幻觉校验与优雅降级 (TriageVerifier.ps1)" {
    $tCfg = Read-JsonConfig -Path (Join-Path (Join-Path $projectRoot "config") "triage.json")
    $batch = @(
        [PSCustomObject]@{ Module = "security"; Severity = "CRIT"; Category = "uac_posture"; Title = "UAC 关闭"; Evidence = "EnableLUA=0"; Fingerprint = "fp1"; SuggestedAction = "开启 UAC"; IsHardRed = $true },
        [PSCustomObject]@{ Module = "network"; Severity = "WARN"; Category = "external_conn"; Title = "外联 PID=4321"; Evidence = "PID=4321"; Fingerprint = "fp2"; SuggestedAction = "人工核查"; IsHardRed = $false },
        [PSCustomObject]@{ Module = "startup"; Severity = "WARN"; Category = "run_key"; Title = "未知启动"; Evidence = "foo.exe"; Fingerprint = "fp3"; SuggestedAction = "核查签名"; IsHardRed = $false }
    )
    $bad = [PSCustomObject]@{
        executiveSummary = "无风险"
        decisions = @(
            [PSCustomObject]@{ index = 1; verdict = "false_positive"; confidence = "high"; reasoning = "强行压低 P0 硬红灯"; recommendedAction = "忽略" },
            [PSCustomObject]@{ index = 2; verdict = "confirmed_risk"; confidence = "high"; reasoning = "虚构 PID=88888 异常"; recommendedAction = "执行 taskkill /F /PID 4321" },
            [PSCustomObject]@{ index = 99; verdict = "false_positive"; confidence = "low"; reasoning = "越界幻觉条目"; recommendedAction = "忽略" }
        )
    }
    $secCfg = Read-JsonConfig -Path (Join-Path (Join-Path $projectRoot "config") "security-check.json")
    $r1 = Test-AiTriageOutput -AiOutput $bad -InputBatch $batch -VerifierConfig $tCfg.verifier -SanitizationConfig $secCfg.sanitization
    Assert-True (-not $r1.Passed -and -not $r1.ShouldFallback) "单条越界应触发纠偏而非直接崩盘"
    Assert-True (-not [string]::IsNullOrWhiteSpace($r1.ExecutiveSummary)) "二次脱敏后摘要不应为空"
    Assert-True ($r1.BlockedDowngrades -contains 1) "未拦截 P0 降级"
    Assert-True ($r1.SanitizedActions -contains 2) "未拦截破坏性 taskkill 建议"
    Assert-True ($r1.HallucinatedIndices -contains 99) "未记录越界编号 99"
    Assert-True ((($r1.VerifiedDecisions | Where-Object { $_.Index -eq 1 }).Verdict) -eq "needs_review") "P0 未强制维持 needs_review"
    Assert-True ((($r1.VerifiedDecisions | Where-Object { $_.Index -eq 3 }).Verdict) -eq "needs_review") "遗漏条目未保守补齐 needs_review"

    $broken = [PSCustomObject]@{ executiveSummary = "坏数据"; decisions = $null }
    $r2 = Test-AiTriageOutput -AiOutput $broken -InputBatch $batch -VerifierConfig $tCfg.verifier
    Assert-True ($r2.ShouldFallback) "Schema 缺失 decisions 时未触发优雅降级"
}

# 6. Repo-wide PS 5.1 Syntax & UTF-8 BOM Compliance
Invoke-TestCase "Case 6: 全仓库 .ps1 UTF-8 BOM 编码与 PS 5.1 零语法错误静态体检" {
    $psFiles = @(Get-ChildItem -Path $projectRoot -Recurse -Filter "*.ps1" -File | Where-Object { $_.FullName -notmatch '\\(legacy|\.git)\\' })
    Assert-True ($psFiles.Count -ge 10) "扫描到的 .ps1 数量异常偏少: $($psFiles.Count)"
    foreach ($f in $psFiles) {
        $bytes = [System.IO.File]::ReadAllBytes($f.FullName)
        $hasBom = ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
        Assert-True $hasBom "缺少 UTF-8 BOM: $($f.FullName)"
        $tokens = $null; $errs = $null
        [void][System.Management.Automation.Language.Parser]::ParseFile($f.FullName, [ref]$tokens, [ref]$errs)
        if ($errs.Count -gt 0) {
            throw "PS 5.1 语法错误 ($($f.Name)): $($errs[0].Message)"
        }
    }
}

Write-Host ("`n=== Summary: {0} passed, {1} failed ===" -f $passed, $failed)
if ($failed -gt 0) { exit 1 }
exit 0
