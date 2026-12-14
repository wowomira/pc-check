#Requires -Version 5.1
Set-StrictMode -Version Latest

# Per-session signature cache to avoid redundant Authenticode checks on the same binary
if (-not (Get-Variable -Name "__PcCheckSigCache" -Scope Script -ErrorAction SilentlyContinue)) {
    $script:__PcCheckSigCache = @{}
}

function Get-ProjectRoot {
    param(
        [string]$StartPath = $PSScriptRoot
    )
    $current = Resolve-Path -Path $StartPath
    $dir = New-Object System.IO.DirectoryInfo($current.Path)
    while ($null -ne $dir) {
        $cfgCandidate = Join-Path $dir.FullName "config"
        $scriptsCandidate = Join-Path $dir.FullName "scripts"
        if ((Test-Path -Path $cfgCandidate -PathType Container) -and (Test-Path -Path $scriptsCandidate -PathType Container)) {
            return $dir.FullName
        }
        $dir = $dir.Parent
    }
    throw "Unable to locate project root from $StartPath"
}

function Get-WorkspaceRoot {
    param(
        [Parameter(Mandatory = $true)]
        [string]$ProjectRoot
    )
    $dir = New-Object System.IO.DirectoryInfo($ProjectRoot)
    while ($null -ne $dir) {
        $wsTools = Join-Path (Join-Path $dir.FullName "workspace") "tools"
        if (Test-Path -Path $wsTools -PathType Container) {
            return $dir.FullName
        }
        $dir = $dir.Parent
    }
    return ""
}

function Read-JsonConfig {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )
    if (-not (Test-Path -Path $Path -PathType Leaf)) {
        throw "Config file not found: $Path"
    }
    $raw = [System.IO.File]::ReadAllText($Path, [System.Text.Encoding]::UTF8)
    return ($raw | ConvertFrom-Json)
}

function Read-DotEnvFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path
    )
    $map = @{}
    if (-not (Test-Path -Path $Path -PathType Leaf)) {
        return $map
    }
    $lines = [System.IO.File]::ReadAllLines($Path, [System.Text.Encoding]::UTF8)
    foreach ($rawLine in $lines) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#")) { continue }
        $idx = $line.IndexOf("=")
        if ($idx -le 0) { continue }
        $k = $line.Substring(0, $idx).Trim()
        $v = $line.Substring($idx + 1).Trim()
        if (($v.StartsWith('"') -and $v.EndsWith('"')) -or ($v.StartsWith("'") -and $v.EndsWith("'"))) {
            if ($v.Length -ge 2) {
                $v = $v.Substring(1, $v.Length - 2)
            }
        }
        if (-not [string]::IsNullOrWhiteSpace($k)) {
            $map[$k] = $v
        }
    }
    return $map
}

function Write-Utf8NoBomFile {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,
        [Parameter(Mandatory = $true)]
        [string]$Content
    )
    $parent = Split-Path -Path $Path -Parent
    if ($parent -and -not (Test-Path -Path $parent -PathType Container)) {
        New-Item -Path $parent -ItemType Directory -Force | Out-Null
    }
    $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($Path, $Content, $utf8NoBom)
}

function Test-IsAdministrator {
    try {
        $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
        $principal = New-Object Security.Principal.WindowsPrincipal($identity)
        return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {
        return $false
    }
}

function Convert-BytesToMB {
    param([double]$Bytes)
    return [math]::Round($Bytes / 1MB, 1)
}

function Convert-BytesToGB {
    param([double]$Bytes)
    return [math]::Round($Bytes / 1GB, 2)
}

function Escape-MarkdownCell {
    param([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return "-" }
    $clean = $Text -replace "`r`n|`r|`n", " "
    $clean = $clean -replace "\|", "\|"
    return $clean.Trim()
}

function Normalize-PathForCompare {
    param([string]$Path)
    if ([string]::IsNullOrWhiteSpace($Path)) { return "" }
    $clean = $Path.Trim().Trim('"').Trim("'")
    $clean = $clean -replace '/', '\'
    $clean = $clean.TrimEnd('\')
    return $clean.ToLowerInvariant()
}

function Expand-DynamicPath {
    param([string]$PathTemplate)
    if ([string]::IsNullOrWhiteSpace($PathTemplate)) { return "" }
    return [Environment]::ExpandEnvironmentVariables($PathTemplate)
}

function Protect-LocalPath {
    param(
        [string]$Text,
        [PSCustomObject]$SanitizationConfig
    )
    if ([string]::IsNullOrEmpty($Text)) { return "" }
    $result = $Text

    $maskUser = $true
    $maskHost = $false
    if ($null -ne $SanitizationConfig) {
        if ($SanitizationConfig.PSObject.Properties.Name -contains "maskUserProfile") {
            $maskUser = [bool]$SanitizationConfig.maskUserProfile
        }
        if ($SanitizationConfig.PSObject.Properties.Name -contains "maskComputerName") {
            $maskHost = [bool]$SanitizationConfig.maskComputerName
        }
    }

    if ($maskUser -and $env:USERPROFILE) {
        $userProfileBackslash = $env:USERPROFILE.TrimEnd('\')
        $userProfileSlash = $userProfileBackslash -replace '\\', '/'
        $result = [regex]::Replace($result, [regex]::Escape($userProfileBackslash), '%USERPROFILE%', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        $result = [regex]::Replace($result, [regex]::Escape($userProfileSlash), '%USERPROFILE%', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }

    if ($maskHost -and $env:COMPUTERNAME) {
        $result = [regex]::Replace($result, [regex]::Escape($env:COMPUTERNAME), '%COMPUTERNAME%', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    }

    return $result
}

function Protect-CommandLine {
    param(
        [string]$CommandLine,
        [PSCustomObject]$SanitizationConfig,
        [int]$MaxLength = 220
    )
    if ([string]::IsNullOrEmpty($CommandLine)) { return "" }

    $placeholder = "[REDACTED]"
    if ($null -ne $SanitizationConfig -and ($SanitizationConfig.PSObject.Properties.Name -contains "redactPlaceholder") -and $SanitizationConfig.redactPlaceholder) {
        $placeholder = [string]$SanitizationConfig.redactPlaceholder
    }

    $result = Protect-LocalPath -Text $CommandLine -SanitizationConfig $SanitizationConfig

    # 1. Mask Bearer / JWT / known API key prefixes FIRST so multi-word auth headers don't leak tokens
    $result = [regex]::Replace($result, '(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*', "Bearer $placeholder")
    $result = [regex]::Replace($result, '\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{2,}\b', $placeholder)
    $result = [regex]::Replace($result, '\b(sk-[A-Za-z0-9_\-]{16,}|AIza[0-9A-Za-z\-_]{20,}|gh[pousr]_[A-Za-z0-9_]{20,}|SEC[0-9a-f]{32,})\b', $placeholder)

    # 2. Mask secret parameter key=value and --key value patterns from config
    if ($null -ne $SanitizationConfig -and ($SanitizationConfig.PSObject.Properties.Name -contains "secretParamNames") -and $SanitizationConfig.secretParamNames) {
        $escapedNames = @()
        foreach ($name in $SanitizationConfig.secretParamNames) {
            if (-not [string]::IsNullOrWhiteSpace([string]$name)) {
                $escapedNames += [regex]::Escape([string]$name)
            }
        }
        if ($escapedNames.Count -gt 0) {
            $joined = $escapedNames -join '|'
            $patternEq = "(?i)(--?|\b)($joined)(\s*[:=]\s*)(`"[^`"]*`"|'[^']*'|[^\s&;,]+)"
            $result = [regex]::Replace($result, $patternEq, "`$1`$2`$3$placeholder")
            $patternSp = "(?i)(--?)($joined)(\s+)(?!-)(`"[^`"]*`"|'[^']*'|[^\s]+)"
            $result = [regex]::Replace($result, $patternSp, "`$1`$2`$3$placeholder")
        }
    }

    $origLen = $result.Length
    if ($MaxLength -gt 0 -and $origLen -gt $MaxLength) {
        $result = $result.Substring(0, $MaxLength) + " ...[已截断, 原长 ${origLen}]"
    }

    return $result
}

function Get-SafeFileSignature {
    param(
        [string]$FilePath
    )
    if ([string]::IsNullOrWhiteSpace($FilePath)) {
        return [PSCustomObject]@{
            Exists        = $false
            Status        = "NoPath"
            SignerSubject = ""
            IsMicrosoft   = $false
            IsTrusted     = $false
        }
    }

    $normKey = Normalize-PathForCompare $FilePath
    if ($script:__PcCheckSigCache.ContainsKey($normKey)) {
        return $script:__PcCheckSigCache[$normKey]
    }

    if (-not (Test-Path -Path $FilePath -PathType Leaf -ErrorAction SilentlyContinue)) {
        $res = [PSCustomObject]@{
            Exists        = $false
            Status        = "Missing"
            SignerSubject = ""
            IsMicrosoft   = $false
            IsTrusted     = $false
        }
        $script:__PcCheckSigCache[$normKey] = $res
        return $res
    }

    try {
        $sig = Get-AuthenticodeSignature -FilePath $FilePath -ErrorAction Stop
        $statusStr = [string]$sig.Status
        $subject = ""
        if ($null -ne $sig.SignerCertificate -and $sig.SignerCertificate.Subject) {
            $subject = [string]$sig.SignerCertificate.Subject
        }
        $isValid = ($statusStr -eq "Valid")
        $isMs = $isValid -and ($subject -match "(?i)CN=Microsoft\b|O=Microsoft Corporation")

        $res = [PSCustomObject]@{
            Exists        = $true
            Status        = $statusStr
            SignerSubject = $subject
            IsMicrosoft   = $isMs
            IsTrusted     = $isValid
        }
    } catch {
        $res = [PSCustomObject]@{
            Exists        = $true
            Status        = "Error"
            SignerSubject = ""
            IsMicrosoft   = $false
            IsTrusted     = $false
        }
    }

    $script:__PcCheckSigCache[$normKey] = $res
    return $res
}

function Get-SafeFileSha256 {
    param(
        [string]$FilePath,
        [int]$MaxSizeMB = 100
    )
    if ([string]::IsNullOrWhiteSpace($FilePath)) { return "" }
    if (-not (Test-Path -Path $FilePath -PathType Leaf -ErrorAction SilentlyContinue)) { return "" }

    try {
        $fi = Get-Item -LiteralPath $FilePath -ErrorAction Stop
        if ($MaxSizeMB -gt 0 -and $fi.Length -gt ($MaxSizeMB * 1MB)) {
            return "SKIPPED_LARGE_FILE"
        }
        $h = Get-FileHash -LiteralPath $FilePath -Algorithm SHA256 -ErrorAction Stop
        return [string]$h.Hash
    } catch {
        return ""
    }
}

function Get-ExecutableFromCommand {
    param([string]$Command)
    if ([string]::IsNullOrWhiteSpace($Command)) { return "" }
    $trim = $Command.Trim()
    $candidate = ""
    if ($trim.StartsWith('"')) {
        $endQuote = $trim.IndexOf('"', 1)
        if ($endQuote -gt 1) {
            $candidate = Expand-DynamicPath ($trim.Substring(1, $endQuote - 1))
        }
    }
    if ([string]::IsNullOrWhiteSpace($candidate)) {
        $m = [regex]::Match($trim, '^(.+?\.(exe|dll|ps1|bat|cmd|vbs|js|msi|scr|com))(\s|$)', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        if ($m.Success) {
            $candidate = Expand-DynamicPath $m.Groups[1].Value.Trim()
        } else {
            $candidate = Expand-DynamicPath (($trim -split '\s+')[0])
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($candidate) -and -not [System.IO.Path]::IsPathRooted($candidate)) {
        $cmdInfo = Get-Command -Name $candidate -ErrorAction SilentlyContinue
        if ($null -ne $cmdInfo -and $cmdInfo.Source) {
            return [string]$cmdInfo.Source
        }
    }
    return $candidate
}

function Resolve-OptionalTool {
    param(
        [string]$ConfiguredPath,
        [string]$CommandName,
        [string]$ProjectRoot
    )
    if (-not [string]::IsNullOrWhiteSpace($ConfiguredPath)) {
        $expanded = Expand-DynamicPath $ConfiguredPath
        if (-not [System.IO.Path]::IsPathRooted($expanded) -and $ProjectRoot) {
            $expanded = Join-Path $ProjectRoot $expanded
        }
        if (Test-Path -Path $expanded -PathType Leaf -ErrorAction SilentlyContinue) {
            return (Resolve-Path -Path $expanded).Path
        }
    }
    if (-not [string]::IsNullOrWhiteSpace($CommandName)) {
        $cmd = Get-Command -Name $CommandName -ErrorAction SilentlyContinue
        if ($null -ne $cmd -and $cmd.Source) {
            return [string]$cmd.Source
        }
    }
    return ""
}

function Get-RiskBadge {
    param([string]$Severity)
    switch ($Severity.ToUpperInvariant()) {
        "CRIT" { return "🔴" }
        "HIGH" { return "🔴" }
        "WARN" { return "🟡" }
        "MEDIUM" { return "🟡" }
        "LOW" { return "🔵" }
        "INFO" { return "🟢" }
        default { return "⚪" }
    }
}

function New-FindingObject {
    param(
        [Parameter(Mandatory = $true)]
        [string]$Module,
        [Parameter(Mandatory = $true)]
        [ValidateSet("CRIT", "HIGH", "WARN", "MEDIUM", "LOW", "INFO")]
        [string]$Severity,
        [Parameter(Mandatory = $true)]
        [string]$Category,
        [Parameter(Mandatory = $true)]
        [string]$Title,
        [string]$Evidence = "",
        [Parameter(Mandatory = $true)]
        [string]$Fingerprint,
        [string]$SuggestedAction = "",
        [bool]$NeedsAiTriage = $true,
        [bool]$IsHardRed = $false,
        [string]$DriftStatus = "OBSERVED"
    )
    return [PSCustomObject]@{
        Module          = $Module
        Severity        = $Severity
        Category        = $Category
        Title           = $Title
        Evidence        = $Evidence
        Fingerprint     = $Fingerprint
        SuggestedAction = $SuggestedAction
        NeedsAiTriage   = $NeedsAiTriage
        IsHardRed       = $IsHardRed
        DriftStatus     = $DriftStatus
    }
}

function Get-ModuleStatusFromFindings {
    param(
        [object[]]$Findings
    )
    if ($null -eq $Findings -or $Findings.Count -eq 0) { return "OK" }
    $hasCrit = @($Findings | Where-Object { $_.Severity -in @("CRIT", "HIGH") }).Count -gt 0
    if ($hasCrit) { return "CRIT" }
    $hasWarn = @($Findings | Where-Object { $_.Severity -in @("WARN", "MEDIUM") }).Count -gt 0
    if ($hasWarn) { return "WARN" }
    return "OK"
}
