#Requires -Version 5.1
Set-StrictMode -Version Latest

function Get-EnrichedProcessList {
    param(
        [Parameter(Mandatory = $true)]
        [PSCustomObject]$Config
    )

    $sanConfig = $Config.sanitization
    $maxCmdLen = 220
    if ($null -ne $Config.display -and $Config.display.maxCommandLineLength) {
        $maxCmdLen = [int]$Config.display.maxCommandLineLength
    }

    # 1. PerfProc provides WorkingSetPrivate (closest to Task Manager "Memory" column)
    $perfMap = @{}
    try {
        $perfItems = Get-CimInstance -ClassName Win32_PerfFormattedData_PerfProc_Process -ErrorAction Stop
        foreach ($item in $perfItems) {
            $procId = [int]$item.IDProcess
            if ($procId -gt 0 -and -not $perfMap.ContainsKey($procId)) {
                $perfMap[$procId] = [PSCustomObject]@{
                    WorkingSetPrivate = [double]$item.WorkingSetPrivate
                    PrivateBytes      = [double]$item.PrivateBytes
                    WorkingSet        = [double]$item.WorkingSet
                }
            }
        }
    } catch {
        # Fallback silently to Get-Process metrics if PerfProc is unavailable
    }

    # 2. Win32_Process provides ParentProcessId, ExecutablePath, CommandLine
    $wmiMap = @{}
    $wmiProcs = Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue
    foreach ($wp in $wmiProcs) {
        $procId = [int]$wp.ProcessId
        $wmiMap[$procId] = $wp
    }

    # 3. Win32_Service maps ProcessId -> hosted Windows service names (for svchost)
    $serviceMap = @{}
    $services = Get-CimInstance -ClassName Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.ProcessId -gt 0 }
    foreach ($svc in $services) {
        $procId = [int]$svc.ProcessId
        if (-not $serviceMap.ContainsKey($procId)) {
            $serviceMap[$procId] = New-Object System.Collections.Generic.List[string]
        }
        $label = "$($svc.Name) ($($svc.DisplayName))"
        $serviceMap[$procId].Add($label)
    }

    # 4. Merge with Get-Process
    $rawProcs = Get-Process -ErrorAction SilentlyContinue
    $enriched = New-Object System.Collections.Generic.List[object]

    foreach ($p in $rawProcs) {
        $procId = [int]$p.Id
        $wmi = $null
        if ($wmiMap.ContainsKey($procId)) { $wmi = $wmiMap[$procId] }

        $perf = $null
        if ($perfMap.ContainsKey($procId)) { $perf = $perfMap[$procId] }

        $wsBytes = [double]$p.WorkingSet64
        $privCommitBytes = [double]$p.PrivateMemorySize64
        $privWsBytes = 0.0
        $hasPrivateWs = $false

        if ($null -ne $perf) {
            if ($perf.WorkingSetPrivate -gt 0) {
                $privWsBytes = $perf.WorkingSetPrivate
                $hasPrivateWs = $true
            }
            if ($privCommitBytes -le 0 -and $perf.PrivateBytes -gt 0) {
                $privCommitBytes = $perf.PrivateBytes
            }
        }
        if (-not $hasPrivateWs) {
            $privWsBytes = $wsBytes
        }

        $parentId = 0
        $rawExePath = ""
        $rawCmdLine = ""
        $creationDate = $null
        if ($null -ne $wmi) {
            $parentId = [int]$wmi.ParentProcessId
            if ($wmi.ExecutablePath) { $rawExePath = [string]$wmi.ExecutablePath }
            if ($wmi.CommandLine) { $rawCmdLine = [string]$wmi.CommandLine }
            $creationDate = $wmi.CreationDate
        }

        $safeExePath = Protect-LocalPath -Text $rawExePath -SanitizationConfig $sanConfig
        $safeCmdLine = Protect-CommandLine -CommandLine $rawCmdLine -SanitizationConfig $sanConfig -MaxLength $maxCmdLen

        $svcList = @()
        if ($serviceMap.ContainsKey($procId)) {
            $svcList = @($serviceMap[$procId].ToArray())
        }

        $featureTag = Get-ProcessFeatureTag -Name $p.ProcessName -SafeExePath $safeExePath -RawCommandLine $rawCmdLine -SanitizationConfig $sanConfig -Services $svcList

        $enriched.Add([PSCustomObject]@{
            PID               = $procId
            ParentPID         = $parentId
            Name              = [string]$p.ProcessName
            PrivateWS_MB      = Convert-BytesToMB $privWsBytes
            WorkingSet_MB     = Convert-BytesToMB $wsBytes
            PrivateCommit_MB  = Convert-BytesToMB $privCommitBytes
            PagedMem_MB       = Convert-BytesToMB ([double]$p.PagedMemorySize64)
            NonPagedMem_KB    = [math]::Round(([double]$p.NonpagedSystemMemorySize64) / 1KB, 1)
            Handles           = [int]$p.Handles
            HasExactPrivateWS = $hasPrivateWs
            ExecutablePath    = $safeExePath
            CommandLine       = $safeCmdLine
            FeatureTag        = $featureTag
            Services          = $svcList
            StartTime         = if ($null -ne $creationDate) { $creationDate.ToString("yyyy-MM-dd HH:mm:ss") } else { "" }
            _RawUserDataHint  = Get-UserDataDirHint -RawCommandLine $rawCmdLine -SanitizationConfig $sanConfig
        })
    }

    # Resolve parent process name for all entries
    $byPid = @{}
    foreach ($item in $enriched) {
        $byPid[$item.PID] = $item
    }
    foreach ($item in $enriched) {
        $parentName = ""
        if ($item.ParentPID -gt 0 -and $byPid.ContainsKey($item.ParentPID)) {
            $parentName = $byPid[$item.ParentPID].Name
        } elseif ($item.ParentPID -gt 0) {
            $parentName = "(已退出 PID:$($item.ParentPID))"
        }
        $item | Add-Member -MemberType NoteProperty -Name "ParentName" -Value $parentName
    }

    return @($enriched.ToArray())
}

function Get-UserDataDirHint {
    param(
        [string]$RawCommandLine,
        [PSCustomObject]$SanitizationConfig
    )
    if ([string]::IsNullOrEmpty($RawCommandLine)) { return "" }
    $m = [regex]::Match($RawCommandLine, '--user-data-dir=(?:"([^"]+)"|([^\s]+))', [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
    if ($m.Success) {
        $dirPath = if ($m.Groups[1].Success) { $m.Groups[1].Value } else { $m.Groups[2].Value }
        return (Protect-LocalPath -Text $dirPath -SanitizationConfig $SanitizationConfig)
    }
    return ""
}

function Get-ProcessFeatureTag {
    param(
        [string]$Name,
        [string]$SafeExePath,
        [string]$RawCommandLine,
        [PSCustomObject]$SanitizationConfig,
        [string[]]$Services
    )

    # 1. svchost: return hosted Windows services
    if ($Name -ieq "svchost") {
        if ($null -ne $Services -and $Services.Count -gt 0) {
            if ($Services.Count -le 3) {
                return ($Services -join "; ")
            }
            return (($Services[0..2] -join "; ") + " 等 $($Services.Count) 项服务")
        }
        return "系统宿主(未映射服务)"
    }

    # 2. Java / Javaw: extract -Xmx, -jar, or main class / exe folder
    if ($Name -ieq "java" -or $Name -ieq "javaw") {
        $parts = New-Object System.Collections.Generic.List[string]
        $xmx = [regex]::Match($RawCommandLine, '-Xmx([^\s]+)')
        if ($xmx.Success) { $parts.Add("Xmx=$($xmx.Groups[1].Value)") }

        $jar = [regex]::Match($RawCommandLine, '(?i)-jar\s+(?:"([^"]+)"|([^\s]+))')
        if ($jar.Success) {
            $jarPath = if ($jar.Groups[1].Success) { $jar.Groups[1].Value } else { $jar.Groups[2].Value }
            $parts.Add("JAR=$(Split-Path -Path $jarPath -Leaf)")
        } else {
            # Check for recognizable app hints in classpath or args
            $cpHints = [regex]::Matches($RawCommandLine, '(?i)([A-Za-z0-9_.\-]+\.jar)')
            if ($cpHints.Count -gt 0) {
                $firstJars = @($cpHints | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique -First 3)
                $parts.Add("CP含:$($firstJars -join ',')")
            }
        }
        if ($SafeExePath) {
            $parts.Add("Exe=$SafeExePath")
        }
        if ($parts.Count -gt 0) { return ($parts -join " | ") }
        return "JVM 进程(命令行不可读)"
    }

    # 3. Node.js: extract script or package folder
    if ($Name -ieq "node") {
        $scriptMatch = [regex]::Match($RawCommandLine, '(?i)(?:"([^"]+\.(?:js|mjs|cjs|ts))"|([^\s"]+\.(?:js|mjs|cjs|ts)))')
        if ($scriptMatch.Success) {
            $scriptPath = if ($scriptMatch.Groups[1].Success) { $scriptMatch.Groups[1].Value } else { $scriptMatch.Groups[2].Value }
            $safeScript = Protect-LocalPath -Text $scriptPath -SanitizationConfig $SanitizationConfig
            return "脚本: $safeScript"
        }
        if ($RawCommandLine -match '(?i)mcp|playwright|vite|next|webpack|tsserver|eslint|language') {
            return (Protect-CommandLine -CommandLine $RawCommandLine -SanitizationConfig $SanitizationConfig -MaxLength 110)
        }
        if ($SafeExePath) { return "Node ($SafeExePath)" }
        return "Node.js 子进程"
    }

    # 4. Chromium / Electron / WebView2 processes: extract --type & sub-type
    if ($RawCommandLine -match '--type=') {
        $typeMatch = [regex]::Match($RawCommandLine, '--type=([^\s"]+)')
        $subTypeMatch = [regex]::Match($RawCommandLine, '--utility-sub-type=([^\s"]+)')
        $tag = if ($typeMatch.Success) { "Chromium:$($typeMatch.Groups[1].Value)" } else { "Chromium子进程" }
        if ($subTypeMatch.Success) {
            $tag += " ($($subTypeMatch.Groups[1].Value))"
        }
        if ($RawCommandLine -match '--type=renderer' -and $RawCommandLine -match '(?i)extensionHost') {
            $tag += " [扩展宿主]"
        }
        return $tag
    }
    if ($RawCommandLine -match '(?i)--type=extensionHost|extensionHost') {
        return "IDE 扩展宿主 (ExtensionHost)"
    }
    if ($RawCommandLine -match '(?i)crashpad') {
        return "崩溃报告守护 (Crashpad)"
    }

    if ($SafeExePath) {
        return $SafeExePath
    }
    return "-"
}

function Resolve-WebView2Hosts {
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$Processes
    )

    $byPid = @{}
    foreach ($p in $Processes) {
        $byPid[$p.PID] = $p
    }

    $wvProcs = @($Processes | Where-Object { $_.Name -ieq "msedgewebview2" })
    $hostGroups = @{}

    foreach ($wv in $wvProcs) {
        $resolvedHost = ""
        $evidence = ""

        # Walk up parent chain to find first non-msedgewebview2 living ancestor
        $currPid = $wv.ParentPID
        $hops = 0
        while ($currPid -gt 0 -and $hops -lt 10) {
            if (-not $byPid.ContainsKey($currPid)) { break }
            $ancestor = $byPid[$currPid]
            if ($ancestor.Name -ine "msedgewebview2") {
                $resolvedHost = $ancestor.Name
                $evidence = "父进程 PID:$($ancestor.PID)"
                break
            }
            $currPid = $ancestor.ParentPID
            $hops++
        }

        # Fallback or enrich via --user-data-dir hint
        $udd = $wv._RawUserDataHint
        if ([string]::IsNullOrEmpty($resolvedHost) -and -not [string]::IsNullOrEmpty($udd)) {
            if ($udd -match '(?i)\\Packages\\([^\\]+)\\') {
                $resolvedHost = "UWP/系统组件: $($Matches[1])"
                $evidence = "UserDataDir"
            } elseif ($udd -match '(?i)\\(?:Local|Roaming)\\([^\\]+)\\') {
                $resolvedHost = "应用缓存: $($Matches[1])"
                $evidence = "UserDataDir"
            } else {
                $resolvedHost = "独立目录: $(Split-Path -Path $udd -Leaf)"
                $evidence = "UserDataDir"
            }
        }

        if ([string]::IsNullOrEmpty($resolvedHost)) {
            $resolvedHost = "未知宿主(父进程已退出)"
            $evidence = "PID:$($wv.ParentPID)"
        }

        if (-not $hostGroups.ContainsKey($resolvedHost)) {
            $hostGroups[$resolvedHost] = [PSCustomObject]@{
                HostApp          = $resolvedHost
                Evidence         = $evidence
                ProcessCount     = 0
                PrivateWS_MB     = 0.0
                WorkingSet_MB    = 0.0
                PrivateCommit_MB = 0.0
                UserDataDir      = $udd
            }
        }
        $g = $hostGroups[$resolvedHost]
        $g.ProcessCount++
        $g.PrivateWS_MB = [math]::Round($g.PrivateWS_MB + $wv.PrivateWS_MB, 1)
        $g.WorkingSet_MB = [math]::Round($g.WorkingSet_MB + $wv.WorkingSet_MB, 1)
        $g.PrivateCommit_MB = [math]::Round($g.PrivateCommit_MB + $wv.PrivateCommit_MB, 1)
        if ([string]::IsNullOrEmpty($g.UserDataDir) -and -not [string]::IsNullOrEmpty($udd)) {
            $g.UserDataDir = $udd
        }
    }

    return @($hostGroups.Values | Sort-Object PrivateWS_MB -Descending)
}
