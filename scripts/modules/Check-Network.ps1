#Requires -Version 5.1
Set-StrictMode -Version Latest

function Test-IsLoopbackOrPrivateIp {
    param([string]$Ip)
    if ([string]::IsNullOrWhiteSpace($Ip)) { return $true }
    if ($Ip -in @("127.0.0.1", "::1", "0.0.0.0", "::")) { return $true }
    # RFC1918 + Link-Local + RFC2544 Clash/Mihomo TUN Fake-IP (198.18.0.0/15) + CGNAT/Tailscale (100.64.0.0/10)
    if ($Ip -match "^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.|169\.254\.|198\.1[89]\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.|fe80:|fc00:|fd00:)") { return $true }
    return $false
}

function Invoke-NetworkCheck {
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
    $disp = $config.display
    $isAdmin = Test-IsAdministrator

    $timestamp = Get-Date
    $stampSlug = $timestamp.ToString("yyyyMMdd_HHmmss")
    $stampHuman = $timestamp.ToString("yyyy-MM-dd HH:mm:ss")

    $findings = New-Object System.Collections.Generic.List[object]
    $warnings = New-Object System.Collections.Generic.List[string]

    # Build PID -> Process lookup
    $procMap = @{}
    foreach ($wp in @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)) {
        $procMap[[int]$wp.ProcessId] = $wp
    }

    $highRiskPortMap = @{}
    foreach ($hp in @($config.highRiskExposedPorts)) {
        $highRiskPortMap[[int]$hp.port] = $hp
    }

    # 1. Listening TCP Ports
    $listeningRows = New-Object System.Collections.Generic.List[object]
    $exposedCount = 0
    try {
        $tcpListen = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Sort-Object LocalPort)
        foreach ($conn in $tcpListen) {
            $procId = [int]$conn.OwningProcess
            $localAddr = [string]$conn.LocalAddress
            $localPort = [int]$conn.LocalPort
            $isExposed = ($localAddr -in @("0.0.0.0", "::")) -or (-not ($localAddr -in @("127.0.0.1", "::1")))

            $pName = "PID-$procId"
            $rawExe = ""
            if ($procMap.ContainsKey($procId)) {
                $pName = [System.IO.Path]::GetFileNameWithoutExtension([string]$procMap[$procId].Name)
                if ($procMap[$procId].ExecutablePath) { $rawExe = [string]$procMap[$procId].ExecutablePath }
            }
            $sig = Get-SafeFileSignature -FilePath $rawExe
            $safeExe = Protect-LocalPath -Text $rawExe -SanitizationConfig $san

            if ($isExposed) { $exposedCount++ }

            $listeningRows.Add([PSCustomObject]@{
                LocalAddress = $localAddr
                LocalPort    = $localPort
                Exposed      = $isExposed
                PID          = $procId
                ProcessName  = $pName
                SigStatus    = $sig.Status
                Path         = $safeExe
            })

            if ($isExposed -and $highRiskPortMap.ContainsKey($localPort)) {
                $hpInfo = $highRiskPortMap[$localPort]
                $sev = if ($localPort -in @(23, 3389, 5900, 6379, 27017, 5985)) { "HIGH" } else { "WARN" }
                $findings.Add((New-FindingObject -Module "network" -Severity $sev -Category "exposed_high_risk_port" -Title "高危端口对外监听：$localPort ($($hpInfo.name)) <- $pName" -Evidence "Bind=${localAddr}:${localPort} | Sig=$($sig.Status) | Path=$safeExe | 说明=$($hpInfo.note)" -Fingerprint ("network:listen_highrisk:${localPort}:" + $pName.ToLowerInvariant()) -SuggestedAction "确认是否确需对外网/局域网暴露；开发服务建议绑定 127.0.0.1。" -NeedsAiTriage $true -IsHardRed ($localPort -in @(23, 6379, 27017))))
            } elseif ($isExposed -and (-not $sig.IsTrusted) -and $procId -gt 4 -and -not ($pName -in @("wininit", "services", "lsass") -and $localPort -ge 49152)) {
                $findings.Add((New-FindingObject -Module "network" -Severity "WARN" -Category "exposed_unsigned_listener" -Title "无签名进程对外监听端口 ${localPort}：$pName" -Evidence "Bind=${localAddr}:${localPort} | Sig=$($sig.Status) | Path=$safeExe" -Fingerprint ("network:listen_unsigned:${localPort}:" + (Normalize-PathForCompare $safeExe)) -SuggestedAction "确认是否为自研/开源本地服务；若无需局域网访问请改绑 127.0.0.1。" -NeedsAiTriage $true -IsHardRed $false))
            }
        }
    } catch {
        $warnings.Add("读取本地监听端口失败：$($_.Exception.Message)")
    }

    # 2. Established Outbound Connections
    $establishedRows = New-Object System.Collections.Generic.List[object]
    $externalCount = 0
    $seenOutFp = @{}
    try {
        $tcpEst = @(Get-NetTCPConnection -State Established -ErrorAction Stop)
        foreach ($conn in $tcpEst) {
            $remoteIp = [string]$conn.RemoteAddress
            $remotePort = [int]$conn.RemotePort
            $isLocal = Test-IsLoopbackOrPrivateIp -Ip $remoteIp
            if (-not $isLocal) { $externalCount++ }

            $procId = [int]$conn.OwningProcess
            $pName = "PID-$procId"
            $rawExe = ""
            if ($procMap.ContainsKey($procId)) {
                $pName = [System.IO.Path]::GetFileNameWithoutExtension([string]$procMap[$procId].Name)
                if ($procMap[$procId].ExecutablePath) { $rawExe = [string]$procMap[$procId].ExecutablePath }
            }
            $sig = Get-SafeFileSignature -FilePath $rawExe
            $safeExe = Protect-LocalPath -Text $rawExe -SanitizationConfig $san

            $establishedRows.Add([PSCustomObject]@{
                ProcessName   = $pName
                PID           = $procId
                Local         = "$($conn.LocalAddress):$($conn.LocalPort)"
                Remote        = "${remoteIp}:${remotePort}"
                IsExternal    = (-not $isLocal)
                SigStatus     = $sig.Status
                Path          = $safeExe
            })

            if (-not $isLocal) {
                $isScriptProc = @($config.scriptNetworkProcesses) -contains $pName.ToLowerInvariant()
                $isNonStdPort = @($config.standardOutboundPorts) -notcontains $remotePort
                if ($isScriptProc) {
                    $fp = "network:script_out:" + $pName.ToLowerInvariant() + ":" + $remoteIp + ":" + $remotePort
                    if (-not $seenOutFp.ContainsKey($fp)) {
                        $seenOutFp[$fp] = $true
                        $findings.Add((New-FindingObject -Module "network" -Severity "HIGH" -Category "script_outbound" -Title "脚本/LOLBin 进程发起外网连接：$pName -> ${remoteIp}:${remotePort}" -Evidence "PID=$procId | Path=$safeExe" -Fingerprint $fp -SuggestedAction "立刻核查该脚本进程连接目标是否为你主动发起。" -NeedsAiTriage $true -IsHardRed $false))
                    }
                } elseif (-not $sig.IsTrusted -and $procId -gt 4) {
                    $fp = "network:unsigned_out:" + (Normalize-PathForCompare $safeExe) + ":" + $remotePort
                    if (-not $seenOutFp.ContainsKey($fp)) {
                        $seenOutFp[$fp] = $true
                        $sev = if ($isNonStdPort) { "HIGH" } else { "WARN" }
                        $findings.Add((New-FindingObject -Module "network" -Severity $sev -Category "unsigned_outbound" -Title "无签名进程外联：$pName -> ${remoteIp}:${remotePort}" -Evidence "Sig=$($sig.Status) | Path=$safeExe" -Fingerprint $fp -SuggestedAction "交由 AI 安全总监核验该进程归属与外联端口合理性。" -NeedsAiTriage $true -IsHardRed $false))
                    }
                }
            }
        }
    } catch {
        $warnings.Add("读取活跃连接失败：$($_.Exception.Message)")
    }

    # 3. Hosts File, Proxy Settings, DNS Servers
    $hostsEntries = New-Object System.Collections.Generic.List[string]
    $hostsPath = Join-Path $env:SystemRoot "System32\drivers\etc\hosts"
    if (Test-Path -LiteralPath $hostsPath -PathType Leaf -ErrorAction SilentlyContinue) {
        try {
            foreach ($line in [System.IO.File]::ReadAllLines($hostsPath, [System.Text.Encoding]::UTF8)) {
                $tr = $line.Trim()
                if ([string]::IsNullOrWhiteSpace($tr) -or $tr.StartsWith("#")) { continue }
                $hostsEntries.Add($tr)
            }
            if ($hostsEntries.Count -gt 0) {
                $findings.Add((New-FindingObject -Module "network" -Severity "LOW" -Category "hosts_custom" -Title "hosts 文件包含 $($hostsEntries.Count) 条自定义映射" -Evidence (($hostsEntries | Select-Object -First 6) -join " ; ") -Fingerprint ("network:hosts:" + ($hostsEntries -join "|").ToLowerInvariant()) -SuggestedAction "确认均为个人开发/代理需要，未被篡改屏蔽安全更新域名。" -NeedsAiTriage ($Mode -eq "zero-trust") -IsHardRed $false))
            }
        } catch {}
    }

    $proxyInfo = [PSCustomObject]@{ ProxyEnable = $false; ProxyServer = ""; AutoConfigURL = "" }
    try {
        $inet = Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings" -ErrorAction Stop
        if ($inet.PSObject.Properties.Name -contains "ProxyEnable") { $proxyInfo.ProxyEnable = ([int]$inet.ProxyEnable -eq 1) }
        if ($inet.PSObject.Properties.Name -contains "ProxyServer") { $proxyInfo.ProxyServer = [string]$inet.ProxyServer }
        if ($inet.PSObject.Properties.Name -contains "AutoConfigURL") { $proxyInfo.AutoConfigURL = [string]$inet.AutoConfigURL }
    } catch {}

    $dnsServers = @()
    try {
        $dnsServers = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object { $_.ServerAddresses.Count -gt 0 } | ForEach-Object {
            [PSCustomObject]@{ Interface = $_.InterfaceAlias; Servers = ($_.ServerAddresses -join ", ") }
        })
    } catch {}

    # 4. Suspicious Inbound Firewall Allow Rules (bulk join by InstanceID to avoid N+1 CIM roundtrips)
    $suspFwRules = New-Object System.Collections.Generic.List[object]
    try {
        $allowRules = @(Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction Stop)
        $appFilterMap = @{}
        foreach ($af in @(Get-NetFirewallApplicationFilter -ErrorAction SilentlyContinue)) {
            if ($af.InstanceID -and $af.Program) {
                $appFilterMap[[string]$af.InstanceID] = [string]$af.Program
            }
        }
        foreach ($rule in $allowRules) {
            $rid = [string]$rule.Name
            $prog = if ($appFilterMap.ContainsKey($rid)) { $appFilterMap[$rid] } else { "" }
            if (-not [string]::IsNullOrWhiteSpace($prog) -and $prog -match "(?i)(\\appdata\\|\\temp\\|\\users\\public\\)") {
                $safeProg = Protect-LocalPath -Text $prog -SanitizationConfig $san
                $suspFwRules.Add([PSCustomObject]@{ DisplayName = [string]$rule.DisplayName; Program = $safeProg; Profile = [string]$rule.Profile })
                $findings.Add((New-FindingObject -Module "network" -Severity "WARN" -Category "firewall_inbound_userpath" -Title "入站防火墙放行用户目录程序：$($rule.DisplayName)" -Evidence "Program=$safeProg | Profile=$($rule.Profile)" -Fingerprint ("network:fw_rule:" + (Normalize-PathForCompare $safeProg)) -SuggestedAction "确认该入站放行规则归属可信应用。" -NeedsAiTriage ($Mode -eq "zero-trust") -IsHardRed $false))
            }
        }
    } catch {}

    # Save snapshot
    $snapshotPath = Join-Path (Join-Path $projectRoot "snapshots") ("network_{0}.json" -f $stampSlug)
    $snapshotObj = [PSCustomObject]@{
        schemaVersion        = "1.0"
        module               = "network"
        mode                 = $Mode
        timestamp            = $stampHuman
        isAdmin              = $isAdmin
        listeningPorts       = @($listeningRows.ToArray())
        establishedConns     = @($establishedRows.ToArray())
        hostsEntries         = @($hostsEntries.ToArray())
        proxy                = $proxyInfo
        dnsServers           = $dnsServers
        suspiciousFwRules    = @($suspFwRules.ToArray())
        warnings             = @($warnings.ToArray())
        findings             = @($findings.ToArray())
    }
    Write-Utf8NoBomFile -Path $snapshotPath -Content ($snapshotObj | ConvertTo-Json -Depth 10)

    # Render Markdown report
    $reportPath = Join-Path (Join-Path $projectRoot "reports") ("network_{0}.md" -f $stampSlug)
    $md = New-Object System.Text.StringBuilder
    [void]$md.AppendLine("# 网络端口、外联与防火墙只读体检报告")
    [void]$md.AppendLine("")
    [void]$md.AppendLine("- **采集时间**：$stampHuman ｜ **模式**：``$Mode``")
    [void]$md.AppendLine("- **核心摘要**：监听端口 **$($listeningRows.Count)** 个（对外暴露 **$exposedCount** 个）｜活跃外网连接 **$externalCount** 条｜自定义 Hosts **$($hostsEntries.Count)** 条｜系统代理=$(if ($proxyInfo.ProxyEnable) { "开（$($proxyInfo.ProxyServer)）" } else { '关' })")
    [void]$md.AppendLine("")

    [void]$md.AppendLine("## 一、对外监听端口清单（按端口排序，前 $($disp.maxListeningRows) 项）")
    [void]$md.AppendLine("")
    $expOnly = @($listeningRows | Where-Object { $_.Exposed } | Select-Object -First ([int]$disp.maxListeningRows))
    if ($expOnly.Count -eq 0) {
        [void]$md.AppendLine("🟢 当前未发现绑定在非回环地址的监听端口。")
    } else {
        [void]$md.AppendLine("| 监听地址 | 端口 | PID | 进程 | 签名 | 路径 |")
        [void]$md.AppendLine("| :--- | ---: | ---: | :--- | :--- | :--- |")
        foreach ($lr in $expOnly) {
            [void]$md.AppendLine("| ``$($lr.LocalAddress)`` | **$($lr.LocalPort)** | $($lr.PID) | ``$($lr.ProcessName)`` | ``$($lr.SigStatus)`` | ``$(Escape-MarkdownCell $lr.Path)`` |")
        }
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("## 二、活跃外网连接（前 $($disp.maxEstablishedRows) 条）")
    [void]$md.AppendLine("")
    $extOnly = @($establishedRows | Where-Object { $_.IsExternal } | Select-Object -First ([int]$disp.maxEstablishedRows))
    if ($extOnly.Count -eq 0) {
        [void]$md.AppendLine("- 当前无活跃外网 TCP 连接。")
    } else {
        [void]$md.AppendLine("| 进程 | PID | 签名 | 远端地址:端口 | 本地地址 |")
        [void]$md.AppendLine("| :--- | ---: | :--- | :--- | :--- |")
        foreach ($er in $extOnly) {
            [void]$md.AppendLine("| ``$($er.ProcessName)`` | $($er.PID) | ``$($er.SigStatus)`` | ``$($er.Remote)`` | ``$($er.Local)`` |")
        }
    }
    [void]$md.AppendLine("")

    [void]$md.AppendLine("## 三、本模块检出清单（共 $($findings.Count) 项）")
    [void]$md.AppendLine("")
    if ($findings.Count -eq 0) {
        [void]$md.AppendLine("🟢 网络面未发现高危暴露或异常外联。")
    } else {
        foreach ($f in $findings) {
            [void]$md.AppendLine("- $(Get-RiskBadge $f.Severity) **[$($f.Category)] $($f.Title)**：$($f.Evidence)")
        }
    }
    [void]$md.AppendLine("")
    [void]$md.AppendLine("_原始脱敏快照：``snapshots/network_${stampSlug}.json``_")
    Write-Utf8NoBomFile -Path $reportPath -Content $md.ToString()

    $status = Get-ModuleStatusFromFindings -Findings @($findings.ToArray())
    $summaryText = "Listen=$($listeningRows.Count) (Exposed=$exposedCount), ExtConns=$externalCount, Hosts=$($hostsEntries.Count), Findings=$($findings.Count)"

    return [PSCustomObject]@{
        Module       = "network"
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
