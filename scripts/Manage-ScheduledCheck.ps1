#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet("Status", "Register", "Unregister")]
    [string]$Action,

    [ValidateSet("Both", "Daily", "Weekly")]
    [string]$Scope = "Both"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$libDir = Join-Path $PSScriptRoot "lib"
. (Join-Path $libDir "Common.ps1")

$projectRoot = Get-ProjectRoot -StartPath $PSScriptRoot
$schedCfg = Read-JsonConfig -Path (Join-Path (Join-Path $projectRoot "config") "schedule.json")
$runnerPath = Join-Path (Join-Path $projectRoot "scripts") "Invoke-PcCheck.ps1"

$selected = @()
if ($Scope -in @("Both", "Daily")) { $selected += [PSCustomObject]@{ Kind = "Daily"; Spec = $schedCfg.dailySecurityTask } }
if ($Scope -in @("Both", "Weekly")) { $selected += [PSCustomObject]@{ Kind = "Weekly"; Spec = $schedCfg.weeklyFullTask } }

switch ($Action) {
    "Status" {
        foreach ($entry in $selected) {
            $tName = [string]$entry.Spec.taskName
            $t = Get-ScheduledTask -TaskName $tName -ErrorAction SilentlyContinue
            if ($null -eq $t) {
                Write-Output ("[{0}] 未注册" -f $tName)
            } else {
                $info = Get-ScheduledTaskInfo -TaskName $tName -ErrorAction SilentlyContinue
                Write-Output ("[{0}] State={1} | LastRun={2} | LastResult={3} | NextRun={4}" -f $tName, $t.State, $info.LastRunTime, $info.LastTaskResult, $info.NextRunTime)
            }
        }
    }

    "Register" {
        if (-not (Test-IsAdministrator)) {
            throw "注册高权限定时体检任务需要管理员权限；请右键以管理员身份打开 PowerShell 后执行。"
        }
        foreach ($entry in $selected) {
            $sp = $entry.Spec
            $argList = @(
                "-NoProfile",
                "-WindowStyle", "Hidden",
                "-ExecutionPolicy", "Bypass",
                "-File", "`"$runnerPath`"",
                "-Module", $sp.module,
                "-Mode", $sp.mode,
                "-Quiet"
            )
            if ($sp.runTriage) { $argList += "-RunTriage" }
            if ($sp.notifyOnAlert) { $argList += "-NotifyOnAlert" }

            $act = New-ScheduledTaskAction -Execute "powershell.exe" -Argument ($argList -join " ") -WorkingDirectory $projectRoot
            $trig = if ($entry.Kind -eq "Daily") {
                New-ScheduledTaskTrigger -Daily -At ([string]$sp.time)
            } else {
                New-ScheduledTaskTrigger -Weekly -DaysOfWeek ([string]$sp.dayOfWeek) -At ([string]$sp.time)
            }
            $principal = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Highest
            $settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable

            Register-ScheduledTask -TaskName ([string]$sp.taskName) -Action $act -Trigger $trig -Principal $principal -Settings $settings -Description ([string]$sp.description) -Force | Out-Null
            Write-Output ("已注册高权限只读体检任务：{0}（{1}）" -f $sp.taskName, $sp.description)
        }
    }

    "Unregister" {
        foreach ($entry in $selected) {
            $tName = [string]$entry.Spec.taskName
            $t = Get-ScheduledTask -TaskName $tName -ErrorAction SilentlyContinue
            if ($null -ne $t) {
                Unregister-ScheduledTask -TaskName $tName -Confirm:$false
                Write-Output ("已卸载计划任务：{0}" -f $tName)
            } else {
                Write-Output ("任务不存在（跳过）：{0}" -f $tName)
            }
        }
    }
}
