# `projects/电脑检查` 专属规矩（AGENTS）

本文件仅适用于 `projects/电脑检查/` 内的前台对话与开发维护，遵循上级工作区 [AGENTS.md](../../AGENTS.md) 边界。

## 1. 纯只读红线（不可越权）
- 本项目所有体检采集脚本（`scripts/Invoke-PcCheck.ps1`、`scripts/modules/Check-*.ps1`）默认**严格只读**。
- **严禁**在采集脚本、AI 初审门禁或钉钉 Stream 桥中调用 `Stop-Process`、`taskkill`、`Stop-Service`、修改注册表开机项、删文件、改 Defender 排除项或改防火墙规则。
- 所有系统写操作只能以精确命令清单写入报告；只有老板明确点名批准后，才可单独执行对应操作。
- 仅 `scripts/Manage-Baseline.ps1` 允许在老板确认后更新本机 `baselines/golden-baseline.json` 与 `state/pending-decisions.json`。

## 2. 首次零信任与「先研判再推送」铁律
- 本机尚未封存 `baselines/golden-baseline.json` 前，首次体检必须以 `-Mode zero-trust` 执行全量摸底，**禁止**未经审查就把机器上已有的排除项、自启项或无签名进程直接默认加白。
- **严禁**跳过 AI 安全总监研判直接把原始 PowerShell 告警刷屏推到钉钉；无人值守模式未配置模型 API 时，仅落盘至 `state/pending-triage.json`，只允许 P0 硬红灯（如 Defender 关闭、过宽全盘排除、伪装系统进程、WMI/IFEO 劫持）走兜底告警。

## 3. 配置驱动、脱敏与密钥零入库
- 阈值、排除区用途标签、高危端口、热点目录、LOLBins 模式与脱敏正则全部收口在 `config/*.json`，禁止在 `.ps1` 中硬编码绝对路径或用户名。
- 任何需要输出到 `snapshots/`、`reports/` 或钉钉的命令行与本地路径，必须经过 `Common.ps1` 的 `Protect-CommandLine` 与 `Protect-LocalPath` 处理。
- `snapshots/`、`reports/*.md`、`baselines/`、`state/`、`.env`、`bridge/.venv/` 与 `legacy/c-drive-cleanup/` 均已列入 `.gitignore`，严禁强行提交进 Git。

## 4. PowerShell 5.1 编码与兼容约定
- 核心采集层须 100% 兼容 Windows 自带的 **Windows PowerShell 5.1**（不依赖 PowerShell 7 或第三方模块）。
- 所有 `.ps1` 文件必须以 **UTF-8 with BOM** 保存，避免 PowerShell 5.1 将中文源码误按 GBK 解析。
- 输出的 `.json`、`.md` 与可选 `.py` 文件统一以 **UTF-8 without BOM** 写入。
- 系统性能数据必须使用语言无关的 CIM 类，禁止依赖英文写死的 `Get-Counter` 路径。

## 5. 可选组件与工程隔离
- `bridge/dingtalk_stream_bridge.py` 为独立可选双向回复桥（默认关闭），必须维持 **Fail-Closed 发送者白名单** 与 **严格白名单决策指令**，严禁 `shell=True` 或任意命令透传。
- 本项目维护独立 `.git` 仓库，禁止在上级根目录初始化 Git；高权限计划任务须经老板同意后通过 `Manage-ScheduledCheck.ps1` 显式注册。
