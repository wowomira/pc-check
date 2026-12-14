# 电脑检查（PC Check）

面向 Windows 11 的**全维度只读体检 + 零信任基线漂移 + AI 安全总监研判闭环**项目。核心采集层零第三方依赖、零后台常驻进程、不创建 `.venv`，使用系统原生 Windows PowerShell 5.1+ 直连 CIM / WMI / Defender / 网络与事件日志，专治**无第三方杀软 + Defender 开启大量排除区**场景下的盲区防御与噪音治理。

> **核心铁律**：严格只读、首次零信任、先由 AI 安全总监核验真伪（滤掉开发/安全工具误报）再推钉钉编号决策卡、所有系统写操作均需人工批准。

---

## 快速运行

在项目根目录（`projects/电脑检查/`）下运行：

```powershell
# 1. 首次零信任全量摸底（强烈建议以管理员终端运行一次，拉全 Defender 排除项与安全日志）
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Invoke-PcCheck.ps1 -Module all -Mode zero-trust

# 2. 审查确认安全后，封存本机第一版黄金基线（baselines/golden-baseline.json，不入 Git）
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Manage-Baseline.ps1 -Action Seal

# 3. 常态化低噪增量体检（只报相对黄金基线的漂移与硬红灯）
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Invoke-PcCheck.ps1 -Module security -Mode diff

# 4. 无人值守模式：体检 + AI 安全总监初审门禁（含 6 条确定性防幻觉校验护栏）+ 确认真有事才推钉钉
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Invoke-PcCheck.ps1 -Module security -Mode diff -RunTriage -NotifyOnAlert

# 5. 跨时间快照变化对比（memory / disk / network / all，区分事实、规则判断与证据不足）
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Compare-Snapshot.ps1 -Module all

# 6. 运行零隐私依赖的离线回归测试套件（验证脱敏、标签、基线、对比、AI 护栏与 PS5.1 编码）
powershell -NoProfile -ExecutionPolicy Bypass -File .\tests\Run-OfflineTests.ps1
```

### 支持模块与参数

| 参数 | 可选值 / 说明 | 默认值 |
| :--- | :--- | :--- |
| `-Module` | `all`（一键六模块全检）\| `security` \| `startup` \| `network` \| `memory` \| `disk` \| `hardware` | `all` |
| `-Mode` | `diff`（常态化基线漂移）\| `zero-trust`（首次/强制零信任全量摸底） | `diff` |
| `-ConfigPath` | 仅单模块运行时有效，自定义 JSON 配置文件路径 | `config/<module>-check.json` |
| `-RunTriage` | 采集完成后若存在 `NeedsAiTriage` 候选，自动执行无人值守初审门禁 | `$false` |
| `-NotifyOnAlert` | 搭配 `-RunTriage`，仅当 AI 安全总监确认存在需定夺风险时才调用 `workspace/tools/notify.py` 推钉钉 | `$false` |
| `-Quiet` | 静默终端摘要 | `$false` |

---

## 六大体检模块

| 模块 | 覆盖范围 |
| :--- | :--- |
| `security` | Defender 实时防护/防篡改/病毒库、全部路径/扩展名/进程排除项（含组策略与过宽检测）、Event 5007/1116/7045、**排除区活体进程与近 7 天增量无签名可执行文件侧查（带 `dev/game/ai-models/sec-lab` 标签）**、系统进程伪装、临时目录执行、LOLBins、补丁老化与防火墙/UAC/RDP |
| `startup` | 注册表 `Run/RunOnce`、启动文件夹、非微软活跃计划任务、非微软自启/运行服务、高隐蔽持久化（**WMI 永久订阅 / IFEO Debugger 劫持 / Winlogon Shell & Userinit / PowerShell Profile**） |
| `network` | 对外监听高危端口暴露面、无签名进程监听、活跃外网连接与脚本/无签名进程外联溯源、`hosts` / 代理 / DNS 与用户目录入站防火墙放行规则 |
| `memory` | 物理已用、专用工作集、私有提交膨胀、内存压缩、内核 NonPaged/Paged Pool、WebView2 宿主归属与 `svchost` 服务反查 |
| `disk` | 各分区空间水位 + 继承 `legacy/c-drive-cleanup/` 经验的配置化热点目录逻辑大小扫描（标明 `FULL`/`PARTIAL` 与不可手删红线） |
| `hardware` | 物理磁盘/NVMe 健康度与 SMART 磨损/温度、笔记本电池健康、CPU/GPU 驱动、开机连续时长、近 30 天蓝屏/异常断电/磁盘 I/O 报错 |

---

## 目录结构

```text
projects/电脑检查/
├── README.md                         # 本文件
├── AGENTS.md                         # 本项目专属只读与安全红线
├── .gitignore                        # 忽略 snapshots/、baselines/、state/、.env、legacy/
├── .env.example                      # 私有密钥模板（AI 初审 API + 可选钉钉 Stream 凭据）
├── config/                           # 全模块配置与阈值（零硬编码）
│   ├── security-check.json           # 排除区用途标签、危险排除模式、LOLBins、可选便携工具位
│   ├── startup-check.json
│   ├── network-check.json
│   ├── memory-check.json
│   ├── disk-check.json
│   ├── hardware-check.json
│   ├── triage.json                   # AI 安全总监初审门禁策略
│   └── schedule.json                 # 计划任务频率配置
├── scripts/
│   ├── Invoke-PcCheck.ps1            # 统一模块化调度入口（含 all 总览与异常聚合）
│   ├── Compare-Snapshot.ps1          # 跨时间快照变化对比引擎（事实/规则判断/证据不足四层报告）
│   ├── Manage-Baseline.ps1           # 黄金基线封存与编号决策闭环（Seal/Approve/Ignore/FlagHigh）
│   ├── Manage-ScheduledCheck.ps1     # 可选：高权限 Windows 计划任务注册/查询/卸载
│   ├── lib/
│   │   ├── Common.ps1                # 公共工具：权限探测、签名缓存、SHA256、脱敏引擎
│   │   ├── ProcessTree.ps1           # 进程父子溯源、WebView2/svchost 反查
│   │   ├── Baseline.ps1              # 黄金基线比对与待定夺队列引擎
│   │   └── TriageVerifier.ps1        # AI 研判确定性防幻觉校验器（防编造/防降级P0/防越权写命令）
│   └── modules/                      # 6 大只读体检模块 Check-*.ps1
├── triage/
│   └── Invoke-AiTriage.ps1           # 无人值守 AI 安全总监初审门禁（先核验、真有事再推钉钉）
├── bridge/                           # 可选独立组件：钉钉 Stream 双向定夺桥（零公网IP）
│   ├── dingtalk_stream_bridge.py
│   └── README.md
├── tests/
│   └── Run-OfflineTests.ps1          # 零隐私依赖的离线回归测试套件（6 组确定性断言）
├── baselines/                        # 本机黄金基线（.gitignore 忽略）
├── state/                            # 待定夺队列 pending-decisions.json（.gitignore 忽略）
├── snapshots/                        # 脱敏 JSON 快照与 anomalies_*.json（.gitignore 忽略）
├── reports/                          # 可读 Markdown 体检报告归档
└── legacy/c-drive-cleanup/           # 收编的历史 C 盘扫描参考资料（.gitignore 忽略）
```

---

## 编号定夺与可选钉钉双向闭环

1. **方式一（零常驻默认推荐）**：AI 安全总监确认存在真实风险后，通过 `workspace/tools/notify.py` 推带编号（如 `[#SEC-20261214-01]`）的钉钉决策卡；回到电脑直接对 IDE 里的「电脑安全总监」Skill 说「加白/忽略/处置 `#SEC-...`」，或执行：
   ```powershell
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Manage-Baseline.ps1 -Action ListPending
   powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\Manage-Baseline.ps1 -Action Approve -DecisionId SEC-20261214-01 -Note "自用开发工具"
   ```
2. **方式二（可选钉钉 Stream 双向回复）**：若希望在手机钉钉里直接回复编号定夺，按 [bridge/README.md](bridge/README.md) 启用独立 Stream 桥（仅放行白名单发送者与 6 条受限指令，绝不开放远程系统写操作）。
