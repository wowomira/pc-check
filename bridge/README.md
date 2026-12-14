# 钉钉 Stream 双向回复桥（可选组件）

本目录是**独立可选**的交互扩展：在不影响 `projects/电脑检查/` 核心 PowerShell 零依赖、零常驻定位的前提下，为「手机钉钉直接回复编号定夺」提供**零公网 IP、零内网穿透**的官方 Stream 模式双向桥接。

## 安全红线（硬隔离）

1. **Fail-Closed 发送者白名单**：必须在 `projects/电脑检查/.env` 配置 `DINGTALK_ALLOWED_STAFF_IDS`（仅你本人钉钉 StaffId），未配置则拒绝启动，陌生人一律拦截。
2. **仅允许 6 条只读/基线白名单指令**：
   - `待审`：列出当前未结案编号清单
   - `加白 #SEC-YYYYMMDD-01 [备注]`：写入本机黄金基线白名单
   - `忽略 #SEC-YYYYMMDD-01 [天数]`：临时忽略（默认 30 天）
   - `高危 #SEC-YYYYMMDD-01 [备注]`：置顶标记为待上机处置
   - `复检`：触发一次只读 `security -Mode diff` 扫描
   - `帮助`：返回指令说明
3. **零 RCE / 零远程系统写操作**：不使用 `shell=True`，严格正则校验编号格式，绝不允许远程杀进程、删文件或改注册表。

## 启用步骤（需要时再配）

1. 打开 [钉钉开发者后台](https://open-dingtalk.dingtalk.com/)，在个人创建的团队内新建一个 **企业内部应用**（无需企业认证），开启机器人能力。
2. 在「消息接收模式」选择 **Stream 模式** 并发布应用，获取 `Client ID (AppKey)` 与 `Client Secret (AppSecret)`。
3. 复制 `projects/电脑检查/.env.example` 为 `projects/电脑检查/.env`，填入：
   - `DINGTALK_CLIENT_ID`
   - `DINGTALK_CLIENT_SECRET`
   - `DINGTALK_ALLOWED_STAFF_IDS`
4. 在 `bridge/` 内单独建立隔离环境安装官方 SDK 并启动：

```powershell
cd projects\电脑检查\bridge
python -m venv .venv
.\.venv\Scripts\pip install dingtalk-stream
.\.venv\Scripts\python dingtalk_stream_bridge.py
```
