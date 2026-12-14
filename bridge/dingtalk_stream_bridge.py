#!/usr/bin/env python3
"""可选的钉钉 Stream 模式双向定夺桥（默认关闭，按需单独启动）。

安全红线：
1. 仅使用钉钉官方 Stream WebSocket 长连接主动外连，无需公网 IP / 域名 / 内网穿透；
2. 强制校验发送者白名单（DINGTALK_ALLOWED_STAFF_IDS），非本人消息一律拒绝；
3. 严格限定白名单决策指令（待审 / 加白 / 忽略 / 高危 / 复检 / 帮助），绝不拼接 Shell，绝不开放任意命令执行或远程删改系统文件。
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

BRIDGE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = BRIDGE_DIR.parent
ENV_PATH = PROJECT_ROOT / ".env"
MANAGE_BASELINE_PS1 = PROJECT_ROOT / "scripts" / "Manage-Baseline.ps1"
INVOKE_CHECK_PS1 = PROJECT_ROOT / "scripts" / "Invoke-PcCheck.ps1"

DECISION_ID_RE = re.compile(r"^#?(SEC-\d{8}-\d{2,4})$", re.IGNORECASE)

HELP_TEXT = (
    "【电脑安全总监 · 钉钉白名单定夺指令】\n"
    "- 待审：查看当前待定夺编号清单\n"
    "- 加白 #SEC-YYYYMMDD-01 [备注]：确认可信并合入黄金基线\n"
    "- 忽略 #SEC-YYYYMMDD-01 [天数]：临时忽略（默认 30 天）\n"
    "- 高危 #SEC-YYYYMMDD-01 [备注]：置顶标记高危，待上机处置\n"
    "- 复检：触发一次只读安全漂移体检（不改动系统）\n"
    "- 帮助：显示本菜单"
)


@dataclass(frozen=True)
class ParsedCommand:
    action: str  # help | list | approve | ignore | flag_high | recheck | invalid
    decision_id: str = ""
    extra: str = ""
    ignore_days: int = 30
    error: str = ""


def load_dotenv(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    if not path.exists():
        return data
    for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k:
            data[k] = v
    return data


def sanitize_note(raw: str, max_len: int = 120) -> str:
    # Strip control characters and shell metacharacters defensively
    cleaned = re.sub(r"[\r\n\t`$|;&<>]", " ", raw or "").strip()
    return cleaned[:max_len]


def parse_user_command(text: str) -> ParsedCommand:
    cleaned = (text or "").strip()
    if not cleaned:
        return ParsedCommand(action="help")

    parts = cleaned.split()
    cmd = parts[0].lower()

    if cmd in ("帮助", "help", "?"):
        return ParsedCommand(action="help")

    if cmd in ("待审", "list", "列表"):
        return ParsedCommand(action="list")

    if cmd in ("复检", "recheck", "scan"):
        return ParsedCommand(action="recheck")

    if cmd in ("加白", "approve", "白名单"):
        if len(parts) < 2:
            return ParsedCommand(action="invalid", error="缺少编号，示例：加白 #SEC-20261214-01")
        m = DECISION_ID_RE.match(parts[1])
        if not m:
            return ParsedCommand(action="invalid", error="编号格式非法，仅支持 #SEC-YYYYMMDD-NN")
        note = sanitize_note(" ".join(parts[2:])) if len(parts) > 2 else "Approved via DingTalk Stream"
        return ParsedCommand(action="approve", decision_id=m.group(1).upper(), extra=note)

    if cmd in ("忽略", "ignore"):
        if len(parts) < 2:
            return ParsedCommand(action="invalid", error="缺少编号，示例：忽略 #SEC-20261214-01 30")
        m = DECISION_ID_RE.match(parts[1])
        if not m:
            return ParsedCommand(action="invalid", error="编号格式非法，仅支持 #SEC-YYYYMMDD-NN")
        days = 30
        if len(parts) >= 3 and parts[2].isdigit():
            days = max(1, min(365, int(parts[2])))
        return ParsedCommand(action="ignore", decision_id=m.group(1).upper(), ignore_days=days)

    if cmd in ("高危", "处置", "flag", "flaghigh"):
        if len(parts) < 2:
            return ParsedCommand(action="invalid", error="缺少编号，示例：高危 #SEC-20261214-01")
        m = DECISION_ID_RE.match(parts[1])
        if not m:
            return ParsedCommand(action="invalid", error="编号格式非法，仅支持 #SEC-YYYYMMDD-NN")
        note = sanitize_note(" ".join(parts[2:])) if len(parts) > 2 else "Flagged high via DingTalk Stream"
        return ParsedCommand(action="flag_high", decision_id=m.group(1).upper(), extra=note)

    return ParsedCommand(action="invalid", error="未识别的白名单指令。发送「帮助」查看允许的指令集。")


def is_sender_allowed(sender_id: str, allowed_raw: str) -> bool:
    allowed = {x.strip() for x in (allowed_raw or "").split(",") if x.strip()}
    if not allowed:
        # Fail-closed: if no allowlist configured, reject everyone to prevent unauthorized access
        return False
    return (sender_id or "").strip() in allowed


def run_powershell(args: list[str], timeout: int = 120) -> str:
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", *args],
        cwd=str(PROJECT_ROOT),
        capture_output=True,
        text=True,
        timeout=timeout,
        shell=False,
    )
    out = (proc.stdout or "").strip()
    err = (proc.stderr or "").strip()
    if proc.returncode != 0:
        return f"执行失败 (code={proc.returncode}): {err or out}"
    return out or "执行完成（无输出）。"


def dispatch_command(parsed: ParsedCommand, sender_id: str) -> str:
    if parsed.action == "help":
        return HELP_TEXT
    if parsed.action == "invalid":
        return f"已拒绝：{parsed.error}"

    if parsed.action == "list":
        return run_powershell([str(MANAGE_BASELINE_PS1), "-Action", "ListPending"])

    if parsed.action == "approve":
        return run_powershell([
            str(MANAGE_BASELINE_PS1),
            "-Action", "Approve",
            "-DecisionId", parsed.decision_id,
            "-Note", parsed.extra,
            "-DecidedBy", f"dingtalk:{sender_id}",
        ])

    if parsed.action == "ignore":
        return run_powershell([
            str(MANAGE_BASELINE_PS1),
            "-Action", "Ignore",
            "-DecisionId", parsed.decision_id,
            "-IgnoreDays", str(parsed.ignore_days),
            "-DecidedBy", f"dingtalk:{sender_id}",
        ])

    if parsed.action == "flag_high":
        return run_powershell([
            str(MANAGE_BASELINE_PS1),
            "-Action", "FlagHigh",
            "-DecisionId", parsed.decision_id,
            "-Note", parsed.extra,
            "-DecidedBy", f"dingtalk:{sender_id}",
        ])

    if parsed.action == "recheck":
        return run_powershell([
            str(INVOKE_CHECK_PS1),
            "-Module", "security",
            "-Mode", "diff",
        ], timeout=180)

    return "未支持的动作。"


def main() -> int:
    env_file = load_dotenv(ENV_PATH)

    def get_cfg(k: str) -> str:
        return (os.environ.get(k) or env_file.get(k) or "").strip()

    client_id = get_cfg("DINGTALK_CLIENT_ID")
    client_secret = get_cfg("DINGTALK_CLIENT_SECRET")
    allowed_ids = get_cfg("DINGTALK_ALLOWED_STAFF_IDS")

    if not client_id or not client_secret:
        print("错误：请在 projects/电脑检查/.env 中配置 DINGTALK_CLIENT_ID 与 DINGTALK_CLIENT_SECRET。", file=sys.stderr)
        return 1
    if not allowed_ids:
        print("错误：为安全起见，必须配置 DINGTALK_ALLOWED_STAFF_IDS（仅允许你本人钉钉 StaffId 发送指令）。", file=sys.stderr)
        return 1

    try:
        import dingtalk_stream  # type: ignore
    except ImportError:
        print("未安装官方 SDK：请先执行 `pip install dingtalk-stream`（建议安装在 bridge/.venv 隔离环境内）。", file=sys.stderr)
        return 1

    class SecurityDirectorBotHandler(dingtalk_stream.ChatbotHandler):
        async def process(self, callback: dingtalk_stream.CallbackMessage):
            incoming = dingtalk_stream.ChatbotMessage.from_dict(callback.data)
            sender_id = getattr(incoming, "sender_staff_id", "") or getattr(incoming, "sender_id", "")
            raw_text = incoming.text.content if getattr(incoming, "text", None) else ""

            if not is_sender_allowed(sender_id, allowed_ids):
                self.reply_text("权限不足：仅允许已登记的本机主理人账号发送定夺指令。", incoming)
                return dingtalk_stream.AckMessage.STATUS_OK, "DENIED"

            parsed = parse_user_command(raw_text)
            reply = dispatch_command(parsed, sender_id)
            if len(reply) > 1800:
                reply = reply[:1800] + "\n...（完整详情请查看本机报告）"
            self.reply_text(reply, incoming)
            return dingtalk_stream.AckMessage.STATUS_OK, "OK"

    credential = dingtalk_stream.Credential(client_id, client_secret)
    client = dingtalk_stream.DingTalkStreamClient(credential)
    client.register_callback_handler(dingtalk_stream.chatbot.ChatbotMessage.TOPIC, SecurityDirectorBotHandler())
    print("[PC Check DingTalk Stream Bridge] 正在以白名单受限模式连接钉钉 Stream 长连接...")
    client.start_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
