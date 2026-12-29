"""Agent 生命周期 Hooks 配置静态审查：审计 PreToolUse/PostToolUse/Stop 规则。

专治调研中反复出现的真实痛点：hooks 在生命周期边界执行 shell 命令，若缺少
退出码约束或配置了危险命令，会静默放行危险操作；规则失效时无人察觉。
每条结论带 `config:line` 与规则 ID，可自行复核，不靠信任。

零第三方依赖；text/json 双出口共用同一份 Report，保证同一输入同一结论。
"""
from __future__ import annotations

from dataclasses import dataclass, field

RULES = {
    "HK001": ("critical", "a hook command invokes a destructive shell operation"),
    "HK002": ("high", "a hook lacks an exit-code constraint, so failures fail open"),
    "HK003": ("high", "a hook command reaches network or credential-sensitive paths"),
    "HK004": ("medium", "a hook rule is silently disabled or shadowed by a later rule"),
    "HK005": ("medium", "a hook has an over-broad permission scope"),
    "HK006": ("low", "a hook entry carries no event name or matcher"),
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

DESTRUCTIVE = ("rm -rf", "rm -r", "del /", "format ", "mkfs", "shutdown", "reboot",
               "git push --force", "git reset --hard", "curl | sh", "wget | sh")
NETWORK_CRED = ("curl ", "wget ", "fetch(", "http://", "https://", "token",
                "api_key", "secret", ".env", "credentials")


@dataclass
class Finding:
    rule: str
    severity: str
    where: str
    message: str
    evidence: str


@dataclass
class Report:
    scanned: int = 0
    hooks: int = 0
    events: dict = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def add(self, rule, where, evidence):
        sev, msg = RULES[rule]
        self.findings.append(Finding(rule, sev, where, msg, evidence))


def _text(value) -> str:
    if isinstance(value, str):
        return value
    return ""


def analyze(data: dict) -> Report:
    """分析 hooks 配置。

    `data` 期望形如 `{"hooks": [{"event", "matcher", "command", "line",
    "enabled", "permission"}], "shadowed": [indices]}`。
    缺失字段按安全默认处理，并在 notes 可见，不静默跳过。
    """
    r = Report()
    if not isinstance(data, dict):
        r.notes.append("input is not a JSON object; skipped")
        return r
    hooks = data.get("hooks")
    if not isinstance(hooks, list):
        r.notes.append("no 'hooks' array found; nothing to audit")
        return r

    shadowed = data.get("shadowed") or []
    r.scanned = len(hooks)
    for i, hook in enumerate(hooks):
        if not isinstance(hook, dict):
            r.notes.append(f"hooks[{i}] is not an object; skipped and counted")
            continue
        event = hook.get("event") or "unknown-event"
        cmd = _text(hook.get("command"))
        line = hook.get("line", i + 1)
        where = f"hooks[{i}] line={line}"
        enabled = hook.get("enabled", True)
        r.hooks += 1
        r.events[event] = r.events.get(event, 0) + 1

        # 注意：event 已被兜底成 "unknown-event"，判别原始字段是否缺失，
        # 否则 HK006 永远不可能触发（死规则）。
        if not hook.get("matcher") and not hook.get("event"):
            r.add("HK006", where, f"hook at {where} has no event name or matcher")

        if not enabled:
            r.add("HK004", where, f"hook at {where} is disabled, its rule silently void")

        if i in shadowed:
            r.add("HK004", where, f"hook at {where} is shadowed by a later matching rule")

        low = cmd.lower()
        for kw in DESTRUCTIVE:
            if kw in low:
                r.add("HK001", where, f"hook at {where} invokes destructive command '{kw}'")
                break

        for kw in NETWORK_CRED:
            if kw in low:
                r.add("HK003", where, f"hook at {where} reaches network/credential path '{kw}'")
                break

        if hook.get("exit_code") is None and hook.get("exitCode") is None:
            r.add("HK002", where, f"hook at {where} lacks exit-code constraint, failures fail open")

        scope = _text(hook.get("permission"))
        if scope in ("all", "root", "admin", "full_access"):
            r.add("HK005", where, f"hook at {where} has over-broad permission scope '{scope}'")

    if not r.findings:
        r.notes.append(f"{r.hooks} hooks audited, no lifecycle hook misconfiguration above threshold")
    return r


def gate_reached(findings, fail_on) -> bool:
    """门禁判定：text/json 两处调用都必须给出同一结论。

    findings 可以是 Finding 对象或 dict，两种形状走同一套严重度比较，
    避免「同一命令一个退出码一个裸栈」。
    """
    if fail_on in ("none", "", None):
        return False

    def _severity(f) -> str:
        if isinstance(f, dict):
            return f.get("severity", "")
        return getattr(f, "severity", "")

    return any(SEVERITY_ORDER.get(_severity(f), 9) <= SEVERITY_ORDER[fail_on] for f in findings)
