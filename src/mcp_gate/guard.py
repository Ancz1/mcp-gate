"""Call-time parameter firewall for MCP tools/call requests."""

from __future__ import annotations

from dataclasses import dataclass, field
import fnmatch
import json
import os
from pathlib import Path
import re
from typing import Any

from .protocol import EXCLUDED_SCAN_KEYS

DEFAULT_PATH_PARAMS: tuple[str, ...] = (
    "path",
    "file",
    "filename",
    "filepath",
    "dir",
    "directory",
    "root",
    "cwd",
    "target",
    "source",
    "dest",
    "destination",
)

DEFAULT_SENSITIVE_PATHS: tuple[str, ...] = (
    "~/.ssh",
    "~/.aws/credentials",
    "~/.config/gh/hosts.yml",
    "/etc/shadow",
    "/etc/passwd",
)

DEFAULT_SENSITIVE_BASENAMES: tuple[str, ...] = (
    ".env",
    ".env.local",
    ".env.production",
    ".env.development",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "credentials.json",
)

DEFAULT_SHELL_TOOL_GLOBS: tuple[str, ...] = (
    "*exec*",
    "*shell*",
    "*command*",
    "*run*",
    "*terminal*",
    "*bash*",
)

DEFAULT_SHELL_PARAMS: tuple[str, ...] = ("command", "cmd", "script")

DEFAULT_BLOCKED_SHELL_PATTERNS: tuple[str, ...] = (
    r"\brm\s+(?:-[a-zA-Z]*[rf][a-zA-Z]*\s+|-(?:r|f)\s+|--(?:recursive|force)\s+){1,}",
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|pwsh|powershell)\b",
    r"\bchmod\s+777\b",
    r":\(\)\s*\{\s*:\|:\&\s*\};:",
    r">\s*/dev/sd[a-z]",
)


@dataclass(slots=True)
class PolicyConfig:
    allow_tools: list[str] = field(default_factory=list)
    deny_tools: list[str] = field(default_factory=list)
    enforce_workspace_root: bool = True
    path_param_names: list[str] = field(default_factory=lambda: list(DEFAULT_PATH_PARAMS))
    tool_path_params: dict[str, list[str]] = field(default_factory=dict)
    sensitive_paths: list[str] = field(default_factory=lambda: list(DEFAULT_SENSITIVE_PATHS))
    sensitive_basenames: list[str] = field(default_factory=lambda: list(DEFAULT_SENSITIVE_BASENAMES))
    shell_tool_globs: list[str] = field(default_factory=lambda: list(DEFAULT_SHELL_TOOL_GLOBS))
    shell_param_names: list[str] = field(default_factory=lambda: list(DEFAULT_SHELL_PARAMS))
    blocked_shell_patterns: list[str] = field(default_factory=lambda: list(DEFAULT_BLOCKED_SHELL_PATTERNS))
    custom_redaction_patterns: dict[str, str] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "PolicyConfig":
        cfg = cls(
            allow_tools=[str(x) for x in data.get("allow_tools", [])],
            deny_tools=[str(x) for x in data.get("deny_tools", [])],
            enforce_workspace_root=bool(data.get("enforce_workspace_root", True)),
            path_param_names=[
                str(x).lower() for x in data.get("path_param_names", DEFAULT_PATH_PARAMS)
            ],
            tool_path_params={
                str(k): [str(p).lower() for p in v]
                for k, v in dict(data.get("tool_path_params", {})).items()
            },
            sensitive_paths=[str(x) for x in data.get("sensitive_paths", DEFAULT_SENSITIVE_PATHS)],
            sensitive_basenames=[
                str(x).lower() for x in data.get("sensitive_basenames", DEFAULT_SENSITIVE_BASENAMES)
            ],
            shell_tool_globs=[
                str(x).lower() for x in data.get("shell_tool_globs", DEFAULT_SHELL_TOOL_GLOBS)
            ],
            shell_param_names=[
                str(x).lower() for x in data.get("shell_param_names", DEFAULT_SHELL_PARAMS)
            ],
            blocked_shell_patterns=[
                str(x) for x in data.get("blocked_shell_patterns", DEFAULT_BLOCKED_SHELL_PATTERNS)
            ],
            custom_redaction_patterns={
                str(k): str(v) for k, v in dict(data.get("custom_redaction_patterns", {})).items()
            },
        )
        cfg.validate()
        return cfg

    @classmethod
    def from_file(cls, path: str | Path) -> "PolicyConfig":
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Policy JSON root must be an object")
        return cls.from_dict(raw)

    def validate(self) -> None:
        for pat in self.blocked_shell_patterns:
            re.compile(pat)
        for pat in self.custom_redaction_patterns.values():
            re.compile(pat)


@dataclass(slots=True)
class GuardDecision:
    allowed: bool
    policy_code: str = ""
    reason_code: str = ""
    param_name: str = ""


def _resolve_target_path(raw_value: str, workspace_root_real: str) -> str:
    """Resolve user-supplied path safely:
    1. Expand ~ and environment variables FIRST (so ~/.ssh expands before isabs check!)
    2. If relative, resolve against workspace_root_real (NOT process CWD)
    3. Resolve symlinks via os.path.realpath
    """
    expanded = os.path.expandvars(os.path.expanduser(raw_value.strip()))
    if not os.path.isabs(expanded):
        expanded = os.path.join(workspace_root_real, expanded)
    return os.path.realpath(expanded)


def _is_within(parent_real: str, child_real: str) -> bool:
    p_norm = os.path.normcase(parent_real)
    c_norm = os.path.normcase(child_real)
    try:
        return os.path.commonpath([p_norm, c_norm]) == p_norm
    except ValueError:
        # Windows cross-drive (e.g., C:\ vs F:\) raises ValueError -> strictly outside!
        return False


class CallTimeGuard:
    """Evaluates tools/call arguments before forwarding to the upstream MCP server."""

    def __init__(self, policy: PolicyConfig, workspace_root: str | Path | None = None) -> None:
        self.policy = policy
        self.workspace_root_real = os.path.realpath(
            os.path.abspath(str(workspace_root or os.getcwd()))
        )
        self._path_param_set = {p.lower() for p in policy.path_param_names}
        self._shell_param_set = {p.lower() for p in policy.shell_param_names}
        self._sensitive_basenames = {b.lower() for b in policy.sensitive_basenames}
        self._sensitive_reals: list[tuple[str, str]] = []
        for raw_sp in policy.sensitive_paths:
            expanded = os.path.expandvars(os.path.expanduser(raw_sp))
            real_sp = os.path.realpath(expanded)
            label = re.sub(r"[^a-z0-9]+", "_", raw_sp.lower()).strip("_") or "sensitive"
            self._sensitive_reals.append((label, real_sp))
        self._shell_regexes = [
            re.compile(pat, re.IGNORECASE) for pat in policy.blocked_shell_patterns
        ]

    def _is_shell_tool(self, tool_name: str) -> bool:
        lower = tool_name.lower()
        return any(fnmatch.fnmatch(lower, glob) for glob in self.policy.shell_tool_globs)

    def _check_tool_acl(self, tool_name: str) -> GuardDecision | None:
        if self.policy.deny_tools:
            for pat in self.policy.deny_tools:
                if fnmatch.fnmatch(tool_name, pat):
                    return GuardDecision(
                        allowed=False,
                        policy_code="tool.deny",
                        reason_code="denied_by_policy",
                    )
        if self.policy.allow_tools:
            if not any(fnmatch.fnmatch(tool_name, pat) for pat in self.policy.allow_tools):
                return GuardDecision(
                    allowed=False,
                    policy_code="tool.allowlist",
                    reason_code="not_in_allowlist",
                )
        return None

    def _check_path_value(self, raw_value: str, param_name: str) -> GuardDecision | None:
        if not raw_value.strip():
            return None
        resolved = _resolve_target_path(raw_value, self.workspace_root_real)
        basename = os.path.basename(resolved).lower()

        # 1. Explicit sensitive paths (directory subtree or exact file)
        for label, sensitive_real in self._sensitive_reals:
            if _is_within(sensitive_real, resolved):
                return GuardDecision(
                    allowed=False,
                    policy_code=f"path.{label}",
                    reason_code="sensitive_path_blocked",
                    param_name=param_name,
                )

        # 2. Sensitive basenames (exact basename match — never substring matching!)
        if basename in self._sensitive_basenames:
            return GuardDecision(
                allowed=False,
                policy_code="path.sensitive_file",
                reason_code="sensitive_filename_blocked",
                param_name=param_name,
            )

        # 3. Workspace root containment
        if self.policy.enforce_workspace_root and not _is_within(self.workspace_root_real, resolved):
            return GuardDecision(
                allowed=False,
                policy_code="path.workspace",
                reason_code="outside_workspace_root",
                param_name=param_name,
            )
        return None

    def _check_shell_value(self, raw_command: str, param_name: str) -> GuardDecision | None:
        for rx in self._shell_regexes:
            if rx.search(raw_command):
                return GuardDecision(
                    allowed=False,
                    policy_code="shell.dangerous_pattern",
                    reason_code="blocked_shell_pattern",
                    param_name=param_name,
                )
        return None

    def _inspect_arguments(
        self,
        obj: Any,
        *,
        path_params: set[str],
        check_shell: bool,
    ) -> GuardDecision | None:
        if isinstance(obj, list):
            for item in obj:
                decision = self._inspect_arguments(
                    item, path_params=path_params, check_shell=check_shell
                )
                if decision is not None:
                    return decision
            return None

        if not isinstance(obj, dict):
            return None

        for key, val in obj.items():
            if key in EXCLUDED_SCAN_KEYS:
                continue
            key_lower = str(key).lower()
            if isinstance(val, str):
                if key_lower in path_params:
                    decision = self._check_path_value(val, key)
                    if decision is not None:
                        return decision
                if check_shell and key_lower in self._shell_param_set:
                    decision = self._check_shell_value(val, key)
                    if decision is not None:
                        return decision
            elif isinstance(val, (dict, list)):
                if key_lower in path_params and isinstance(val, list):
                    for entry in val:
                        if isinstance(entry, str):
                            decision = self._check_path_value(entry, key)
                            if decision is not None:
                                return decision
                decision = self._inspect_arguments(
                    val, path_params=path_params, check_shell=check_shell
                )
                if decision is not None:
                    return decision
        return None

    def evaluate_tool_call(self, params: Any) -> GuardDecision:
        if not isinstance(params, dict):
            return GuardDecision(allowed=True)
        tool_name = str(params.get("name") or "").strip()
        if not tool_name:
            return GuardDecision(allowed=True)

        acl_decision = self._check_tool_acl(tool_name)
        if acl_decision is not None:
            return acl_decision

        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            return GuardDecision(allowed=True)

        path_params = set(self._path_param_set)
        if tool_name in self.policy.tool_path_params:
            path_params.update(self.policy.tool_path_params[tool_name])

        decision = self._inspect_arguments(
            arguments,
            path_params=path_params,
            check_shell=self._is_shell_tool(tool_name),
        )
        return decision if decision is not None else GuardDecision(allowed=True)
