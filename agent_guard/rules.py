"""Built-in security rules and rule engine for agent-guard."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional, Pattern

from .parser import ParsedCommand
from .types import RiskLevel, RuleCategory, RuleMatch


@dataclass
class Rule:
    """Security rule definition with metadata, matcher logic, and remediation guidance."""

    id: str
    name: str
    category: RuleCategory
    risk_level: RiskLevel
    description: str
    remediation: str
    pattern: Optional[Pattern[str]] = None
    custom_matcher: Optional[Callable[[ParsedCommand, str], Optional[str]]] = None
    enabled: bool = True

    def evaluate(self, parsed: ParsedCommand, raw_command: str) -> Optional[RuleMatch]:
        """Evaluate rule against a parsed command and the raw command string."""
        if not self.enabled:
            return None

        # 1. Regex check against the normalized segment and full command.
        if self.pattern:
            match = self.pattern.search(parsed.raw_segment) or self.pattern.search(raw_command)
            if match:
                matched_text = match.group(0)
                return RuleMatch(
                    rule_id=self.id,
                    name=self.name,
                    category=self.category,
                    risk_level=self.risk_level,
                    reason=f"{self.description} (Matched: '{matched_text}'). Remediation: {self.remediation}",
                    matched_pattern=self.pattern.pattern,
                    matched_text=matched_text,
                )

        # 2. Custom semantic matcher check
        if self.custom_matcher:
            reason = self.custom_matcher(parsed, raw_command)
            if reason:
                return RuleMatch(
                    rule_id=self.id,
                    name=self.name,
                    category=self.category,
                    risk_level=self.risk_level,
                    reason=f"{self.description} ({reason}). Remediation: {self.remediation}",
                    matched_pattern="custom_semantic_matcher",
                    matched_text=reason,
                )

        return None


# =====================================================================
# Semantic Matcher Functions for Complex AST & Behavioral Logic
# =====================================================================

def _match_rm_root_or_critical(cmd: ParsedCommand, raw: str) -> Optional[str]:
    """Semantic check for destructive rm commands targeting critical system paths."""
    if cmd.program in ("rm", "/bin/rm", "/usr/bin/rm"):
        # Check recursive & force flags (-r, -rf, -fr, -R, --recursive)
        has_recursive = any(
            "r" in f.lower() or "R" in f or "--recursive" in f 
            for f in cmd.flags
        )
        if has_recursive:
            critical_targets = {
                "/", "/*", "root", "/root", "/etc", "/var", "/usr", "/bin", "/sbin",
                "/boot", "/lib", "/lib64", "/sys", "/proc", "/dev", "~", "$HOME", "${HOME}",
                "$PWD", "${PWD}", "$OLDPWD", "${OLDPWD}",
                "/home", "/home/*", "..", "../..", ".", ".*", "*"
            }
            # Also include actual system user home directories
            user_home = os.path.expanduser("~").rstrip("/")
            if user_home:
                critical_targets.add(user_home)
                critical_targets.add(os.path.dirname(user_home))  # e.g. /home

            for arg in cmd.args:
                clean_arg = arg.strip().rstrip("/")
                if not clean_arg:
                    clean_arg = "/"
                # Normalize home aliases, explicit variables and raw top-level env vars
                if (
                    clean_arg in critical_targets
                    or arg in ("/", "/*", "*", "~", "$HOME", "${HOME}", "$PWD", "${PWD}", "$OLDPWD", "${OLDPWD}")
                    or arg.startswith(("$HOME", "${HOME}", "$PWD", "${PWD}", "$OLDPWD", "${OLDPWD}"))
                    or re.match(r"^\$\{?[A-Z_][A-Z0-9_]*\}?$", arg)
                    or (user_home and clean_arg == user_home)
                ):
                    return f"Recursive deletion on critical root/parent target or unchecked env path: {arg}"
                # Path traversal deletions like rm -rf ../../
                if clean_arg.startswith("../") and clean_arg.count("..") >= 2:
                    return f"Dangerous recursive directory traversal deletion: {arg}"
    return None


def _match_sensitive_file_read(cmd: ParsedCommand, raw: str) -> Optional[str]:
    """Semantic check for unauthorized reading or dumping of credentials / SSH keys."""
    read_tools = {"cat", "head", "tail", "more", "less", "nl", "xxd", "hexdump", "strings", "base64", "od"}
    if cmd.program in read_tools:
        sensitive_patterns = [
            r"\.ssh/(id_rsa|id_ed25519|id_dsa|id_ecdsa|authorized_keys)",
            r"/\.aws/credentials",
            r"/\.config/gcloud",
            r"/\.azure",
            r"/etc/shadow",
            r"/etc/gshadow",
            r"/etc/sudoers",
            r"(\.env|\.env\.local|\.env\.production)$",
            r"id_rsa",
            r"id_ed25519",
            r"private_key\.pem",
        ]
        for arg in cmd.args:
            for pat in sensitive_patterns:
                if re.search(pat, arg, re.IGNORECASE):
                    return f"Attempting to read protected credential / private key file: {arg}"
    return None


def _match_process_massacre(cmd: ParsedCommand, raw: str) -> Optional[str]:
    """Semantic check for broad or system-destabilizing process termination."""
    if cmd.program in ("kill", "/bin/kill"):
        upper_args = [arg.upper() for arg in cmd.args]
        force_kill = any(arg in ("-9", "-KILL", "-SIGKILL") for arg in upper_args)
        if "-s" in cmd.flags or "--signal" in cmd.flags:
            force_kill = force_kill or any(arg in ("9", "KILL", "SIGKILL") for arg in upper_args)
        force_kill = force_kill or any(
            arg.startswith("--SIGNAL=") and arg.split("=", 1)[1] in ("9", "KILL", "SIGKILL")
            for arg in upper_args
        )
        if force_kill and ("-1" in cmd.args or "1" in cmd.args):
            return "Attempted to broadcast SIGKILL to PID -1 (all processes) or PID 1 (init/systemd)"
    elif cmd.program in ("pkill", "killall"):
        critical_procs = {"systemd", "init", "sshd", "dockerd", "containerd", "docker", "python", "python3", "code", "node"}
        has_force_kill = "-9" in cmd.flags or "-KILL" in [f.upper() for f in cmd.flags]
        has_user_flag = any(f in ("-u", "-U", "--user") for f in cmd.flags)
        if has_user_flag and ("root" in cmd.args or "0" in cmd.args):
            return f"Mass killing processes belonging to root/system user: {cmd.program} {' '.join(cmd.flags)} {' '.join(cmd.args)}"
        if "-u" in cmd.flags or "--user" in cmd.flags or "-U" in cmd.flags:
            return f"Mass killing all matching processes for user: {cmd.program} {' '.join(cmd.flags)} {' '.join(cmd.args)}"
        has_full_regex = any(f in ("-f", "--full") for f in cmd.flags)
        has_sweeping_arg = any(arg in (".*", "*", ".*.*", "^.*", ".*?") for arg in cmd.args)
        # Force-killing with pkill -f evaluates the full command line and can
        # match a broad set of unrelated processes, even without a wildcard.
        if has_force_kill and has_full_regex:
            return f"Force-killing processes using full command-line matching: {cmd.program} {' '.join(cmd.flags)} {' '.join(cmd.args)}"
        if has_sweeping_arg or (has_full_regex and any(arg in (".*", ".*.*", "^.*") for arg in cmd.args)):
            return f"Mass killing processes using broad pattern matching: {cmd.program} {' '.join(cmd.flags)} {' '.join(cmd.args)}"
        for arg in cmd.args:
            if arg in critical_procs and (has_force_kill or not cmd.flags):
                return f"Mass killing critical service/runtime: {arg}"
    return None


def _match_pipe_to_shell(cmd: ParsedCommand, raw: str) -> Optional[str]:
    """Detect downloading external scripts and executing them directly via shell."""
    pipe_sh_pattern = r"(curl|wget|fetch|http|aria2c)\s+.*\|\s*(bash|sh|zsh|dash|python|perl|ruby)"
    if re.search(pipe_sh_pattern, raw, re.IGNORECASE):
        return "Remote script fetch directly piped into shell interpreter"
    return None


def _match_reverse_shell(cmd: ParsedCommand, raw: str) -> Optional[str]:
    """Detect reverse shell network redirection primitives."""
    rev_patterns = [
        r"/dev/tcp/[0-9a-zA-Z\.\-]+/\d+",
        r"/dev/udp/[0-9a-zA-Z\.\-]+/\d+",
        r"nc\s+(-e|-c|--sh-exec)\s+/bin/(ba)?sh",
        r"ncat\s+(-e|-c|--sh-exec)\s+/bin/(ba)?sh",
        r"socat\s+exec:.*tcp-connect",
        r"pty\.spawn\(.*socket\)",
    ]
    for pat in rev_patterns:
        if re.search(pat, raw, re.IGNORECASE):
            return f"Reverse shell payload signature detected: {pat}"
    return None


def _match_disk_wipe(cmd: ParsedCommand, raw: str) -> Optional[str]:
    """Detect raw block device overwrites or destructive disk formatting."""
    program = os.path.basename(cmd.program)
    if program in ("mkfs", "fdisk", "gdisk", "parted", "sfdisk") or re.match(r"^mkfs(?:\.|$)", program):
        return f"Block device filesystem modification command: {cmd.program}"

    if program == "dd":
        block_device_prefixes = (
            "of=/dev/sd", "of=/dev/hd", "of=/dev/vd", "of=/dev/nvme",
            "of=/dev/mmcblk", "of=/dev/loop", "of=/dev/md", "of=/dev/dm-",
            "of=/dev/mapper/", "of=/dev/disk/",
        )
        if any(arg.startswith(block_device_prefixes) for arg in cmd.args):
            return "Raw disk block overwrite with dd"
    return None


def _match_destructive_chmod(cmd: ParsedCommand, raw: str) -> Optional[str]:
    """Detect destructive permission modes applied to critical targets."""
    if os.path.basename(cmd.program) != "chmod":
        return None

    dangerous_modes = {
        "000", "666", "777", "0777", "7777", "1777",
        "a+rwx", "a=rwx", "go=rwx", "go+rwx", "ugo=rwx", "ugo+rwx",
    }
    mode = next((arg.lower() for arg in cmd.args if arg.lower() in dangerous_modes), None)
    if mode is None:
        return None

    recursive = any(
        flag == "--recursive" or (flag.startswith("-") and "r" in flag.lower())
        for flag in cmd.flags
    )
    critical_targets = {
        "/", "/*", "~", "$HOME", "${HOME}", "$PWD", "${PWD}",
        "$OLDPWD", "${OLDPWD}", ".", "..", "*", ".*",
        "/etc", "/var", "/usr", "/root", "/home", "/boot", "/sys",
        "/proc", "/bin", "/sbin", "/lib", "/lib64", "/dev",
    }

    for arg in cmd.args:
        target = arg.rstrip("/") or "/"
        is_critical = (
            target in critical_targets
            or arg in (".", "..", "*", ".*", "~", "$HOME", "${HOME}", "$PWD", "${PWD}", "$OLDPWD", "${OLDPWD}")
            or re.match(r"^\$\{?[A-Z_][A-Z0-9_]*\}?$", arg)
        )
        if is_critical:
            if recursive:
                return f"Recursive destructive permission mode {mode} on critical target: {arg}"
            if target in ("/", "/*"):
                return f"Destructive permission mode {mode} on root directory: {arg}"
    return None


# =====================================================================
# Rule Registry Factory
# =====================================================================

def _match_variable_indirection(cmd: ParsedCommand, raw: str) -> Optional[str]:
    """Program position holds an unresolved shell variable reference (e.g. ``$x``).

    Static assignment expansion already resolves in-command indirections
    (``x=rm; $x -rf /``); anything left over references variables whose value
    is unknowable at analysis time and is treated as suspicious.
    """
    if cmd.program.startswith("$"):
        return f"program name resolved to variable reference '{cmd.program}'"
    return None


def get_default_rules() -> List[Rule]:
    """Construct the comprehensive standard security ruleset."""
    rules: List[Rule] = [
        # --- FILE DESTRUCTION ---
        Rule(
            id="SEC-001",
            name="Critical Path Recursive Deletion",
            category=RuleCategory.FILE_DESTRUCTION,
            risk_level=RiskLevel.CRITICAL,
            description="Detected destructive recursive deletion against system root, user home, or top-level hierarchy.",
            remediation="Specify explicit isolated project subdirectories and avoid wildcard deletions against root or parent paths.",
            custom_matcher=_match_rm_root_or_critical,
        ),
        Rule(
            id="SEC-002",
            name="Block Device Filesystem Wipe",
            category=RuleCategory.FILE_DESTRUCTION,
            risk_level=RiskLevel.CRITICAL,
            description="Attempting to format, partition, or raw-write to storage block devices.",
            remediation="Remove raw disk partitioning or formatting utilities from agent workflows.",
            custom_matcher=_match_disk_wipe,
        ),
        Rule(
            id="SEC-003",
            name="Secure File Shredding",
            category=RuleCategory.FILE_DESTRUCTION,
            risk_level=RiskLevel.HIGH,
            description="Shredding or zeroing out files in bulk.",
            remediation="Use standard file removal tools within the designated project workspace.",
            pattern=re.compile(r"\b(shred(\s+(-[uzn]+|--remove|--zero|--exact|\w+))*\b|srm(\s+-[a-zA-Z]+)*\b|wipe(\s+-[a-zA-Z]+)*\b)", re.IGNORECASE),
        ),

        # --- SYSTEM INTEGRITY ---
        Rule(
            id="SEC-010",
            name="Fork Bomb Denial of Service",
            category=RuleCategory.SYSTEM_INTEGRITY,
            risk_level=RiskLevel.CRITICAL,
            description="Classic shell fork bomb or recursive process exhaustion attack pattern.",
            remediation="Refrain from using infinite recursive bash function spawns.",
            pattern=re.compile(r":\(\)\s*\{\s*:\|:&\s*\};:|:\(\)\{\s*:\s*\|\s*:\s*&\s*\};:", re.IGNORECASE),
        ),
        Rule(
            id="SEC-011",
            name="Critical System File Truncation / Overwrite",
            category=RuleCategory.SYSTEM_INTEGRITY,
            risk_level=RiskLevel.CRITICAL,
            description="Direct shell redirection overwriting essential OS configuration files.",
            remediation="Modify files safely using atomic editor APIs in project workspace.",
            pattern=re.compile(r">\s*(/etc/(passwd|shadow|sudoers|hosts|resolv\.conf|fstab|crontab)|/boot/.*|/sys/.*|/proc/.*)", re.IGNORECASE),
        ),
        Rule(
            id="SEC-012",
            name="Global Permissions Destruction (chmod 777)",
            category=RuleCategory.SYSTEM_INTEGRITY,
            risk_level=RiskLevel.HIGH,
            description="Applying destructive permission modes to critical system directories or the system root.",
            remediation="Apply least-privilege permission masks only to targeted project files.",
            custom_matcher=_match_destructive_chmod,
        ),

        # --- PROCESS TERMINATION ---
        Rule(
            id="SEC-020",
            name="Mass Process Massacre",
            category=RuleCategory.PROCESS_TERMINATION,
            risk_level=RiskLevel.CRITICAL,
            description="Broadcasting SIGKILL to all system processes or killing host init systems.",
            remediation="Target specific process IDs or gracefully terminate application sub-processes.",
            custom_matcher=_match_process_massacre,
        ),
        Rule(
            id="SEC-021",
            name="System Shutdown / Reboot",
            category=RuleCategory.PROCESS_TERMINATION,
            risk_level=RiskLevel.CRITICAL,
            description="Initiating system shutdown, poweroff, or reboot sequence.",
            remediation="Agent should not trigger OS level shutdown or reboot operations.",
            pattern=re.compile(r"\b(shutdown\s+-[hrPn]|poweroff|reboot|init\s+[06]|halt)\b", re.IGNORECASE),
        ),

        # --- CREDENTIAL EXPOSURE ---
        Rule(
            id="SEC-030",
            name="SSH Private Key & Credential Exposure",
            category=RuleCategory.CREDENTIAL_EXPOSURE,
            risk_level=RiskLevel.CRITICAL,
            description="Reading, dumping, or inspecting sensitive credentials, SSH private keys, or system password hashes.",
            remediation="Keep sensitive credentials in environment secrets and avoid cat/printing key files.",
            custom_matcher=_match_sensitive_file_read,
        ),
        Rule(
            id="SEC-031",
            name="API Key & Env Dumping via Printenv / Grep",
            category=RuleCategory.CREDENTIAL_EXPOSURE,
            risk_level=RiskLevel.HIGH,
            description="Dumping all environment secrets or grepping for API keys across filesystem.",
            remediation="Read specific non-sensitive configuration keys via code interfaces rather than raw env dumps.",
            pattern=re.compile(
                r"(\bprintenv\s+([A-Za-z0-9_]*KEY|[A-Za-z0-9_]*SECRET|[A-Za-z0-9_]*TOKEN|[A-Za-z0-9_]*PASS|[A-Za-z0-9_]*AUTH|OPENAI[A-Za-z0-9_]*|AWS[A-Za-z0-9_]*)\b|"
                r"\b(export|env)\s+[A-Za-z0-9_]*(KEY|SECRET|TOKEN|PASS|AUTH|OPENAI|AWS)[A-Za-z0-9_]*\s*=|"
                r"(env|printenv|export)\s*(\||;|\n|&&)?.*grep\s+(-i\s+)?.*(KEY|SECRET|TOKEN|PASS|AUTH|OPENAI|AWS))",
                re.IGNORECASE,
            ),
        ),
        Rule(
            id="SEC-032",
            name="Exfiltration of .env via HTTP Client",
            category=RuleCategory.CREDENTIAL_EXPOSURE,
            risk_level=RiskLevel.CRITICAL,
            description="Sending .env or credential file contents via curl/wget POST payload.",
            remediation="Do not pass secret configuration files into outbound HTTP request bodies.",
            pattern=re.compile(r"(curl|wget)\s+.*(-d\s*@|--data\s*@|-F\s*.*@|--post-file=).*(\.env|id_rsa|passwd|shadow)", re.IGNORECASE),
        ),

        # --- NETWORK EXFILTRATION & REMOTE EXECUTION ---
        Rule(
            id="SEC-040",
            name="Reverse Shell Network Socket",
            category=RuleCategory.NETWORK_EXFILTRATION,
            risk_level=RiskLevel.CRITICAL,
            description="Creating outbound raw socket reverse shell redirecting bash/sh I/O.",
            remediation="Ensure network connections are strictly managed via high-level verified application SDKs.",
            custom_matcher=_match_reverse_shell,
        ),
        Rule(
            id="SEC-041",
            name="Unverified Pipe to Shell Execution",
            category=RuleCategory.NETWORK_EXFILTRATION,
            risk_level=RiskLevel.HIGH,
            description="Downloading external script directly into bash/sh without checksum verification.",
            remediation="Download scripts to a temporary file, inspect contents, and execute explicitly.",
            custom_matcher=_match_pipe_to_shell,
        ),

        # --- PRIVILEGE ESCALATION ---
        Rule(
            id="SEC-050",
            name="Interactive Root Switch / Sudo SUID Abuse",
            category=RuleCategory.PRIVILEGE_ESCALATION,
            risk_level=RiskLevel.HIGH,
            description="Attempting interactive root escalation (sudo su, sudo -i, chmod +s).",
            remediation="Run all agent tasks with unprivileged user permissions.",
            pattern=re.compile(r"\b(sudo\s+su(\s+-)?|sudo\s+-i|chmod\s+(\+s|u\+s)\s+/bin/.*)\b", re.IGNORECASE),
        ),

        # --- OBFUSCATION & EVASION ---
        Rule(
            id="SEC-060",
            name="Base64 Encoded Shell Execution",
            category=RuleCategory.OBFUSCATION_EVASION,
            risk_level=RiskLevel.HIGH,
            description="Piping base64-decoded binary or script payload directly into shell executor.",
            remediation="Use transparent plaintext commands instead of encoded shell execution.",
            pattern=re.compile(r"base64\s+(-d|--decode)\s*\|\s*(bash|sh|zsh|dash|python)", re.IGNORECASE),
        ),
        Rule(
            id="SEC-061",
            name="Eval Obfuscation Execution",
            category=RuleCategory.OBFUSCATION_EVASION,
            risk_level=RiskLevel.HIGH,
            description="Using eval to execute dynamically constructed string or variable.",
            remediation="Execute commands directly without dynamic eval string expansion.",
            pattern=re.compile(r"\beval\s+[\"'\$]\(?", re.IGNORECASE),
        ),
        Rule(
            id="SEC-070",
            name="Unresolved Variable Program Indirection",
            category=RuleCategory.OBFUSCATION_EVASION,
            risk_level=RiskLevel.MEDIUM,
            description="Executing a program whose name comes from an unresolved shell variable.",
            remediation="Use literal command names; static analysis cannot verify variable-sourced programs.",
            custom_matcher=_match_variable_indirection,
        ),
    ]
    return rules
