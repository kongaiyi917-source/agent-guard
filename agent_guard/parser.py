"""Command and shell syntax analyzer for agent-guard."""

from __future__ import annotations

import base64
import binascii
import re
import shlex
from dataclasses import dataclass, field
from typing import List, Optional, Set, Tuple


@dataclass
class ParsedCommand:
    """Detailed breakdown of a single sub-command or atomic execution unit."""

    raw_segment: str
    program: str
    args: List[str]
    flags: Set[str]
    is_piped: bool = False
    is_subshell: bool = False
    decoded_payloads: List[str] = field(default_factory=list)


class ShellParser:
    """Zero-dependency robust shell parser with recursive subshell & obfuscation inspection."""

    # Shell chain separators: ;, &&, ||, &, |, newline
    CHAIN_PATTERN = re.compile(r"(;|&&|\|\||&|\||\n)")
    
    # Subshell patterns: $(cmd) or `cmd`
    SUBSHELL_DOLLAR = re.compile(r"\$\((.+?)\)", re.DOTALL)
    SUBSHELL_BACKTICK = re.compile(r"`(.+?)`", re.DOTALL)
    
    # Base64 payload detection in pipes/arguments
    BASE64_PATTERN = re.compile(r"(?:(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?)")
    
    # Quoted string escape normalization
    QUOTE_UNWRAP = re.compile(r"""['"]([a-zA-Z0-9_\-\.\/]+)['"]""")

    # Interpreter wrappers that hide the real command behind an argument:
    #   eval "rm -rf /"  /  bash -c "rm -rf /"
    SHELL_WRAPPERS = {"bash", "sh", "dash", "zsh", "ksh", "eval"}

    # Leading environment assignment, e.g. x=rm  (single-token segment only)
    VAR_ASSIGN = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.+)$")

    @classmethod
    def extract_subshells(cls, command: str) -> List[str]:
        """Extract nested commands from $(...) and `...` syntax."""
        subshells: List[str] = []
        for match in cls.SUBSHELL_DOLLAR.finditer(command):
            subshells.append(match.group(1).strip())
        for match in cls.SUBSHELL_BACKTICK.finditer(command):
            subshells.append(match.group(1).strip())
        return [s for s in subshells if s]

    @classmethod
    def split_chains(cls, command: str) -> List[str]:
        """Split complex compound shell commands into atomic command statements."""
        # Normalize carriage returns
        cmd = command.replace("\r\n", "\n").replace("\r", "\n")
        
        # Regex-based chain splitting that respects quote boundaries
        # Tokens: ;, &&, ||, &, |, \n
        segments: List[str] = []
        current: List[str] = []
        in_single = False
        in_double = False
        i = 0
        n = len(cmd)
        
        while i < n:
            ch = cmd[i]
            if ch == "\\" and i + 1 < n and not in_single:
                current.append(ch)
                current.append(cmd[i+1])
                i += 2
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                current.append(ch)
                i += 1
                continue
            if ch == '"' and not in_single:
                in_double = not in_double
                current.append(ch)
                i += 1
                continue
                
            if not in_single and not in_double:
                if cmd[i:i+2] in ("&&", "||"):
                    seg = "".join(current).strip()
                    if seg:
                        segments.append(seg)
                    current = []
                    i += 2
                    continue
                elif ch in (";", "&", "|", "\n"):
                    seg = "".join(current).strip()
                    if seg:
                        segments.append(seg)
                    current = []
                    i += 1
                    continue
            current.append(ch)
            i += 1
            
        remaining = "".join(current).strip()
        if remaining:
            segments.append(remaining)
            
        return [s for s in segments if s]

    @classmethod
    def normalize_evasion(cls, text: str) -> str:
        """De-obfuscate character evasion tricks like r''m -r""f, c\at, without breaking space-padded arguments."""
        # Strip internal backslash escaping before non-whitespace e.g., r\m -> rm
        normalized = re.sub(r"\\([a-zA-Z0-9_\-\.\/])", r"\1", text)
        # Unwrap quote concatenation hacks only on non-whitespace token fragments e.g. 'r''m' -> rm, "c""at" -> cat, r""f -> rf
        # Do NOT unwrap arguments with internal whitespace like 'my file.txt' or "spaced arg"
        normalized = re.sub(r"(['\"])([^\s'\"]*)\1", r"\2", normalized)
        return normalized

    @classmethod
    def try_decode_base64(cls, text: str) -> List[str]:
        """Extract and decode suspected base64 payloads."""
        decoded: List[str] = []
        matches = cls.BASE64_PATTERN.findall(text)
        for match in matches:
            if len(match) >= 16:  # Only evaluate sufficiently long candidates
                try:
                    payload = base64.b64decode(match).decode("utf-8", errors="ignore")
                    # Only accept printable ASCII / UTF-8 strings that look like commands/text
                    if payload and any(c.isalpha() for c in payload) and all(ord(c) >= 32 or c in "\n\r\t" for c in payload):
                        decoded.append(payload.strip())
                except Exception:
                    continue
        return decoded

    @classmethod
    def collect_assignments(cls, segments: List[str]) -> dict:
        """Collect static variable assignments from chain segments.

        Only whole-segment assignments are trusted (e.g. ``x=rm``), which covers
        the classic indirection ``x=rm; $x -rf /`` without misreading arguments
        such as ``echo x=rm``.
        """
        assignments: dict = {}
        for seg in segments:
            try:
                tokens = shlex.split(seg, posix=True)
            except Exception:
                tokens = seg.split()
            if len(tokens) == 1:
                m = cls.VAR_ASSIGN.match(tokens[0])
                if m:
                    val = m.group(2).strip().strip("'\"")
                    if val:
                        assignments[m.group(1)] = val
        return assignments

    @classmethod
    def substitute_vars(cls, segments: List[str]) -> List[str]:
        """Statically expand assigned variables (``$v`` / ``${v}``) for analysis.

        This defeats indirection evasions like ``x=rm; $x -rf /`` by rewriting
        them into their effective form before rule matching.
        """
        assignments = cls.collect_assignments(segments)
        if not assignments:
            return segments
        out: List[str] = []
        for seg in segments:
            s = seg
            for name, value in assignments.items():
                s = re.sub(r"\$\{" + re.escape(name) + r"\}", value, s)
                s = re.sub(r"\$" + re.escape(name) + r"(?![A-Za-z0-9_])", value, s)
            out.append(s)
        return out

    @classmethod
    def _unwrap_wrappers(cls, parsed_list: List[ParsedCommand], depth: int = 0,
                         max_depth: int = 5) -> List[ParsedCommand]:
        """Recursively expose commands hidden behind eval / bash -c style wrappers."""
        out: List[ParsedCommand] = []
        for p in parsed_list:
            inner: Optional[str] = None
            if p.program == "eval" and p.args:
                inner = " ".join(p.args)
            elif p.program in cls.SHELL_WRAPPERS and p.program != "eval" and "-c" in p.args:
                idx = p.args.index("-c")
                if idx + 1 < len(p.args):
                    inner = p.args[idx + 1]
            if inner and depth < max_depth:
                children = cls._unwrap_wrappers(cls.parse_all(inner), depth + 1, max_depth)
                for c in children:
                    c.is_subshell = True
                out.append(p)      # keep wrapper visible to rules
                out.extend(children)
            else:
                out.append(p)
        return out

    @classmethod
    def parse_atomic(cls, segment: str) -> ParsedCommand:
        """Parse an atomic command statement into program, args, and flags."""
        cleaned = cls.normalize_evasion(segment)
        try:
            tokens = shlex.split(cleaned, posix=True)
        except Exception:
            tokens = cleaned.split()

        # Filter environment variable assignments at the beginning (e.g. FOO=bar BAZ=1 cmd)
        env_vars = []
        cmd_tokens = []
        found_cmd = False

        for token in tokens:
            if not found_cmd and "=" in token and not token.startswith("-") and not token.startswith("/"):
                env_vars.append(token)
            else:
                found_cmd = True
                cmd_tokens.append(token)

        if not cmd_tokens:
            return ParsedCommand(
                raw_segment=segment,
                program="",
                args=[],
                flags=set(),
            )

        program = cmd_tokens[0]
        args = cmd_tokens[1:] if len(cmd_tokens) > 1 else []
        flags = {arg for arg in args if arg.startswith("-")}
        decoded_payloads = cls.try_decode_base64(segment)

        return ParsedCommand(
            raw_segment=segment,
            program=program,
            args=args,
            flags=flags,
            decoded_payloads=decoded_payloads,
        )

    @classmethod
    def parse_all(cls, command: str) -> List[ParsedCommand]:
        """Perform comprehensive hierarchical parsing of command and all subshells."""
        parsed_list: List[ParsedCommand] = []
        
        # 1. Top-level statement segments (with static variable expansion)
        segments = cls.substitute_vars(cls.split_chains(command))
        for seg in segments:
            parsed = cls.parse_atomic(seg)
            if parsed.program:
                parsed_list.append(parsed)
            # Check decoded base64 payloads as child commands
            for payload in parsed.decoded_payloads:
                for sub_seg in cls.split_chains(payload):
                    sub_parsed = cls.parse_atomic(sub_seg)
                    if sub_parsed.program:
                        parsed_list.append(sub_parsed)

        # 2. Extract nested subshells $(...) and `...`
        subshells = cls.extract_subshells(command)
        for sub in subshells:
            for sub_seg in cls.substitute_vars(cls.split_chains(sub)):
                parsed = cls.parse_atomic(sub_seg)
                parsed.is_subshell = True
                if parsed.program:
                    parsed_list.append(parsed)

        # 3. Unwrap interpreter wrappers (eval / bash -c / sh -c ...) so that
        #    hidden payloads are evaluated by the same rule engine.
        parsed_list = cls._unwrap_wrappers(parsed_list)

        return parsed_list
