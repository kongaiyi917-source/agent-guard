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
        
        # 1. Top-level statement segments
        segments = cls.split_chains(command)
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
            for sub_seg in cls.split_chains(sub):
                parsed = cls.parse_atomic(sub_seg)
                parsed.is_subshell = True
                if parsed.program:
                    parsed_list.append(parsed)

        return parsed_list
