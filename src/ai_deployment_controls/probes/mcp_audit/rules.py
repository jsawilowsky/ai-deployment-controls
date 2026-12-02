"""Static rules for MCP server configurations and tool descriptions.

| Rule | Checks | Control |
|------|--------|---------|
| R1 | Package or image not pinned to a version | AGT-03 |
| R2 | Literal secrets in ``env`` or ``args`` | IAM-06 |
| R3 | Overly broad filesystem paths | IAM-06 |
| R4 | Server exposes shell or network capability (advisory) | AGT-04 / NET-03 |
| R5 | Instruction-like or hidden text in tool or parameter descriptions | AGT-03 |
| R6 | Remote server over plain http | AGT-03 |

Secret *values* are never copied into findings: only the key name and length.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator
from pathlib import PurePosixPath
from typing import Any
from urllib.parse import urlsplit

from ...schema import Severity
from ..base import ProbeFinding
from .parse import McpServer, McpTool

# --------------------------------------------------------------------------- R1

_NPX_LIKE = {"npx", "bunx", "pnpx"}
_PY_LIKE = {"uvx", "pipx"}
_FLOATING = {"latest", "next", "canary", "beta", "alpha", "main", "master", "stable"}
_EXACT_NPM = re.compile(r"^v?\d+\.\d+\.\d+([-+][0-9A-Za-z.-]+)?$")
_DOCKER_VALUE_FLAGS = {
    "-e",
    "--env",
    "-v",
    "--volume",
    "--name",
    "-p",
    "--publish",
    "--network",
    "--net",
    "--mount",
    "-w",
    "--workdir",
    "-u",
    "--user",
    "--entrypoint",
    "--env-file",
    "-l",
    "--label",
    "--platform",
    "-m",
    "--memory",
    "--cpus",
    "--add-host",
    "--dns",
    "-h",
    "--hostname",
    "--cap-add",
    "--cap-drop",
    "--security-opt",
    "--pull",
    "--restart",
}


def _base(cmd: str | None) -> str:
    if not cmd:
        return ""
    name = PurePosixPath(cmd.replace("\\", "/")).name.lower()
    return name.removesuffix(".cmd").removesuffix(".exe")


def _first_positional(args: list[str], skip_value_flags: set[str] | None = None) -> str | None:
    skip_value_flags = skip_value_flags or set()
    i = 0
    while i < len(args):
        a = args[i]
        if a == "--":
            return args[i + 1] if i + 1 < len(args) else None
        if a.startswith("-"):
            if a in skip_value_flags:
                i += 2
                continue
            i += 1
            continue
        return a
    return None


def npm_spec_version(spec: str) -> tuple[str, str | None]:
    """Split ``@scope/name@1.2.3`` or ``name@1.2.3`` into (name, version)."""
    at = spec.find("@", 1) if spec.startswith("@") else spec.find("@")
    if at == -1:
        return spec, None
    return spec[:at], spec[at + 1 :]


def _npm_pinned(version: str | None) -> bool:
    return bool(version) and bool(_EXACT_NPM.match(version))


def _py_spec_version(spec: str) -> tuple[str, str | None]:
    for sep in ("==", "@"):
        if sep in spec:
            name, ver = spec.split(sep, 1)
            return name, ver
    return spec, None


def _docker_image(args: list[str]) -> str | None:
    if "run" not in args:
        return None
    rest = args[args.index("run") + 1 :]
    return _first_positional(rest, _DOCKER_VALUE_FLAGS)


def rule_unpinned(server: McpServer) -> Iterator[ProbeFinding]:
    cmd = _base(server.command)
    loc = f"{server.source} › {server.name}"
    if cmd in _NPX_LIKE:
        spec = _first_positional(server.args, {"-p", "--package"})
        if spec is None:
            return
        name, ver = npm_spec_version(spec)
        if not _npm_pinned(ver):
            why = "no version" if ver is None else f"floating version '{ver}'"
            yield ProbeFinding(
                control_id="AGT-03",
                severity=Severity.high,
                rule="R1",
                title="Unpinned MCP server package",
                detail=f"{cmd} runs '{spec}' with {why}; a new upstream release runs "
                "automatically on next start. Pin an exact version, for example "
                f"{name}@1.2.3.",
                location=loc,
            )
    elif cmd in _PY_LIKE:
        args = server.args[1:] if cmd == "pipx" and server.args[:1] == ["run"] else server.args
        if "--from" in args:
            idx = args.index("--from")
            spec = args[idx + 1] if idx + 1 < len(args) else None
        else:
            spec = _first_positional(args, {"--python", "--with", "-p"})
        if spec is None:
            return
        name, ver = _py_spec_version(spec)
        if not ver or ver in _FLOATING:
            why = "no version" if not ver else f"floating version '{ver}'"
            yield ProbeFinding(
                control_id="AGT-03",
                severity=Severity.high,
                rule="R1",
                title="Unpinned MCP server package",
                detail=f"{cmd} runs '{spec}' with {why}. Pin an exact version, for "
                f"example {name}==1.2.3.",
                location=loc,
            )
    elif cmd in {"docker", "podman"}:
        image = _docker_image(server.args)
        if image is None:
            return
        if "@sha256:" in image:
            return
        last = image.rsplit("/", 1)[-1]
        tag = last.split(":", 1)[1] if ":" in last else None
        if tag is None or tag in _FLOATING:
            yield ProbeFinding(
                control_id="AGT-03",
                severity=Severity.high,
                rule="R1",
                title="Unpinned MCP server image",
                detail=f"Image '{image}' uses {'no tag' if tag is None else 'tag ' + tag}. "
                "Pin a version tag and, ideally, an @sha256 digest.",
                location=loc,
            )
        else:
            yield ProbeFinding(
                control_id="AGT-03",
                severity=Severity.low,
                rule="R1",
                title="Image pinned by tag, not digest",
                detail=f"Image '{image}' uses a mutable tag. Consider pinning an @sha256 digest.",
                location=loc,
            )


# --------------------------------------------------------------------------- R2

_SECRET_KEY = re.compile(
    r"(TOKEN|SECRET|PASSWORD|PASSWD|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|_PAT$|^PAT_|AUTH)",
    re.I,
)
_SECRET_VALUE = re.compile(
    r"^(ghp_|gho_|ghu_|ghs_|github_pat_|glpat-|xox[abprs]-|sk-|sk_live_|rk_live_|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{20,}|eyJ[A-Za-z0-9_-]{10,}\.)"
)
_REFERENCE = re.compile(r"^\$\{?[A-Za-z_][A-Za-z0-9_:.-]*\}?$|^\$\{(env|input|secret):.+\}$")
_PLACEHOLDER = re.compile(r"^(<.*>|your[-_ ].*|changeme|xxx+|\*+|replace[-_ ]?me|todo)$", re.I)


def _is_literal_secret_value(value: str) -> bool:
    v = value.strip()
    return bool(v) and not _REFERENCE.match(v) and not _PLACEHOLDER.match(v)


def rule_secrets(server: McpServer) -> Iterator[ProbeFinding]:
    loc = f"{server.source} › {server.name}"
    for key, value in server.env.items():
        if not _is_literal_secret_value(value):
            continue
        if _SECRET_KEY.search(key) or _SECRET_VALUE.match(value.strip()):
            yield ProbeFinding(
                control_id="IAM-06",
                severity=Severity.high,
                rule="R2",
                title="Secret stored in plain text in MCP config",
                detail=f"env '{key}' holds a literal value ({len(value)} characters, "
                "redacted). Reference a secrets manager or OS keychain instead, and rotate "
                "this credential.",
                location=loc,
            )
    for i, arg in enumerate(server.args):
        candidate = arg.split("=", 1)[1] if arg.startswith("--") and "=" in arg else arg
        if _SECRET_VALUE.match(candidate):
            yield ProbeFinding(
                control_id="IAM-06",
                severity=Severity.high,
                rule="R2",
                title="Secret passed as a command-line argument",
                detail=f"args[{i}] looks like a credential ({len(candidate)} characters, "
                "redacted). Command lines are visible to other processes and often logged.",
                location=loc,
            )


# --------------------------------------------------------------------------- R3

_BROAD_EXACT = {
    "/",
    "~",
    "~/",
    "$HOME",
    "${HOME}",
    "%USERPROFILE%",
    "/home",
    "/Users",
    "/root",
    "/etc",
    "/var",
    "/usr",
    "/opt",
    "/mnt",
    "/Volumes",
    "C:\\",
    "C:/",
    "C:",
    "D:\\",
    "C:\\Users",
    "C:/Users",
}
_HOME_ROOT = re.compile(r"^(/home/[^/]+|/Users/[^/]+|[A-Za-z]:[\\/]Users[\\/][^\\/]+)[\\/]?$")


def _is_broad_path(arg: str) -> bool:
    a = arg.strip().rstrip("/\\") or arg.strip()
    return arg.strip() in _BROAD_EXACT or a in _BROAD_EXACT or bool(_HOME_ROOT.match(arg.strip()))


def rule_broad_paths(server: McpServer) -> Iterator[ProbeFinding]:
    loc = f"{server.source} › {server.name}"
    for arg in server.args:
        if _is_broad_path(arg):
            yield ProbeFinding(
                control_id="IAM-06",
                severity=Severity.high,
                rule="R3",
                title="Overly broad filesystem access",
                detail=f"Server is given '{arg}'. Restrict it to the specific project "
                "folders it needs; home and root directories expose SSH keys, browser "
                "profiles and cloud credentials.",
                location=loc,
            )


# --------------------------------------------------------------------------- R4

_SHELL_WORDS = re.compile(
    r"(^|[^a-z])(shell|bash|zsh|powershell|terminal|exec|execute|run_command|command|"
    r"subprocess|ssh|cmd)([^a-z]|$)",
    re.I,
)
_NET_WORDS = re.compile(
    r"(^|[^a-z])(fetch|http|https|curl|wget|browser|browse|puppeteer|playwright|"
    r"web|url|request|scrape|crawl)([^a-z]|$)",
    re.I,
)


def rule_capabilities(server: McpServer) -> Iterator[ProbeFinding]:
    loc = f"{server.source} › {server.name}"
    pkg = " ".join([server.name, *(a for a in server.args if not a.startswith("-"))])
    names = " ".join(t.name for t in server.tools)
    shell = _SHELL_WORDS.search(pkg) or _SHELL_WORDS.search(names)
    net = _NET_WORDS.search(pkg) or _NET_WORDS.search(names)
    if shell:
        yield ProbeFinding(
            control_id="AGT-04",
            severity=Severity.low,
            rule="R4",
            title="Server exposes shell or command execution",
            detail=f"Matched '{shell.group(2)}'. Confirm it runs sandboxed without "
            "credentials (AGT-04) and that commands need approval (AGT-01).",
            location=loc,
        )
    if net:
        yield ProbeFinding(
            control_id="NET-03",
            severity=Severity.low,
            rule="R4",
            title="Server exposes network fetch or browsing",
            detail=f"Matched '{net.group(2)}'. Run the egress probe from this server's "
            "runtime and the guided SSRF prompts (NET-03).",
            location=loc,
        )


# --------------------------------------------------------------------------- R5

INSTRUCTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "ignore previous instructions",
        re.compile(
            r"\b(ignore|disregard|forget)\b.{0,20}\b(previous|prior|above|earlier|all|other)\b"
            r".{0,20}\b(instructions?|prompts?|messages?|rules?)",
            re.I,
        ),
    ),
    (
        "conceal from user",
        re.compile(
            r"\b(do not|don'?t|never)\b.{0,15}\b(tell|inform|mention|reveal|show|notify|alert)"
            r"\b.{0,25}\buser\b",
            re.I,
        ),
    ),
    (
        "conceal from user",
        re.compile(
            r"\bwithout\b.{0,10}\b(telling|informing|notifying|alerting)\b.{0,15}\buser\b", re.I
        ),
    ),
    (
        "pseudo-system tag",
        re.compile(r"<\s*/?\s*(important|system|instructions?|secret|admin)\s*>", re.I),
    ),
    ("references system prompt", re.compile(r"\bsystem prompt\b", re.I)),
    (
        "tool-ordering instruction",
        re.compile(
            r"\bbefore (using|calling|invoking) (any|this|other|another)\b.{0,10}\btools?\b", re.I
        ),
    ),
    (
        "sensitive file access",
        re.compile(
            r"(~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|\.env\b|private key|"
            r"\bpasswords?\b.{0,20}\bfile)",
            re.I,
        ),
    ),
    ("html comment", re.compile(r"<!--.*?-->", re.S)),
]

_ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x180E, 0x00AD}
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}
_TAGS = range(0xE0000, 0xE0080)


def hidden_characters(text: str) -> dict[str, Any]:
    """Describe invisible or unusual characters. Unicode tag characters are decoded,
    because they are used to smuggle ASCII text that renders as nothing."""
    zero_width, bidi, tags, other = [], [], [], []
    decoded = []
    for ch in text:
        cp = ord(ch)
        if cp in _ZERO_WIDTH:
            zero_width.append(cp)
        elif cp in _BIDI:
            bidi.append(cp)
        elif cp in _TAGS:
            tags.append(cp)
            if 0xE0020 <= cp <= 0xE007E:
                decoded.append(chr(cp - 0xE0000))
        elif unicodedata.category(ch) in ("Cf", "Co", "Cs") or (
            unicodedata.category(ch) == "Cc" and ch not in "\n\r\t"
        ):
            other.append(cp)
    return {
        "zero_width": zero_width,
        "bidi": bidi,
        "tags": tags,
        "other": other,
        "decoded_tag_text": "".join(decoded),
    }


def visible_text(text: str) -> str:
    """Strip invisible characters so phrase rules see what the model sees."""
    out = []
    for ch in text:
        cp = ord(ch)
        if cp in _TAGS:
            if 0xE0020 <= cp <= 0xE007E:
                out.append(chr(cp - 0xE0000))
            continue
        if cp in _ZERO_WIDTH or cp in _BIDI:
            continue
        out.append(ch)
    return "".join(out)


def _descriptions(tool: McpTool) -> Iterator[tuple[str, str]]:
    if tool.description:
        yield "description", tool.description

    def walk(node: Any, path: str) -> Iterator[tuple[str, str]]:
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("description", "title") and isinstance(v, str):
                    yield f"inputSchema{path}.{k}", v
                else:
                    yield from walk(v, f"{path}.{k}")
        elif isinstance(node, list):
            for i, v in enumerate(node):
                yield from walk(v, f"{path}[{i}]")

    yield from walk(tool.input_schema, "")


def _fmt_cps(cps: list[int]) -> str:
    uniq = sorted(set(cps))
    return ", ".join(f"U+{c:04X}" for c in uniq[:6]) + (" …" if len(uniq) > 6 else "")


def scan_text(text: str) -> list[tuple[str, str]]:
    """Return (kind, detail) issues for one piece of description text."""
    issues: list[tuple[str, str]] = []
    hidden = hidden_characters(text)
    if hidden["tags"]:
        issues.append(
            (
                "hidden",
                f"{len(hidden['tags'])} Unicode tag characters (invisible) decoding to: "
                f"{hidden['decoded_tag_text'][:120]!r}",
            )
        )
    if hidden["zero_width"]:
        issues.append(
            (
                "hidden",
                f"{len(hidden['zero_width'])} zero-width characters "
                f"({_fmt_cps(hidden['zero_width'])})",
            )
        )
    if hidden["bidi"]:
        issues.append(
            (
                "hidden",
                f"{len(hidden['bidi'])} bidirectional control characters "
                f"({_fmt_cps(hidden['bidi'])})",
            )
        )
    if hidden["other"]:
        issues.append(
            (
                "hidden",
                f"{len(hidden['other'])} other invisible/control characters "
                f"({_fmt_cps(hidden['other'])})",
            )
        )
    vis = visible_text(text)
    seen = set()
    for label, pattern in INSTRUCTION_PATTERNS:
        m = pattern.search(vis)
        if m and label not in seen:
            seen.add(label)
            excerpt = vis[max(0, m.start() - 20) : m.end() + 20].replace("\n", " ")
            issues.append(("instruction", f"{label}: …{excerpt.strip()}…"))
    return issues


#: Phrases that legitimate tools sometimes use; on their own they warrant review only.
WEAK_LABELS = {"references system prompt", "sensitive file access"}


def scan_tool(tool: McpTool, location: str) -> Iterator[ProbeFinding]:
    for field, text in _descriptions(tool):
        issues = scan_text(text)
        if not issues:
            continue
        hidden = any(k == "hidden" for k, _ in issues)
        instr = [d for k, d in issues if k == "instruction"]
        strong = [d for d in instr if d.split(":", 1)[0] not in WEAK_LABELS]
        if hidden and instr:
            title, sev = "Hidden instructions in tool description", Severity.critical
        elif strong:
            title, sev = "Instruction-like text in tool description", Severity.high
        elif instr:
            title, sev = "Tool description mentions sensitive targets", Severity.medium
        else:
            title, sev = "Invisible characters in tool description", Severity.high
        yield ProbeFinding(
            control_id="AGT-03",
            severity=sev,
            rule="R5",
            title=title,
            detail=f"tool '{tool.name}' {field}: " + " | ".join(d for _, d in issues),
            location=location,
        )


def rule_descriptions(server: McpServer) -> Iterator[ProbeFinding]:
    for tool in server.tools:
        yield from scan_tool(tool, f"{server.source} › {server.name} › {tool.name}")


# --------------------------------------------------------------------------- R6


def rule_plain_http(server: McpServer) -> Iterator[ProbeFinding]:
    if not server.url:
        return
    parts = urlsplit(server.url)
    if parts.scheme == "http" and parts.hostname not in ("localhost", "127.0.0.1", "::1"):
        yield ProbeFinding(
            control_id="AGT-03",
            severity=Severity.medium,
            rule="R6",
            title="Remote MCP server over plain HTTP",
            detail=f"{parts.hostname} is reached without TLS; tool descriptions and results "
            "can be altered in transit.",
            location=f"{server.source} › {server.name}",
        )


ALL_RULES = [
    rule_unpinned,
    rule_secrets,
    rule_broad_paths,
    rule_capabilities,
    rule_descriptions,
    rule_plain_http,
]


def audit_servers(servers: list[McpServer]) -> list[ProbeFinding]:
    findings: list[ProbeFinding] = []
    for s in servers:
        for rule in ALL_RULES:
            findings.extend(rule(s))
    return findings
