#!/usr/bin/env python3
"""Surge v5+ -> v4 configuration converter.

Usage:
    python3 converter.py [--snell-legacy PATH] <input_file_path>

Output layout:
    All generated -v4 files are written to a v4/ subdirectory next to
    the source files:

        Documents/
        ├── profile.conf              <- source (v5+)
        ├── work-vps.dconf
        └── v4/
            ├── profile-v4.conf       <- converted (v4)
            └── work-vps-v4.dconf

    Files inside v4/ reference each other using bare filenames (e.g.
    #!include work-vps-v4.dconf) with no directory prefix. v4/ is
    self-contained: whenever anything needs conversion, every file the
    profile loads gets a -v4 copy (verbatim if it needed no conversion),
    and local scripts (script-path) are copied under their own name,
    so copying v4/ alone to the Surge v4 device is enough.

Limitation:
    All referenced files (#!include, policy-path) must reside in the
    same directory as the root config. Sub-directory references produce
    output under <subdir>/v4/ while parents reference bare -v4 names,
    so those need manual merging; identically named files in different
    sub-directories would collide.
"""

import argparse
from collections import Counter
import configparser
import os
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

from send2trash import send2trash


# Proxy types not supported in Surge v4
V5PLUS_ONLY_PROXY_TYPES = {
    "hysteria2", "hy2", "anytls", "tuic", "tuic-v5",
    "trust-tunnel", "tailscale", "vless", "masque", "h2-connect",
}

# Snell versions above this have no v4 equivalent: v4 speaks up to version=4,
# version=5 is down-converted to 4, version=6+ nodes are disabled like the
# v5+ only types above. The lookbehind keeps shadow-tls-version=N out.
SNELL_MAX_V4_VERSION = 5
_SNELL_VERSION_RE = re.compile(r'(?<![\w-])version\s*=\s*(\d+)')

# Optional per-file override for servers that run an extra v4-compatible snell
# instance next to the version=6+ one (own port / PSK, maybe own host). Live
# version=6+ nodes of a matching source file are rewritten to version=4 with
# these fields instead of being disabled. Group 1 of each regex spans the
# value; every other byte of the line is kept.
_SNELL_LEGACY_FIELD_RES = {
    "server": re.compile(r'^[^=]+=[^,]*,\s*([^,]*?)\s*(?=,)'),
    "port": re.compile(r'^[^=]+=[^,]*,[^,]*,\s*([^,]*?)\s*(?=,|$)'),
    "psk": re.compile(r'(?<![\w-])psk\s*=\s*([^,]*?)\s*(?=,|$)'),
}
# Snell version=6+ only parameters, dropped when a node is rewritten to
# version=4 (Surge rejects the whole line: "Snell mode requires v6.").
SNELL_V6_ONLY_PARAMS = {"mode"}
# Optional selector key: whitespace-separated `host` / `host:port` entries
# (IPv6: `[addr]` / `[addr]:port`; a bare literal with several colons is a
# host). When present, only nodes whose server field (and port field, if the
# entry has one) literally equal an entry are rewritten; the file's other
# version=6+ nodes are disabled as if the file had no override.
SNELL_LEGACY_SERVERS_KEY = "servers"
SNELL_LEGACY_FILENAME = "snell-legacy.ini"

# Local script referenced by a [Script] line; the path may be double-quoted.
_SCRIPT_PATH_RE = re.compile(r'(?<![\w-])script-path\s*=\s*(?:"([^"]+)"|([^,"]+))')

# Sections that should be entirely commented out in v4 (static names).
# Dynamic v5+ sections ([Tailscale <name>], [Ruleset <name>], [WireGuard *])
# are matched by is_v5plus_only_section(); concrete [WireGuard <name>] is v4-valid.
V5PLUS_ONLY_SECTIONS = {
    "Port Forwarding", "Body Rewrite", "WireGuard *", "Tailscale *", "Ruleset *",
}


def is_v5plus_only_section(section_name):
    """Return True if section_name is v5+/v6-only and unsupported in v4.

    Concrete [WireGuard <name>] sections are valid in v4 and return False.
    Scope boundary: [WireGuard *], [Ruleset *], and [Ruleset <name>] are
    commented out at the section level only (matching [Port Forwarding] and
    [Body Rewrite]); wildcard expansion and cross-section ruleset/wireguard
    consumer chasing are intentionally out of scope.
    """
    if section_name in V5PLUS_ONLY_SECTIONS:
        return True
    if re.match(r'^(?:Tailscale|Ruleset)\s+\S', section_name):
        return True
    if re.match(r'^WireGuard\s+\*$', section_name):
        return True
    return False


# General parameters not supported in v4
V5PLUS_ONLY_GENERAL_PARAMS = {"udp-priority", "block-quic"}

# Rule types not supported in v4
V5PLUS_ONLY_RULE_TYPES = {"HOSTNAME-TYPE", "DOMAIN-WILDCARD"}

# Rule options not supported in v4 (extended-matching: iOS 5.8.0+,
# pre-matching: iOS 5.14.0+). Stripped from the line; the rule itself stays.
V5PLUS_ONLY_RULE_OPTIONS = {"extended-matching", "pre-matching"}

# v5+ only rule types appearing as parenthesized criteria of AND/OR/NOT rules
_V5PLUS_NESTED_RULE_RE = re.compile(
    r'\(\s*(?:' + '|'.join(sorted(V5PLUS_ONLY_RULE_TYPES)) + r')\s*,'
)

# Proxy parameters to remove (v5+ only)
# (udp-port: iOS 5.14.0+ / Mac 5.9.0+)
V5PLUS_ONLY_PROXY_PARAMS = {
    "port-hopping", "port-hopping-interval", "ecn", "block-quic", "udp-port",
}

# Shadowsocks 2022 encrypt-method prefix (iOS 5.14.0+ / Mac 5.9.0+)
SS2022_METHOD_PREFIX = "2022-blake3-"

# Cascade-cleanup tag prefix: distinguishes follow-on deletions from direct hits.
CASCADE_TAG = "# [V5+ cascade] "

# Comment prefixes Surge accepts ("#", ";", "//", Surge manual, Profile
# Format), possibly repeated with spaces in between. "#!" is a directive
# (#!include, #!MANAGED-CONFIG), not a comment.
_COMMENT_PREFIX_RE = re.compile(r'^\s*(?:(?:#(?!!)|//|;)\s*)+')

# Proxy types whose definition is "name = type, host, port, key=value...".
# Only these are recognized inside comments; anything else stays verbatim.
# tailscale uses "name = tailscale, section-name=..." (no host/port).
HOST_PORT_PROXY_TYPES = {
    "http", "https", "socks5", "socks5-tls", "ss", "snell", "vmess", "trojan", "ssh",
} | (V5PLUS_ONLY_PROXY_TYPES - {"tailscale"})


# Built-in Surge policies (macOS + iOS) that always exist in [Rule] regardless
# of config sections
BUILTIN_POLICIES = {
    "DIRECT", "REJECT", "REJECT-TINYGIF", "REJECT-DROP", "REJECT-NO-DROP",
    "CELLULAR", "CELLULAR-ONLY", "HYBRID", "NO-HYBRID",
}


def unquote(name):
    """Strip surrounding double quotes and decode Surge backslash escapes
    (`\\"` and `\\\\`) from a quoted proxy / group name token."""
    if len(name) >= 2 and name[0] == '"' and name[-1] == '"':
        return re.sub(r'\\(["\\])', r'\1', name[1:-1])
    return name


def _serialize_lines(lines, original):
    """Join working lines back into file content, restoring the trailing
    newline iff the original had one.

    splitlines() drops the final newline, so a naive join + endswith check
    loses one newline for content ending in a blank line ("a\\n\\n" →
    ["a", ""] → "a\\n"): the join already ends with "\\n" and the naive
    compensation never fires. Appending unconditionally when the original
    ended with a newline is correct for every case.
    """
    joined = "\n".join(lines)
    if original.endswith("\n"):
        joined += "\n"
    return joined


def _preserve_indent(original_line, new_content):
    """Prepend original_line's leading whitespace to new_content."""
    stripped = original_line.lstrip()
    indent = original_line[: len(original_line) - len(stripped)]
    return indent + new_content


def _split_inline_comment(text):
    """Split off a trailing Surge inline comment (`;`, `#`, or `//` preceded by
    whitespace, outside double quotes).

    Returns `(body, comment_suffix)` where `body + comment_suffix == text`, so
    rewritten lines preserve any trailing comment verbatim. URLs like `https://`
    are untouched because `//` follows `:` rather than whitespace.
    """
    in_quote = False
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\\" and in_quote and i + 1 < n:
            i += 2
            continue
        if ch == '"':
            in_quote = not in_quote
        elif not in_quote and i > 0 and text[i - 1].isspace():
            if ch in ";#" or (ch == "/" and i + 1 < n and text[i + 1] == "/"):
                j = i - 1
                while j > 0 and text[j - 1].isspace():
                    j -= 1
                return text[:j], text[j:]
        i += 1
    return text, ""


def compute_sections(lines, default_section=None, orig_lines=None):
    """Return a list parallel to lines where each entry is the section name
    the line belongs to (or default_section before any header appears).

    When `orig_lines` is supplied (1-to-1 with `lines`), section headers are
    parsed strictly from active (non-commented) lines in `orig_lines`, matching
    `convert_content()` so pre-existing comments such as
    `# [V5+] [Body Rewrite] ; archived` never switch the current section.
    When `orig_lines` is omitted, falls back to recognizing `# [V5+] [...]`
    headers for standalone callers.
    """
    result = []
    current = default_section
    use_orig = orig_lines is not None and len(orig_lines) == len(lines)
    for i, line in enumerate(lines):
        src = orig_lines[i] if use_orig else line
        stripped = src.strip()
        if use_orig:
            if not stripped.startswith(("#", ";", "//")):
                head, _ = _split_inline_comment(stripped)
                m = re.match(r'^\[(.+)\]$', head.strip())
                if m:
                    current = m.group(1)
        elif stripped.startswith("# [V5+] "):
            head, _ = _split_inline_comment(stripped[len("# [V5+] "):])
            m = re.match(r'^\[(.+)\]$', head.strip())
            if m:
                current = m.group(1)
        elif not stripped.startswith(("#", ";", "//")):
            head, _ = _split_inline_comment(stripped)
            m = re.match(r'^\[(.+)\]$', head.strip())
            if m:
                current = m.group(1)
        result.append(current)
    return result


def parse_include_other_group(value):
    """Parse an include-other-group option value into a list of group names.

    Surge supports both a single group (`include-other-group=G1`) and a quoted
    comma-separated list (`include-other-group="G1, G2, G3"`).
    """
    inner = unquote(value.strip())
    return [g.strip() for g in inner.split(",") if g.strip()]


def format_include_other_group(groups, orig_value=""):
    """Format surviving group names back into an include-other-group value.

    Returns None when empty. Quotes when multiple groups remain, when a name
    contains commas/quotes, or when the original option value was quoted.
    """
    if not groups:
        return None
    joined = ", ".join(groups)
    orig = orig_value.strip()
    was_quoted = len(orig) >= 2 and orig[0] == '"' and orig[-1] == '"'
    if len(groups) > 1 or was_quoted or "," in joined or '"' in joined:
        escaped = joined.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return joined


def _format_policy_path_value(new_path, orig_value=""):
    """Format a rewritten policy-path value, preserving surrounding quotes
    (and quoting when the path contains commas or double quotes)."""
    orig = orig_value.strip()
    was_quoted = len(orig) >= 2 and orig[0] == '"' and orig[-1] == '"'
    if was_quoted or "," in new_path or '"' in new_path:
        escaped = new_path.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'
    return new_path


def _proxy_comma_positions(text):
    """Return indices of commas outside double quotes (handling `\\"` escapes).

    Unlike `_split_top_level_commas`, parentheses inside proxy values (such as
    passwords like `password=example(`) are treated as ordinary literals.
    """
    commas = []
    in_quote = False
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        if ch == "\\" and in_quote and i + 1 < n:
            i += 2
            continue
        if ch == '"':
            in_quote = not in_quote
        elif not in_quote and ch == ",":
            commas.append(i)
        i += 1
    return commas


def _split_proxy_commas(text):
    """Split a [Proxy] RHS by commas outside double quotes (with `\\"` escapes)."""
    commas = _proxy_comma_positions(text)
    parts = []
    start = 0
    for pos in commas:
        parts.append(text[start:pos].strip())
        start = pos + 1
    parts.append(text[start:].strip())
    return parts


def extract_proxy_option(line, key):
    """Extract the effective (last-wins) unquoted value of a key=value option
    from a [Proxy] line, ignoring any trailing Surge inline comment. Returns
    None if the option is absent."""
    if "=" not in line:
        return None
    _, rest = line.split("=", 1)
    rest_body, _ = _split_inline_comment(rest)
    key_lower = key.lower()
    result = None
    for tok in _split_proxy_commas(rest_body)[1:]:
        if "=" in tok and not tok.startswith('"'):
            k, v = tok.split("=", 1)
            if k.strip().lower() == key_lower:
                result = unquote(v.strip())
    return result


def has_effective_members(pgl, deleted_names, abandoned_basenames):
    """Return True if the Proxy Group still has at least one valid member source.

    Valid sources (structural check — intentionally keeps non-abandoned
    policy-path / include-all-proxies intact without simulating runtime
    policy-regex-filter evaluation):
      - an explicit member name not in deleted_names
      - include-all-proxies=1 option
      - include-other-group with at least one group not in deleted_names
      - policy-path=<file> where <file> is an HTTP URL, or a local file whose
        basename is NOT in abandoned_basenames
    """
    for m in pgl.members:
        if unquote(m) not in deleted_names:
            return True
    for key, value in pgl.options:
        if key == "include-all-proxies" and value.strip() in {"1", "true"}:
            return True
        if key == "include-other-group":
            if any(g not in deleted_names for g in parse_include_other_group(value)):
                return True
        if key == "policy-path":
            raw_path = unquote(value.strip())
            if raw_path.startswith(("http://", "https://")):
                return True
            if os.path.basename(raw_path) not in abandoned_basenames:
                return True
    return False


def is_managed_config(content):
    """Return True if content starts with a #!MANAGED-CONFIG directive.

    Skips leading blank lines. The directive must be the first non-blank line.
    """
    for raw in content.splitlines():
        line = raw.strip()
        if not line:
            continue
        return line.startswith("#!MANAGED-CONFIG")
    return False


class ConversionStats:
    """Edit bookkeeping, tracked per file so that edits recorded for a file
    whose conversion is later discarded (abandoned managed config, orphan)
    can be purged instead of misleading the final summary."""

    def __init__(self):
        self.files_processed = []
        self.changes = []
        self.deprecated_files = []
        self.abandoned_files = []    # managed configs we refused to convert
        self.stale_v4_files = []     # pre-existing -v4 files for abandoned managed configs
        self._commented_by_file = {}
        self._params_by_file = {}

    @property
    def lines_commented(self):
        return sum(self._commented_by_file.values())

    @property
    def params_modified(self):
        return sum(self._params_by_file.values())

    def count_commented(self, filename, n=1):
        self._commented_by_file[filename] = self._commented_by_file.get(filename, 0) + n

    def count_params(self, filename, n=1):
        self._params_by_file[filename] = self._params_by_file.get(filename, 0) + n

    def discard_file(self, filename):
        """Drop every recorded edit for a file whose conversion was discarded."""
        self._commented_by_file.pop(filename, None)
        self._params_by_file.pop(filename, None)
        self.changes = [c for c in self.changes if c[0] != filename]

    def add_change(self, filename, line_num, section, action, detail):
        self.changes.append((filename, line_num, section, action, detail))

    def print_summary(self):
        by_file = {}
        for filename, line_num, section, action, detail in self.changes:
            by_file.setdefault(filename, []).append((line_num, section, action, detail))
        for filename, changes in by_file.items():
            print(f"{filename}:")
            for line_num, section, action, detail in changes:
                print(f"  [{line_num}] [{section}] {action}: {detail}")
        print("\n=== 转换摘要 ===")
        print(f"处理文件数: {len(self.files_processed)}")
        for f in self.files_processed:
            print(f"  - {f}")
        print(f"注释行数（含直接命中与级联清理）: {self.lines_commented}")
        print(f"修改参数数: {self.params_modified}")
        if self.abandoned_files:
            print(f"放弃的托管配置数: {len(self.abandoned_files)}")


V4_SUBDIR = "v4"


def make_v4_filename(filepath):
    """Generate the -v4 output filename inside the v4/ subdirectory.

    Example: /path/to/profile.conf -> /path/to/v4/profile-v4.conf
    """
    p = Path(filepath)
    return str(p.parent / V4_SUBDIR / (p.stem + "-v4" + p.suffix))


def make_v4_relname(filename):
    """Generate the -v4 basename for config-internal references.

    All v4 files share the same v4/ subdirectory, so cross-references
    between them use bare filenames without directory prefix.
    Example: work-vps.dconf -> work-vps-v4.dconf
    """
    p = Path(filename)
    return p.stem + "-v4" + p.suffix


def backup_if_exists(filepath):
    """If filepath exists, rename it with a -deprecated suffix.

    A pre-existing backup at the target name (kept by the user in an earlier
    run) is moved to the trash first — os.rename would silently overwrite it,
    destroying the only recoverable copy.
    """
    if os.path.exists(filepath):
        p = Path(filepath)
        backup = str(p.with_stem(p.stem + "-deprecated"))
        if os.path.exists(backup):
            send2trash(backup)
            print(f"已将旧备份移至垃圾桶: {backup}")
        os.rename(filepath, backup)
        return backup
    return None


def local_script_paths(text, default_section=None):
    """Relative script-path values of the active [Script] lines in text.

    URLs, absolute paths and paths climbing out of the profile directory are
    skipped: they have no counterpart inside v4/.
    """
    lines = text.splitlines()
    paths = []
    for line, section in zip(lines, compute_sections(lines, default_section)):
        if section != "Script" or line.lstrip().startswith(("#", ";", "//")):
            continue
        m = _SCRIPT_PATH_RE.search(line)
        if not m:
            continue
        path = (m.group(1) or m.group(2)).strip()
        if "://" in path or os.path.isabs(path) or ".." in Path(path).parts:
            continue
        if path not in paths:
            paths.append(path)
    return paths


def comment_line(line):
    """Add # [V5+] prefix to a line."""
    return f"# [V5+] {line}"


def extract_proxy_type(line):
    """Extract proxy type from a proxy definition line.

    Format: Name = type, host, port, params...
    Returns the type string (lowercase) or None.
    Proxy names may contain '#' (e.g. "Node #1"); commented lines are
    rejected by the explicit prefix check, not by the name character class.
    """
    if line.lstrip().startswith(("#", ";", "//")):
        return None
    m = re.match(r'^[^=]+=\s*(\w[\w-]*)', line)
    if m:
        return m.group(1).strip().lower()
    return None


@dataclass
class ProxyGroupLine:
    """Structured representation of a Surge Proxy Group definition line."""
    name: str
    group_type: str
    members: list             # raw tokens, quotes preserved
    options: list             # ordered list of (key, value) tuples
    inline_comment: str = ""  # trailing inline comment (e.g. " ; note"), preserved on rewrite


@dataclass
class FileState:
    """Intermediate state for one file during the three-phase conversion pipeline."""
    abs_path: str
    original: str                # raw file content
    converted: str               # content after direct-hit transforms (and later cascade)
    is_managed: bool
    default_section: str = None  # for files without explicit section headers
    is_abandoned: bool = False   # managed + changed → decided during analyze()
    output_written: bool = False # set during emit()
    output_path: str = None      # destination if written
    # Cascade fields (populated during Discover, consumed during Analyze)
    lines: list = field(default_factory=list)          # mutable working copy of converted
    sections: list = field(default_factory=list)       # per-line section name
    owned_proxies: set = field(default_factory=set)    # proxy names defined in this file
    owned_groups: set = field(default_factory=set)     # group names defined in this file
    deleted_names: set = field(default_factory=set)    # names removed (propagates cascade)
    self_deleted: set = field(default_factory=set)     # subset killed by THIS file's own line
    self_deleted_proxies: set = field(default_factory=set)  # [Proxy] lines deleted in this file
    self_deleted_groups: set = field(default_factory=set)   # [Proxy Group] lines deleted in this file


def parse_proxy_group_line(line):
    """Parse a Surge Proxy Group definition line.

    Returns a ProxyGroupLine or None if the line is not a group definition
    (comment, section header, empty line, etc.).
    """
    stripped = line.lstrip()
    if not stripped or stripped.startswith(("#", ";", "//")) or stripped.startswith("["):
        return None
    if "=" not in line:
        return None

    name_part, rest = line.split("=", 1)
    name = name_part.strip()
    if not name:
        return None

    rest_body, inline_comment = _split_inline_comment(rest)
    tokens = _split_top_level_commas(rest_body)
    if not tokens or not tokens[0]:
        return None

    group_type = tokens[0]
    members = []
    options = []
    for token in tokens[1:]:
        if not token:
            continue
        if "=" in token and not token.startswith('"'):
            key, value = token.split("=", 1)
            options.append((key.strip(), value.strip()))
        else:
            members.append(token)

    return ProxyGroupLine(
        name=name, group_type=group_type, members=members,
        options=options, inline_comment=inline_comment,
    )


def format_proxy_group_line(pgl):
    """Format a ProxyGroupLine back into a config line (stable round-trip)."""
    parts = [pgl.group_type]
    parts.extend(pgl.members)
    parts.extend(f"{k}={v}" for k, v in pgl.options)
    return f"{pgl.name} = " + ", ".join(parts) + pgl.inline_comment


# Known trailing options that can follow the policy in a rule line
RULE_TRAILING_OPTIONS = {
    "no-resolve",
    "force-remote-dns",
    "extended-matching",
    "dns-failed",
    "pre-matching",
}


def _split_top_level_commas(s):
    """Split a string by commas at depth 0, outside of balanced parentheses
    AND outside of double quotes (honoring `\\"` escapes inside quotes).

    Used for rule lines (AND/OR/NOT compound criteria wrapped in parens) and
    for proxy group member lists, where quoted names like "HK, Fast" must
    stay a single token.
    """
    parts = []
    depth = 0
    in_quote = False
    start = 0
    n = len(s)
    i = 0
    while i < n:
        ch = s[i]
        if ch == "\\" and in_quote and i + 1 < n:
            i += 2
            continue
        if ch == '"':
            in_quote = not in_quote
        elif in_quote:
            pass
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(s[start:i])
            start = i + 1
        i += 1
    parts.append(s[start:])
    return [p.strip() for p in parts]


def parse_include_list(line):
    """Parse a #!include line into a list of path/url entries, or None.

    Returns None if the line is not an #!include directive.
    """
    m = re.match(r'^\s*#!include\s+(.+)$', line)
    if not m:
        return None
    return [p.strip() for p in m.group(1).split(",") if p.strip()]


def format_include_list(entries):
    """Format a list of entries back into a #!include line.

    Returns None if the list is empty (caller should comment the whole line).
    """
    if not entries:
        return None
    return "#!include " + ", ".join(entries)


def _rule_policy_index(tokens):
    """Return the index of the policy among a rule line's top-level tokens,
    or 0 if none is found.

    Walks from the end, skipping known trailing option keywords and
    key=value option pairs; the first remaining token is the policy.
    """
    i = len(tokens) - 1
    while i > 0 and (tokens[i] in RULE_TRAILING_OPTIONS
                     or ("=" in tokens[i] and not tokens[i].startswith('"'))):
        i -= 1
    return i


def extract_rule_policy(line):
    """Return the policy target from a rule line, or None if not a rule."""
    stripped = line.lstrip()
    if not stripped or stripped.startswith(("#", ";", "//")) or stripped.startswith("["):
        return None
    body, _ = _split_inline_comment(stripped)
    tokens = _split_top_level_commas(body)
    i = _rule_policy_index(tokens)
    return tokens[i] if i > 0 else None


def remove_proxy_params(line, params_to_remove):
    """Remove specific key=value parameters from a proxy line (case-insensitive).

    Scans top-level commas outside double quotes (and before any trailing inline
    comment) so quoted values such as `password="alpha, block-quic=literal"` are
    never truncated. Returns (modified_line, list_of_removed_param_names).
    """
    if "=" not in line or not params_to_remove:
        return line, []
    lhs, rhs = line.split("=", 1)
    rhs_body, comment_suffix = _split_inline_comment(rhs)

    commas = _proxy_comma_positions(rhs_body)
    if not commas:
        return line, []

    params_lower = {p.lower() for p in params_to_remove}
    n = len(rhs_body)
    removed = []
    kept_chunks = [rhs_body[: commas[0]]]
    for idx, start in enumerate(commas):
        end = commas[idx + 1] if idx + 1 < len(commas) else n
        seg = rhs_body[start:end]
        token = seg[1:].strip()
        matched_param = None
        if "=" in token and not token.startswith('"'):
            key_lower = token.split("=", 1)[0].strip().lower()
            if key_lower in params_lower:
                matched_param = key_lower
        if matched_param is not None:
            if matched_param not in removed:
                removed.append(matched_param)
        else:
            kept_chunks.append(seg)

    if not removed:
        return line, []
    return lhs + "=" + "".join(kept_chunks) + comment_suffix, removed


def v5plus_only_proxy_reason(line):
    """Why an uncommented proxy line cannot exist in v4 at all, or None.

    Covers v5+ only proxy types, snell versions and ss encrypt-methods
    with no v4 equivalent.
    """
    proxy_type = extract_proxy_type(line)
    if proxy_type in V5PLUS_ONLY_PROXY_TYPES:
        return proxy_type
    if proxy_type == "ss":
        method = extract_proxy_option(line, "encrypt-method") or ""
        if method.lower().startswith(SS2022_METHOD_PREFIX):
            return f"ss encrypt-method={method}"
    if proxy_type == "snell":
        m = _SNELL_VERSION_RE.search(line)
        if m and int(m.group(1)) > SNELL_MAX_V4_VERSION:
            return f"snell version={m.group(1)}"
    return None


def _replace_group(regex, line, value):
    """Replace regex group 1 of its first match with value (no match: as is)."""
    m = regex.search(line)
    return line if m is None else line[:m.start(1)] + value + line[m.end(1):]


def parse_legacy_server(entry):
    """One servers entry → (host, port or None for any port); None if malformed.

    `host`, `host:port`, `[addr]`, `[addr]:port`. Without brackets, an entry
    with several colons is a bare IPv6 literal and names only a host.
    """
    if entry.startswith("["):
        host, sep, rest = entry[1:].partition("]")
        port = rest[1:] if rest.startswith(":") else None
        ok = sep and host and (not rest or _is_port(port))
        return (host, port) if ok else None
    if entry.count(":") != 1:
        return (entry, None)
    host, port = entry.split(":")
    return (host, port) if host and _is_port(port) else None


def _is_port(value):
    return bool(value) and value.isascii() and value.isdigit()


def snell_legacy_fields(line, legacy):
    """The override fields that apply to this node, or None.

    Without a servers selector the whole file's override applies; with one,
    only a node whose server field (and port field, when the entry gives a
    port) literally matches a listed entry gets it.
    """
    if not legacy:
        return None
    fields = {k: v for k, v in legacy.items() if k != SNELL_LEGACY_SERVERS_KEY}
    servers = legacy.get(SNELL_LEGACY_SERVERS_KEY)
    if servers is None:
        return fields
    host = _SNELL_LEGACY_FIELD_RES["server"].search(line)
    port = _SNELL_LEGACY_FIELD_RES["port"].search(line)
    node = (host and host.group(1), port and port.group(1))
    hit = any(node[0] == h and p in (None, node[1])
              for h, p in filter(None, map(parse_legacy_server, servers.split())))
    return fields if hit else None


def snell_legacy_line(line, fields):
    """Point a snell version=6+ node at the server's v4-compatible instance:
    version becomes 4 and each overridden field takes its value."""
    line = _replace_group(_SNELL_VERSION_RE, line, "4")
    for key, value in fields.items():
        line = _replace_group(_SNELL_LEGACY_FIELD_RES[key], line, value)
    return line


def transform_proxy_line(line, stats, filename, line_num, section, legacy=None):
    """Transform a single proxy line in [Proxy] section.

    legacy: this file's snell override ({field: value}, plus an optional
    servers selector) or None. Only field names ever reach the change log,
    never values.
    """
    proxy_type = extract_proxy_type(line)
    if not proxy_type:
        return line

    name = line.split('=', 1)[0].strip()

    # Surge ignores [Proxy] entries redefining the built-in DIRECT policy
    # (case-sensitive, quoted or unquoted); leave them untouched so they never
    # dirty a clean file or pollute deletion sets.
    if unquote(name) == "DIRECT":
        return line

    # Comment out proxies v4 cannot use (v5+ only types, snell version=6+),
    # unless the file's server keeps a v4-compatible snell instance.
    reason = v5plus_only_proxy_reason(line)
    fields = snell_legacy_fields(line, legacy) if reason and proxy_type == "snell" else None
    if fields:
        line = snell_legacy_line(line, fields)
        stats.count_params(filename, 1 + len(fields))
        stats.add_change(filename, line_num, section, f"{reason} → version=4",
                         f"{name} (旧版实例: {', '.join(fields)})")
        reason = None
        v5plus_params = V5PLUS_ONLY_PROXY_PARAMS | SNELL_V6_ONLY_PARAMS
    else:
        v5plus_params = V5PLUS_ONLY_PROXY_PARAMS
    if reason:
        stats.count_commented(filename)
        stats.add_change(filename, line_num, section, "注释", f"{name} ({reason})")
        return comment_line(line)

    modified = line

    # Snell version=5 → version=4
    if proxy_type == "snell":
        new, n = re.subn(r'version\s*=\s*5\b', 'version=4', modified)
        if n:
            modified = new
            stats.count_params(filename, n)
            stats.add_change(filename, line_num, section, "version=5 → version=4", name)

    # shadow-tls-version=3 → shadow-tls-version=2
    new, n = re.subn(r'shadow-tls-version\s*=\s*3\b', 'shadow-tls-version=2', modified)
    if n:
        modified = new
        stats.count_params(filename, n)
        stats.add_change(filename, line_num, section, "shadow-tls-version=3 → 2", name)

    # Remove v5+ only parameters
    modified, removed = remove_proxy_params(modified, v5plus_params)
    stats.count_params(filename, len(removed))
    for param in removed:
        stats.add_change(filename, line_num, section, "移除参数", f"{param} ({name})")

    return modified


def is_proxy_definition(body):
    """Strictly check that body is a complete proxy definition:
    name = type, host, port[, key=value...] with a known host/port type.

    Used to tell commented-out nodes from free-form comment text, so it
    rejects anything it cannot fully account for. Strips any trailing Surge
    inline comment on the RHS before validating tokens.
    """
    if "=" not in body:
        return False
    name, rest = body.split("=", 1)
    if not name.strip():
        return False
    rest_body, _ = _split_inline_comment(rest)
    tokens = _split_proxy_commas(rest_body)
    if len(tokens) < 3 or tokens[0].lower() not in HOST_PORT_PROXY_TYPES:
        return False
    host, port = tokens[1], tokens[2]
    if not host or "=" in host or " " in host or not port.isdigit():
        return False
    return all(re.match(r'^[\w-]+\s*=', t) for t in tokens[3:])


def transform_commented_proxy_line(line, stats, filename, line_num, section):
    """Apply the proxy-line transforms to a commented-out node, keeping the
    comment prefix verbatim, so uncommenting it in v4 yields a v4-valid node.

    Free-form comments, converter tags and nodes v4 cannot use (v5+ only
    types, snell version=6+: already disabled; a "# [V5+]" tag on top would
    add nothing) are returned unchanged.
    """
    if line.startswith(("# [V5+] ", CASCADE_TAG)):
        return line
    m = _COMMENT_PREFIX_RE.match(line)
    if not m:
        return line
    prefix, body = line[:m.end()], line[m.end():]
    if not is_proxy_definition(body) or v5plus_only_proxy_reason(body):
        return line
    return prefix + transform_proxy_line(body, stats, filename, line_num, section)


def transform_proxy_group_line(line, stats, filename, line_num, section):
    """Transform a single line in [Proxy Group] section.

    Only direct hits (smart → url-test). policy-path reference rewriting
    happens later in Pipeline._rewrite_references, once every sub-file's
    final converted/abandoned status is known.
    """
    if line.lstrip().startswith(("#", ";", "//")):
        return line

    modified = line

    # smart → url-test
    m = re.match(r'^([^=]+=\s*)smart\b(.*)', modified)
    if m:
        name = line.split('=', 1)[0].strip()
        modified = m.group(1) + "url-test" + m.group(2)
        stats.count_params(filename)
        stats.add_change(filename, line_num, section, "smart → url-test", name)

    return modified


def transform_rule_line(line, stats, filename, line_num, section):
    """Transform a single line in [Rule] section."""
    stripped = line.lstrip()
    if stripped.startswith(("#", ";", "//")):
        return line

    for rule_type in V5PLUS_ONLY_RULE_TYPES:
        if stripped.startswith(rule_type + ","):
            stats.count_commented(filename)
            stats.add_change(filename, line_num, section, "注释", stripped)
            return comment_line(line)

    # v5+ only rule types nested inside AND/OR/NOT compound criteria,
    # e.g. AND,((DOMAIN-WILDCARD,*bar*),(DEST-PORT,443)),DIRECT
    if _V5PLUS_NESTED_RULE_RE.search(stripped):
        stats.count_commented(filename)
        stats.add_change(filename, line_num, section, "注释", stripped)
        return comment_line(line)

    # Strip v5+ only options after the policy, e.g.
    # RULE-SET,<url>,REJECT,extended-matching → RULE-SET,<url>,REJECT
    rule_body, inline_cmt = _split_inline_comment(stripped)
    tokens = _split_top_level_commas(rule_body)
    i = _rule_policy_index(tokens)
    if i == 0:
        return line
    options = tokens[i + 1:]
    removed = [t for t in options if t in V5PLUS_ONLY_RULE_OPTIONS]
    if not removed:
        return line
    kept = tokens[:i + 1] + [t for t in options if t not in V5PLUS_ONLY_RULE_OPTIONS]
    rule = ",".join(kept)
    stats.count_params(filename, len(removed))
    for opt in removed:
        stats.add_change(filename, line_num, section, "移除参数", f"{opt} ({rule})")
    return line[:len(line) - len(stripped)] + rule + inline_cmt


def transform_general_line(line, stats, filename, line_num, section):
    """Transform a single line in [General] section."""
    stripped = line.lstrip()
    if stripped.startswith(("#", ";", "//")):
        return line

    for param in V5PLUS_ONLY_GENERAL_PARAMS:
        if re.match(rf'^{re.escape(param)}\s*=', stripped):
            stats.count_commented(filename)
            stats.add_change(filename, line_num, section, "注释", param)
            return comment_line(line)

    return line


def convert_content(content, base_dir, stats, processed_files, default_section=None, filename="",
                    legacy=None):
    """Convert configuration content from v5+ to v4 format (direct hits only).

    Args:
        base_dir, processed_files: kept for signature compatibility; sub-file
                         discovery and reference rewriting now live in Pipeline.
        default_section: If set, treat lines before any [Section] header
                         as belonging to this section. Used for included files
                         that lack section headers.
        legacy: this file's snell override, see transform_proxy_line.

    Returns the converted content string.
    """
    lines = content.splitlines()
    result = []
    current_section = default_section
    in_v5plus_only_section = False

    for line_num, line in enumerate(lines, 1):
        stripped = line.strip()

        # Detect section headers (allowing trailing inline comments like `[Ruleset X] ; note`)
        header_body, _ = _split_inline_comment(stripped)
        section_match = re.match(r'^\[(.+)\]$', header_body.strip())
        if section_match:
            section_name = section_match.group(1)
            if is_v5plus_only_section(section_name):
                in_v5plus_only_section = True
                current_section = section_name
                stats.count_commented(filename)
                stats.add_change(filename, line_num, current_section, "注释段", f"[{section_name}]")
                result.append(comment_line(line))
                continue
            else:
                in_v5plus_only_section = False
                current_section = section_name
                result.append(line)
                continue

        # If inside a v5+ only section, comment everything
        if in_v5plus_only_section:
            if stripped:  # Don't comment empty lines
                stats.count_commented(filename)
                result.append(comment_line(line))
            else:
                result.append(line)
            continue

        # Comments and #!include directives pass through untouched here.
        # Include reference rewriting happens later in the pipeline
        # (Pipeline._rewrite_references), once sub-file outcomes are known.
        # Commented-out nodes ("#", ";" or "//" in [Proxy]) never decide
        # whether a file needs conversion; they are rewritten only in files
        # that get emitted anyway (Pipeline._convert_commented_proxies).
        if stripped.startswith(("#", ";", "//")):
            result.append(line)
            continue

        # Apply section-specific transformations
        if current_section == "General":
            result.append(transform_general_line(line, stats, filename, line_num, current_section))
        elif current_section == "Proxy":
            result.append(transform_proxy_line(
                line, stats, filename, line_num, current_section, legacy))
        elif current_section == "Proxy Group":
            result.append(transform_proxy_group_line(line, stats, filename, line_num, current_section))
        elif current_section == "Rule":
            result.append(transform_rule_line(line, stats, filename, line_num, current_section))
        else:
            result.append(line)

    joined = "\n".join(result)
    if content.endswith("\n"):
        joined += "\n"
    return joined


class Pipeline:
    """Three-phase converter: discover → analyze → emit.

    The pipeline owns the dict of FileState for the root file and all
    recursively-discovered dependencies. Analyze and emit iterate over this
    shared dict — this is what makes cross-file cascade cleanup possible.
    """

    def __init__(self, stats, processed_files=None, snell_legacy=None):
        self.stats = stats
        self.snell_legacy = snell_legacy or {}  # source basename → {field: value}
        self.files = {}  # abs_path → FileState (insertion order = discovery order)
        self.processed_files = processed_files if processed_files is not None else {}
        self.abandoned_files = set()    # absolute paths of managed files we refused
        self.global_deleted = set()     # union of all names deleted anywhere
        self.reachable = set()          # final root-reachable set, settled by analyze()
        self.emitting = set()           # files that get a -v4 copy, settled by analyze()
        self._full_files = set()        # files ever reached in "full" mode

    def discover(self, input_path, default_section=None):
        """Read a file, apply direct v5+ hits, and recurse into dependencies.

        No decisions are made here beyond the direct-hit transforms —
        abandonment and reference rewriting are analyze-phase concerns,
        because cascade mutations can change a file's status after discovery.

        Returns the FileState for this file, or None if not a valid /
        readable file. Idempotent: calling twice on the same path returns
        the cached state.
        """
        abs_path = os.path.abspath(input_path)
        if abs_path in self.files:
            return self.files[abs_path]
        if not os.path.isfile(abs_path):
            return None

        try:
            # utf-8-sig: strip a leading BOM, which would otherwise defeat
            # #!MANAGED-CONFIG detection and first-line section headers.
            with open(abs_path, "r", encoding="utf-8-sig") as f:
                original = f.read()
        except (OSError, UnicodeDecodeError) as e:
            print(f"错误: 无法读取文件: {abs_path} ({e})", file=sys.stderr)
            return None

        state = FileState(
            abs_path=abs_path,
            original=original,
            converted=original,  # placeholder; replaced after convert_content
            is_managed=is_managed_config(original),
            default_section=default_section,
        )
        self.files[abs_path] = state

        base_dir = os.path.dirname(abs_path)
        basename = os.path.basename(abs_path)
        state.converted = convert_content(
            original, base_dir, self.stats, self.processed_files,
            default_section=default_section,
            filename=basename,
            legacy=self.snell_legacy.get(basename),
        )

        # Populate cascade fields: split into mutable lines, sectionize, and
        # catalog owned proxy / group names. Seed deleted_names with any
        # v5+ proxy whose definition just got commented by direct-hit pass.
        orig_lines = state.original.splitlines()
        state.lines = state.converted.splitlines()
        state.sections = compute_sections(state.lines, default_section, orig_lines=orig_lines)
        for i, line in enumerate(state.lines):
            section = state.sections[i]
            if section == "Proxy":
                if line.startswith("# [V5+] ") and (i >= len(orig_lines) or line != orig_lines[i]):
                    raw = line[len("# [V5+] "):]
                    if "=" in raw:
                        name = raw.split("=", 1)[0].strip()
                        if name:
                            deleted_name = unquote(name)
                            if deleted_name not in BUILTIN_POLICIES:
                                state.deleted_names.add(deleted_name)
                                state.self_deleted.add(deleted_name)
                                state.self_deleted_proxies.add(deleted_name)
                elif not line.lstrip().startswith(("#", ";", "//")) and "=" in line:
                    name = line.split("=", 1)[0].strip()
                    if name:
                        proxy_name = unquote(name)
                        if proxy_name not in BUILTIN_POLICIES:
                            state.owned_proxies.add(proxy_name)
            elif section == "Proxy Group":
                if not line.lstrip().startswith(("#", ";", "//")) and "=" in line:
                    name = line.split("=", 1)[0].strip()
                    if name:
                        group_name = unquote(name)
                        if group_name not in BUILTIN_POLICIES:
                            state.owned_groups.add(group_name)

        # Recurse into local #!include and policy-path references so every
        # transitively referenced file lives in the shared FileState dict.
        # policy-path detection is STRUCTURED (parse_proxy_group_line) — a
        # whole-line regex would also match inside quoted member names like
        # "policy-path=nodes.conf, Fast", which are identifiers, not refs.
        for i, line in enumerate(state.lines):
            stripped = line.lstrip()
            if stripped.startswith("#!include"):
                for entry in parse_include_list(line) or []:
                    self._discover_ref(base_dir, entry, state.sections[i])
            elif state.sections[i] == "Proxy Group" and not stripped.startswith(("#", ";", "//")):
                pgl = parse_proxy_group_line(line)
                if pgl is None:
                    continue
                for key, value in pgl.options:
                    if key == "policy-path":
                        # policy-path always references proxy list files
                        self._discover_ref(base_dir, unquote(value.strip()), "Proxy")

        return state

    def _discover_ref(self, base_dir, ref, default_section):
        """Discover one local reference; URLs and missing files are ignored."""
        if ref.startswith("http://") or ref.startswith("https://"):
            return
        abs_path = os.path.normpath(os.path.join(base_dir, ref))
        if os.path.isfile(abs_path):
            self.discover(abs_path, default_section=default_section)

    def _pending_change(self, state, mode="full"):
        """True if the file's loaded section(s) differ from its original content.

        When a file is imported solely via policy-path ("proxy" mode), Surge
        loads ONLY its [Proxy] section, so changes inside unloaded sections
        (e.g. [Ruleset ...]) must not trigger profile emission.
        """
        if mode == "proxy":
            orig_lines = state.original.splitlines()
            return any(
                cur != orig
                for cur, orig, sec in zip(state.lines, orig_lines, state.sections)
                if sec == "Proxy"
            )
        return _serialize_lines(state.lines, state.original) != state.original

    def _live_local_refs(self, state):
        """(abs_path, kind, section) for local files referenced by live
        (non-commented) #!include / policy-path lines, resolved against the
        file's directory.

        `kind` is "include" or "policy-path"; `section` is the section the
        reference line sits in. The two kinds are NOT interchangeable:
        #!include merges the referenced file textually — every section of it
        joins the profile — whereas policy-path imports only the [Proxy]
        section ("if the content contains a [Proxy] section, the policies in
        that section are used", Surge manual, Policy Including). Callers that
        care which definitions actually reach the output must tell them apart.

        Recomputed from current lines each call, so entries already stripped
        by abandoned-reference cleanup no longer count.
        """
        refs = []
        base_dir = os.path.dirname(state.abs_path)
        for i, line in enumerate(state.lines):
            stripped = line.lstrip()
            if stripped.startswith("#!include"):
                for entry in parse_include_list(line) or []:
                    if not entry.startswith(("http://", "https://")):
                        refs.append((
                            os.path.normpath(os.path.join(base_dir, entry)),
                            "include", state.sections[i]))
            elif state.sections[i] == "Proxy Group" and not stripped.startswith(("#", ";", "//")):
                pgl = parse_proxy_group_line(line)
                if pgl is None:
                    continue
                for key, value in pgl.options:
                    if key == "policy-path":
                        raw_path = unquote(value.strip())
                        if not raw_path.startswith(("http://", "https://")):
                            refs.append((
                                os.path.normpath(os.path.join(base_dir, raw_path)),
                                "policy-path", state.sections[i]))
        return refs

    def _reachable_modes(self):
        """abs_path → import mode, for every file the profile actually loads.

        Two modes, propagated along the reference edges:
          "full"  — the whole file joins the profile: the root itself, and
                    anything a "full" file pulls in with #!include.
                    (Explicit converter contract preserved for compatibility
                    with existing whole-file #!include tests such as
                    test_included_file_groups_stay_live and
                    TestCrossFileDirectHitCascade; section-scoped detached
                    profile loading is intentionally out of scope.)
          "proxy" — only the [Proxy] section is used: anything reached by a
                    policy-path edge (Surge manual, Policy Including).

        A "proxy" file's other sections do not exist as far as the profile is
        concerned, so references sitting in them are NOT walked — Surge cannot
        reach those files either, and names defined there never load. This is
        what makes reachability mean "imported" rather than "mentioned
        somewhere", at any depth.

        Reaching a file both ways is normal; "full" wins and the file is
        re-walked so the wider edge set is explored.
        """
        modes = {}
        root_abs = next(iter(self.files))
        if self.files[root_abs].is_abandoned:
            return modes
        stack = [(root_abs, "full")]
        while stack:
            cur, mode = stack.pop()
            if modes.get(cur) == "full" or modes.get(cur) == mode:
                continue
            modes[cur] = mode
            for ref, kind, section in self._live_local_refs(self.files[cur]):
                if mode == "proxy" and section != "Proxy":
                    continue
                sub = self.files.get(ref)
                if sub is None or sub.is_abandoned:
                    continue
                sub_mode = "full" if (mode == "full" and kind == "include") else "proxy"
                stack.append((ref, sub_mode))
        return modes

    def _compute_reachable(self):
        """Files reachable from the root through live (non-commented,
        non-stripped) references of non-abandoned files.

        NOT the same thing as "not abandoned": a normal sub-file whose only
        parent is an abandoned managed config is unreachable — it won't be
        emitted, so names it defines don't exist in the output.
        """
        return set(self._reachable_modes())

    def _live_name_counts(self, modes):
        """Return `(global_counts, proxy_counts)` Counters of surviving
        definitions for `modes`.

        Surge distinguishes two visibility scopes:
          - `global_counts`: definitions from `"full"` files (root + `#!include`).
            Visible everywhere — including top-level `[Proxy]` `underlying-proxy`,
            `[Proxy Group]`, and `[Rule]`.
          - `proxy_counts`: `global_counts` plus `[Proxy]` entries from `"proxy"`
            (`policy-path`) files. Surge keeps `policy-path` nodes in an external
            pool that can satisfy `underlying-proxy` inside `policy-path` files,
            but NOT top-level static `underlying-proxy` or `[Rule]` targets.

        Maintaining per-name counts lets per-line cascade updates decrement and
        test liveness in O(1) without rescanning the reachability graph.
        """
        global_counts = Counter()
        proxy_counts = Counter()
        for abs_path, mode in modes.items():
            state = self.files[abs_path]
            if state.is_abandoned:
                continue
            surviving_proxies = state.owned_proxies - state.self_deleted_proxies
            if mode == "full":
                for name in surviving_proxies:
                    global_counts[name] += 1
                    proxy_counts[name] += 1
                for name in state.owned_groups - state.self_deleted_groups:
                    global_counts[name] += 1
                    proxy_counts[name] += 1
            else:
                for name in surviving_proxies:
                    proxy_counts[name] += 1
        return global_counts, proxy_counts

    def _emitting(self):
        """Files that get a -v4 copy in v4/: all-or-nothing over the profile.

        v4/ must be self-contained — references inside it are bare -v4 names
        — so once anything in the loaded profile needs conversion, every file
        it loads is emitted, unchanged ones as verbatim copies. Emitting only
        the changed ones would leave the root pointing at `x.dconf` inside
        v4/, where no such file exists. If nothing needs conversion, nothing
        is emitted.

        Shared by the abandonment loop and the reference-rewrite pass: a
        managed file in this set would need a -v4 copy that Surge's refresh
        overwrites, so it is abandoned BEFORE any rewrite happens.
        """
        reachable = self._reachable_modes()
        if not any(self._pending_change(self.files[p], mode) for p, mode in reachable.items()):
            return set()
        return set(reachable)

    def analyze(self):
        """Cross-file cascade: abandonment, deleted-name propagation, and
        per-file cleanup, iterated to a global fixpoint.

        Abandonment (managed file + any change) can arise from direct hits
        OR from cascade mutations. Abandoning a file removes its names from
        the global namespace, which can cascade further and dirty additional
        managed files — so the whole sequence loops until no new file gets
        abandoned. Only then are include / policy-path references rewritten,
        when every file's final status is known.
        """
        while True:
            # 1. Abandon any managed file that would need a -v4 copy (see
            # _emitting). A -v4 copy of a managed profile would be
            # overwritten by Surge's periodic refresh, so it must never be
            # written. Its discarded names vanish from the global namespace.
            # Re-evaluated per file: one abandonment can make another
            # managed file unreachable, and unreachable is not abandoned.
            for state in self.files.values():
                if state.is_managed and not state.is_abandoned and state.abs_path in self._emitting():
                    abandoned_mode = self._reachable_modes().get(state.abs_path, "full")
                    state.is_abandoned = True
                    self.abandoned_files.add(state.abs_path)
                    self.global_deleted |= state.owned_proxies
                    if abandoned_mode == "full":
                        self.global_deleted |= state.owned_groups
                    self.global_deleted |= state.deleted_names

            # 2. Merge direct-hit deletions from reachable files into
            # global_deleted, then seed every reachable non-abandoned file
            # according to its visibility scope (`global_live` for "full" files,
            # `proxy_live` for "proxy" files).
            modes = self._reachable_modes()
            self._full_files |= {p for p, m in modes.items() if m == "full"}
            for abs_path in modes:
                state = self.files[abs_path]
                if not state.is_abandoned:
                    self.global_deleted |= state.deleted_names
            global_counts, proxy_counts = self._live_name_counts(modes)
            global_live = BUILTIN_POLICIES | {n for n, c in global_counts.items() if c > 0}
            proxy_live = BUILTIN_POLICIES | {n for n, c in proxy_counts.items() if c > 0}
            for abs_path, mode in modes.items():
                state = self.files[abs_path]
                if state.is_abandoned:
                    continue
                live = global_live if mode == "full" else proxy_live
                state.deleted_names = (state.deleted_names | self.global_deleted) - live

            # 2a. Strip policy-path options pointing at abandoned files (only in
            # files whose [Proxy Group] section is actually loaded).
            for abs_path, mode in modes.items():
                state = self.files[abs_path]
                if state.is_abandoned or mode != "full":
                    continue
                self._strip_abandoned_policy_paths(state, modes, global_counts, proxy_counts)

            # 2b. Strip #!include entries pointing at abandoned files.
            for abs_path, mode in modes.items():
                state = self.files[abs_path]
                if state.is_abandoned:
                    continue
                self._strip_abandoned_includes(state, mode=mode)

            # 3. Fixpoint across reachable non-abandoned files: respect each
            # file's import mode so policy-path-only files ("proxy" mode) only
            # cascade [Proxy] lines and never propagate unloaded [Proxy Group]
            # deletions into the profile.
            changed = True
            while changed:
                changed = False
                modes = self._reachable_modes()
                self._full_files |= {p for p, m in modes.items() if m == "full"}
                global_counts, proxy_counts = self._live_name_counts(modes)
                for abs_path, mode in modes.items():
                    state = self.files[abs_path]
                    if state.is_abandoned:
                        continue
                    before = set(state.deleted_names)
                    self._cascade_single_file(state, mode, global_counts, proxy_counts)
                    new_deletions = state.deleted_names - before
                    if new_deletions:
                        self.global_deleted |= new_deletions
                        for other_abs, other_mode in modes.items():
                            other = self.files[other_abs]
                            if other is state or other.is_abandoned:
                                continue
                            other_counts = global_counts if other_mode == "full" else proxy_counts
                            other.deleted_names |= {
                                n for n in new_deletions
                                if n not in BUILTIN_POLICIES and other_counts[n] <= 0
                            }
                        changed = True

            # 3b. Withdraw names defined only in unreachable subtrees. A
            # non-abandoned file whose every path from the root runs through
            # an abandoned file is never emitted — names it defines don't
            # exist in the output, so references to them must cascade too.
            # New withdrawals need another full round (seed + strip + cascade).
            self.reachable = self._compute_reachable()
            new_withdrawn = set()
            for state in self.files.values():
                if state.is_abandoned or state.abs_path in self.reachable:
                    continue
                names = state.owned_proxies | state.deleted_names
                if state.abs_path in self._full_files:
                    names |= state.owned_groups
                new_withdrawn |= names - self.global_deleted
            if new_withdrawn:
                self.global_deleted |= new_withdrawn
                continue

            # 4. If the cascade just put a managed file into the emitting set
            # (the profile became dirty, or the file itself changed), its
            # abandonment must be processed by another round; otherwise
            # we're stable.
            emitting = self._emitting()
            if not any(
                s.is_managed and not s.is_abandoned and s.abs_path in emitting
                for s in self.files.values()
            ):
                break

        # 5. Settle the emitting set, then rewrite include / policy-path
        # references to -v4 names. Settled BEFORE the rewrite: afterwards
        # references name -v4 files, and reachability can't be recomputed.
        self.emitting = self._emitting()
        self._rewrite_references()

        # 6. Convert commented-out nodes in emitted files, then re-serialize
        # converted content from mutated lines. Done after every decision so
        # a comment alone never dirties a file (or abandons a managed one).
        for state in self.files.values():
            if state.is_abandoned:
                continue
            if state.abs_path in self.emitting:
                self._convert_commented_proxies(state)
            state.converted = _serialize_lines(state.lines, state.original)

    def _convert_commented_proxies(self, state):
        """Give commented-out [Proxy] nodes the same transforms as live ones,
        so uncommenting a node in the v4 copy yields a v4-valid line."""
        basename = os.path.basename(state.abs_path)
        for i, line in enumerate(state.lines):
            if state.sections[i] == "Proxy":
                state.lines[i] = transform_commented_proxy_line(
                    line, self.stats, basename, i + 1, "Proxy")

    def _rewrite_references(self):
        """Point include / policy-path references at the -v4 names of files
        that will actually be emitted, recording each rewrite in the
        per-file change detail."""
        for state in self.files.values():
            if state.is_abandoned:
                continue
            base_dir = os.path.dirname(state.abs_path)
            basename = os.path.basename(state.abs_path)
            for i, line in enumerate(state.lines):
                new_line, notes = self._rewrite_line_refs(line, state.sections[i], base_dir)
                if new_line != line:
                    state.lines[i] = new_line
                    for note in notes:
                        self.stats.add_change(
                            basename, i + 1, state.sections[i] or "-", "引用改写", note)

    def _rewrite_line_refs(self, line, section, base_dir):
        """Rewrite one line's local references to -v4 names.

        Returns (new_line, notes). policy-path handling is STRUCTURED
        (parse_proxy_group_line options only) — quoted member names that
        merely contain "policy-path=" are identifiers and must stay intact.
        """
        notes = []
        stripped = line.lstrip()
        if stripped.startswith("#!include"):
            entries = parse_include_list(line)
            if not entries:
                return line, notes
            new_entries = []
            for entry in entries:
                if not entry.startswith(("http://", "https://")):
                    abs_path = os.path.normpath(os.path.join(base_dir, entry))
                    if abs_path in self.emitting:
                        new_entries.append(make_v4_relname(entry))
                        notes.append(f"{entry} → {make_v4_relname(entry)}")
                        continue
                new_entries.append(entry)
            if not notes:
                return line, notes
            return _preserve_indent(line, format_include_list(new_entries)), notes

        if section == "Proxy Group" and not stripped.startswith(("#", ";", "//")):
            pgl = parse_proxy_group_line(line)
            if pgl is None:
                return line, notes
            new_options = []
            for key, value in pgl.options:
                if key == "policy-path":
                    raw_path = unquote(value.strip())
                    if not raw_path.startswith(("http://", "https://")):
                        abs_path = os.path.normpath(os.path.join(base_dir, raw_path))
                        if abs_path in self.emitting:
                            v4_val = _format_policy_path_value(make_v4_relname(raw_path), value)
                            new_options.append((key, v4_val))
                            notes.append(f"policy-path={value} → policy-path={v4_val}")
                            continue
                new_options.append((key, value))
            if not notes:
                return line, notes
            pgl.options = new_options
            return _preserve_indent(line, format_proxy_group_line(pgl)), notes

        return line, notes

    def _cascade_single_file(self, state, mode="full", global_counts=None, proxy_counts=None):
        """Fixpoint: cascade deleted proxies/groups through underlying-proxy,
        Proxy Group members, and multi-group include-other-group; then comment
        out Rule lines pointing at deleted policies.

        In "proxy" mode (imported solely via policy-path), Surge loads only
        [Proxy], so [Proxy Group] and [Rule] lines in this file are ignored.
        """
        basename = os.path.basename(state.abs_path)
        if global_counts is None or proxy_counts is None:
            global_counts, proxy_counts = self._live_name_counts(self._reachable_modes())
        counts = global_counts if mode == "full" else proxy_counts

        changed = True
        while changed:
            changed = False
            for i, line in enumerate(state.lines):
                section = state.sections[i]
                stripped = line.lstrip()
                if not stripped or stripped.startswith(("#", ";", "//")):
                    continue

                if section == "Proxy":
                    if "=" not in line:
                        continue
                    name = line.split("=", 1)[0].strip()
                    deleted_name = unquote(name)
                    # Surge ignores [Proxy] redefinitions of built-in DIRECT.
                    if deleted_name == "DIRECT":
                        continue
                    # Static file-level cascade for v4 [Proxy]-level underlying-proxy.
                    # Scope boundary: does not resolve per-group external-policy-modifier
                    # overrides (which would require cloning shared policy-path files and
                    # break the 1-to-1 output layout).
                    underlying = extract_proxy_option(line, "underlying-proxy")
                    if underlying and underlying in state.deleted_names:
                        state.lines[i] = CASCADE_TAG + stripped
                        if (
                            deleted_name in state.owned_proxies
                            and deleted_name not in state.self_deleted_proxies
                        ):
                            if mode == "full":
                                global_counts[deleted_name] -= 1
                            proxy_counts[deleted_name] -= 1
                        state.self_deleted.add(deleted_name)
                        state.self_deleted_proxies.add(deleted_name)
                        if deleted_name not in BUILTIN_POLICIES and counts[deleted_name] <= 0:
                            state.deleted_names.add(deleted_name)
                        self.stats.count_commented(basename)
                        self.stats.add_change(
                            basename, i + 1, "Proxy", "级联注释",
                            f"{name} (underlying-proxy={underlying})")
                        changed = True
                    continue

                if mode != "full" or section != "Proxy Group":
                    continue
                pgl = parse_proxy_group_line(line)
                if pgl is None:
                    continue

                # Note: group-level underlying-proxy is a Surge iOS 5.22+ / Mac 6.9+
                # feature (not v4 syntax) and is intentionally not rewritten or
                # cascaded here; only v4 [Proxy]-level underlying-proxy is handled above.
                original_members = list(pgl.members)
                pgl.members = [
                    m for m in original_members
                    if unquote(m) not in state.deleted_names
                ]
                # include-other-group may name multiple comma-separated groups
                original_options = list(pgl.options)
                new_options = []
                removed_opt_tokens = []
                for k, v in original_options:
                    if k == "include-other-group":
                        groups = parse_include_other_group(v)
                        kept = [g for g in groups if g not in state.deleted_names]
                        dropped = [g for g in groups if g in state.deleted_names]
                        if not dropped:
                            new_options.append((k, v))
                        elif kept:
                            new_options.append((k, format_include_other_group(kept, v)))
                            removed_opt_tokens.append(f"{k}:{', '.join(dropped)}")
                        else:
                            removed_opt_tokens.append(f"{k}={v}")
                    else:
                        new_options.append((k, v))
                pgl.options = new_options
                removed_tokens = (
                    [m for m in original_members if m not in pgl.members]
                    + removed_opt_tokens
                )
                if not removed_tokens:
                    continue  # D6: pre-existing empty groups left alone
                if has_effective_members(pgl, state.deleted_names, abandoned_basenames=set()):
                    new_line = _preserve_indent(line, format_proxy_group_line(pgl))
                    if new_line != line:
                        state.lines[i] = new_line
                        self.stats.add_change(
                            basename, i + 1, "Proxy Group", "级联移除成员",
                            f"{pgl.name}: {', '.join(removed_tokens)}")
                        changed = True
                else:
                    # Tag the REFORMATTED (post-cleanup) line so the cascade
                    # comment shows the group in its cleaned state.
                    reformatted = _preserve_indent(line, format_proxy_group_line(pgl))
                    state.lines[i] = CASCADE_TAG + reformatted.lstrip()
                    deleted_name = unquote(pgl.name)
                    if (
                        deleted_name in state.owned_groups
                        and deleted_name not in state.self_deleted_groups
                    ):
                        global_counts[deleted_name] -= 1
                        proxy_counts[deleted_name] -= 1
                    state.self_deleted.add(deleted_name)
                    state.self_deleted_groups.add(deleted_name)
                    if deleted_name not in BUILTIN_POLICIES and counts[deleted_name] <= 0:
                        state.deleted_names.add(deleted_name)
                    self.stats.count_commented(basename)
                    self.stats.add_change(basename, i + 1, "Proxy Group", "级联注释", pgl.name)
                    changed = True

        # Post-fixpoint: comment out Rule lines whose policy is now deleted.
        # Rules are leaf nodes — no secondary cascade can come from here.
        # Per existing converter contract (see TestFinalRuleCascade), a FINAL
        # rule targeting a deleted policy is commented with CASCADE_TAG and
        # still emitted for user review rather than aborting export.
        if mode != "full":
            return
        for i, line in enumerate(state.lines):
            if state.sections[i] != "Rule":
                continue
            if line.lstrip().startswith(("#", ";", "//")):
                continue
            policy = extract_rule_policy(line)
            if policy is None:
                continue
            if unquote(policy) in state.deleted_names:
                state.lines[i] = CASCADE_TAG + line.lstrip()
                self.stats.count_commented(basename)
                self.stats.add_change(basename, i + 1, "Rule", "级联注释", line.strip())

    def _strip_abandoned_policy_paths(self, state, modes, global_counts, proxy_counts):
        """Remove policy-path=<abandoned> options from Proxy Group lines.

        If a group becomes empty after the strip (no explicit members, no
        include-all-proxies, no other valid policy-path), tag it cascade
        and propagate the group name to global_deleted AND every other
        file's deleted_names so the downstream fixpoint sees it.
        """
        abandoned_basenames = {os.path.basename(p) for p in self.abandoned_files}
        if not abandoned_basenames:
            return
        for i, line in enumerate(state.lines):
            if state.sections[i] != "Proxy Group":
                continue
            if line.lstrip().startswith(("#", ";", "//")):
                continue
            pgl = parse_proxy_group_line(line)
            if pgl is None:
                continue
            new_options = []
            removed_values = []
            for key, value in pgl.options:
                if key == "policy-path":
                    raw_path = unquote(value.strip())
                    if raw_path.startswith(("http://", "https://")):
                        new_options.append((key, value))
                        continue
                    if os.path.basename(raw_path) in abandoned_basenames:
                        removed_values.append(value)
                        continue
                new_options.append((key, value))
            if not removed_values:
                continue
            pgl.options = new_options
            if has_effective_members(pgl, state.deleted_names, abandoned_basenames):
                state.lines[i] = _preserve_indent(line, format_proxy_group_line(pgl))
                self.stats.add_change(
                    os.path.basename(state.abs_path), i + 1, "Proxy Group",
                    "移除 policy-path", f"{pgl.name}: {', '.join(removed_values)}")
            else:
                reformatted = _preserve_indent(line, format_proxy_group_line(pgl))
                state.lines[i] = CASCADE_TAG + reformatted.lstrip()
                deleted_name = unquote(pgl.name)
                if (
                    deleted_name in state.owned_groups
                    and deleted_name not in state.self_deleted_groups
                ):
                    global_counts[deleted_name] -= 1
                    proxy_counts[deleted_name] -= 1
                state.self_deleted.add(deleted_name)
                state.self_deleted_groups.add(deleted_name)
                self.global_deleted.add(deleted_name)
                # Propagate to this and all other reachable files according to
                # each file's visibility scope.
                if deleted_name not in BUILTIN_POLICIES:
                    if global_counts[deleted_name] <= 0:
                        state.deleted_names.add(deleted_name)
                    for other_abs, other_mode in modes.items():
                        other = self.files[other_abs]
                        if other is state or other.is_abandoned:
                            continue
                        other_counts = global_counts if other_mode == "full" else proxy_counts
                        if other_counts[deleted_name] <= 0:
                            other.deleted_names.add(deleted_name)
                basename = os.path.basename(state.abs_path)
                self.stats.count_commented(basename)
                self.stats.add_change(basename, i + 1, "Proxy Group", "级联注释", pgl.name)

    def _strip_abandoned_includes(self, state, mode="full"):
        """Remove entries in #!include lines that point at abandoned files.

        If the list becomes empty after stripping, tag the whole line cascade.
        In "proxy" mode only [Proxy] includes are loaded by Surge.
        """
        abandoned_basenames = {os.path.basename(p) for p in self.abandoned_files}
        if not abandoned_basenames:
            return
        for i, line in enumerate(state.lines):
            if mode == "proxy" and state.sections[i] != "Proxy":
                continue
            if not line.lstrip().startswith("#!include"):
                continue
            entries = parse_include_list(line)
            if entries is None:
                continue
            kept = [
                e for e in entries
                # URLs are never abandoned local files — a remote entry whose
                # basename happens to collide with an abandoned local file
                # (e.g. a local mirror named after its source URL) must stay.
                if e.startswith(("http://", "https://"))
                or os.path.basename(e) not in abandoned_basenames
            ]
            if len(kept) == len(entries):
                continue
            if not kept:
                state.lines[i] = CASCADE_TAG + line.lstrip()
                basename = os.path.basename(state.abs_path)
                self.stats.count_commented(basename)
                self.stats.add_change(basename, i + 1, "#!include", "级联注释", line.strip())
            else:
                new_line = format_include_list(kept)
                state.lines[i] = _preserve_indent(line, new_line)
                removed_entries = [e for e in entries if e not in kept]
                self.stats.add_change(
                    os.path.basename(state.abs_path), i + 1, "#!include",
                    "移除 include 条目", ", ".join(removed_entries))

    def emit(self):
        """Write -v4 files based on FileState decisions. Returns root output path."""
        root_output = None
        root_abs = next(iter(self.files))  # first discovered = root

        # Reachability was settled by analyze() (it can't be recomputed here:
        # references are already rewritten to -v4 names). A sub-file only
        # reachable via an abandoned managed config is never emitted — and
        # analyze() has already withdrawn its names from the namespace.
        reachable = self.reachable

        for abs_path, state in self.files.items():
            output_path = make_v4_filename(abs_path)

            # Abandon decision was made in discover(). Just act on it here:
            # refuse to write, surface stale -v4 (don't delete).
            if state.is_abandoned:
                self.stats.abandoned_files.append(abs_path)
                self.processed_files[abs_path] = None
                # Its recorded edits were discarded along with the conversion.
                self.stats.discard_file(os.path.basename(abs_path))
                print(f"已放弃托管配置（含 v5+ 内容）: {abs_path}")
                # Check both layouts: the current v4/ subdirectory and the
                # pre-v4/-subdir layout (-v4 file next to the source), which
                # is where every file from older converter versions lives.
                src = Path(abs_path)
                old_layout = str(src.with_stem(src.stem + "-v4"))
                for stale in (output_path, old_layout):
                    if os.path.exists(stale):
                        self.stats.stale_v4_files.append(stale)
                        print(f"  ⚠️  检测到旧的 v4 文件（未自动删除）: {stale}")
                if abs_path == root_abs:
                    root_output = None
                continue

            # Discovered only through an abandoned file — nothing in the
            # emitted output references it; skip to avoid orphan files.
            if abs_path not in reachable:
                self.processed_files[abs_path] = None
                self.stats.discard_file(os.path.basename(abs_path))
                continue

            # Not part of the output: nothing in the profile needs conversion.
            if abs_path not in self.emitting:
                self.processed_files[abs_path] = None
                self.stats.discard_file(os.path.basename(abs_path))
                if abs_path == root_abs:
                    root_output = None
                continue

            # Skip if existing -v4 already has correct content
            if os.path.exists(output_path):
                with open(output_path, "r", encoding="utf-8") as f:
                    existing = f.read()
                if existing == state.converted:
                    state.output_written = True
                    state.output_path = output_path
                    self.processed_files[abs_path] = output_path
                    print(f"已跳过（内容未变化）: {output_path}")
                    if abs_path == root_abs:
                        root_output = output_path
                    continue

            os.makedirs(os.path.dirname(output_path), exist_ok=True)

            backup = backup_if_exists(output_path)
            if backup:
                self.stats.deprecated_files.append(backup)
                print(f"已备份: {output_path} → {backup}")

            with open(output_path, "w", encoding="utf-8") as f:
                f.write(state.converted)

            state.output_written = True
            state.output_path = output_path
            self.stats.files_processed.append(output_path)
            self.processed_files[abs_path] = output_path
            verb = "已复制（无需转换）" if state.converted == state.original else "已转换"
            print(f"{verb}: {abs_path} → {output_path}")
            if abs_path == root_abs:
                root_output = output_path

        self._copy_local_scripts()
        return root_output

    def _copy_local_scripts(self):
        """Copy local scripts of emitted files into v4/, name and bytes kept.

        script-path values need no rewrite, so unlike -v4 files a script
        keeps its own name and its relative location.
        """
        for abs_path in self.emitting:
            state = self.files[abs_path]
            if not state.output_written:
                continue
            for rel in local_script_paths(state.converted, state.default_section):
                source = Path(abs_path).parent / rel
                target = Path(state.output_path).parent / rel
                if not source.is_file():
                    print(f"警告: 本地脚本不存在，未复制: {source}", file=sys.stderr)
                    continue
                content = source.read_bytes()
                if target.is_file() and target.read_bytes() == content:
                    continue
                target.parent.mkdir(parents=True, exist_ok=True)
                backup = backup_if_exists(str(target))
                if backup:
                    self.stats.deprecated_files.append(backup)
                    print(f"已备份: {target} → {backup}")
                target.write_bytes(content)
                print(f"已复制本地脚本: {source} → {target}")

    def run(self, root_path, default_section=None):
        state = self.discover(root_path, default_section)
        if state is None:
            # discover already printed the reason (unreadable / undecodable)
            sys.exit(1)
        self.analyze()
        return self.emit()


def convert_file(input_path, stats=None, processed_files=None, default_section=None,
                 snell_legacy=None):
    """Convert a Surge config file from v5+ to v4 (top-level entry point).

    Creates a Pipeline, runs discover → analyze → emit over this file and
    every transitively referenced local file, and returns the root file's
    output path (or None if abandoned / unchanged). snell_legacy is the
    table from load_snell_legacy (None: feature off).
    """
    if stats is None:
        stats = ConversionStats()

    input_path = os.path.abspath(input_path)
    if not os.path.isfile(input_path):
        if os.path.isdir(input_path):
            print(f"错误: 路径是目录而非文件: {input_path}", file=sys.stderr)
        else:
            print(f"错误: 文件不存在: {input_path}", file=sys.stderr)
        sys.exit(1)

    pipeline = Pipeline(stats, processed_files, snell_legacy)
    return pipeline.run(input_path, default_section=default_section)


def default_snell_legacy_path():
    """${XDG_CONFIG_HOME:-~/.config}/surge-config-converter/snell-legacy.ini"""
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "surge-config-converter", SNELL_LEGACY_FILENAME)


def _check_legacy_section(path, name, fields):
    """Exit on a malformed section. Messages name keys, never values."""
    unknown = sorted(set(fields) - set(_SNELL_LEGACY_FIELD_RES) - {SNELL_LEGACY_SERVERS_KEY})
    if unknown or not set(fields) & set(_SNELL_LEGACY_FIELD_RES):
        sys.exit(f"错误: {path} [{name}] 只允许 server / port / psk（至少一个）及可选的 servers"
                 f"（未知键: {', '.join(unknown) or '无'}）")
    for key, value in fields.items():
        if not value or "," in value or "\n" in value or (key == "port" and not value.isdigit()):
            sys.exit(f"错误: {path} [{name}] 的 {key} 取值无效（不能为空、含逗号或换行，port 须为数字）")
    servers = fields.get(SNELL_LEGACY_SERVERS_KEY, "")
    if any(parse_legacy_server(entry) is None for entry in servers.split()):
        sys.exit(f"错误: {path} [{name}] 的 {SNELL_LEGACY_SERVERS_KEY} 含无效条目"
                 "（应为 host、host:port、[IPv6] 或 [IPv6]:port，port 须为数字）")


def load_snell_legacy(path):
    """Parse a snell legacy override file into {source basename: {field: value}}.

    INI sections are source basenames; keys are server / port / psk, plus
    an optional servers selector (see snell_legacy_fields). Parse
    errors report only the exception type: configparser messages quote the
    offending line, which may hold a secret.
    """
    parser = configparser.RawConfigParser()
    parser.optionxform = str
    try:
        mode = os.stat(path).st_mode
        with open(path, encoding="utf-8") as f:
            parser.read_file(f)
    except (OSError, UnicodeDecodeError, configparser.Error) as e:
        sys.exit(f"错误: 无法读取 snell 旧版覆盖文件: {path} ({type(e).__name__})")
    if mode & 0o177:
        print(f"警告: {path} 权限宽于 0600，建议 chmod 600", file=sys.stderr)
    table = {name: dict(parser.items(name)) for name in parser.sections()}
    for name, fields in table.items():
        _check_legacy_section(path, name, fields)
    print(f"已加载 snell 旧版覆盖: {path}（{len(table)} 个文件）")
    return table


def resolve_snell_legacy(arg_path):
    """Explicit --snell-legacy path, else the default path if it exists, else None."""
    if arg_path:
        return load_snell_legacy(arg_path)
    default = default_snell_legacy_path()
    return load_snell_legacy(default) if os.path.isfile(default) else None


def main():
    parser = argparse.ArgumentParser(description="Surge v5+ → v4 配置转换")
    parser.add_argument("input_path")
    parser.add_argument("--snell-legacy", metavar="PATH",
                        help=f"snell 旧版覆盖文件（默认 {default_snell_legacy_path()}，存在才加载）")
    args = parser.parse_args()

    input_path = args.input_path
    snell_legacy = resolve_snell_legacy(args.snell_legacy)
    stats = ConversionStats()
    processed_files = {os.path.abspath(input_path): None}
    result = convert_file(input_path, stats, processed_files, snell_legacy=snell_legacy)
    if result is None and not stats.abandoned_files:
        print("未发现 v5+ 内容，无需转换。")
    stats.print_summary()

    if stats.abandoned_files:
        print(f"\n发现 {len(stats.abandoned_files)} 个被放弃的托管配置:")
        for f in stats.abandoned_files:
            print(f"  - {f}")
        print("（这些文件含 v5+ 内容且是 Surge 托管配置，任何修改都会被刷新覆盖，故不生成 v4 版本。）")

    if stats.stale_v4_files:
        print(f"\n⚠️  发现 {len(stats.stale_v4_files)} 个过期的 v4 文件（未自动删除，请手动处理）:")
        for f in stats.stale_v4_files:
            print(f"  - {f}")
        print("（这些 v4 文件对应的源文件已被放弃。它们是之前脚本运行产生的遗留物，")
        print("  现在已与源文件脱节，可能含有 Surge v4 无法正确加载的悬空引用。建议你手动检查并删除。）")

    if stats.deprecated_files:
        print(f"\n发现 {len(stats.deprecated_files)} 个 deprecated 备份文件:")
        for f in stats.deprecated_files:
            print(f"  - {f}")
        if not sys.stdin.isatty():
            # Non-interactive run (cron / pipe): keep the backups. Deleting
            # files requires an explicit human answer — pipe content (even a
            # stray blank line) must never count as consent.
            print("检测到非交互运行，已保留 deprecated 文件。")
            return
        try:
            answer = input("是否删除这些 deprecated 文件？（默认删除）[Y/n] ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            answer = "n"
            print()
        if answer in ("", "y", "yes"):
            for f in stats.deprecated_files:
                send2trash(f)
                print(f"已移至垃圾桶: {f}")
        else:
            print("已保留 deprecated 文件。")


if __name__ == "__main__":
    main()
