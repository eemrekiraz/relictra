"""Which files of a Windows volume are worth an event each.

A volume holds hundreds of thousands of files, most of them part of Windows and its programs. By
default those are only counted. What people made, what came from outside, and programs in places
where programs do not belong are always kept. The analyst can ask for everything instead.
"""

import re

PROGRAMS = (
    ".exe",
    ".dll",
    ".sys",
    ".scr",
    ".com",
    ".cpl",
    ".msi",
    ".bat",
    ".cmd",
    ".ps1",
    ".psm1",
    ".vbs",
    ".vbe",
    ".js",
    ".jse",
    ".wsf",
    ".hta",
    ".jar",
    ".py",
    ".lnk",
)
SYSTEM = re.compile(
    r"^(windows|program files|program files \(x86\)|programdata|\$recycle\.bin|\$extend"
    r"|system volume information|recovery|perflogs|\$windows\.~\w+|windows\.old|boot|efi"
    r"|\$getcurrent|\$winreagent|\$sysreset"
    r"|users\\[^\\]+\\(appdata|ntuser[^\\]*|local settings|application data)"
    r"|users\\[^\\]+\\\.(gradle|android|cache|nuget|cargo|rustup|m2|npm|vscode|conda)"
    r"|users\\(default|all users|default user)|documents and settings|msocache)(\\|$)",
    re.IGNORECASE,
)
# Programs here are normal, or are copies that Windows itself keeps.
EXPECTED = re.compile(
    r"^(windows\\(?!temp\\|tasks\\|debug\\|tracing\\)|program files|windows\.old|\$windows"
    r"|\$getcurrent|\$winreagent|\$sysreset"
    r"|recovery|boot|efi|programdata\\(microsoft|package cache)\\"
    r"|users\\[^\\]+\\\.(gradle|android|cache|nuget|cargo|rustup|m2|npm|vscode|conda)\\"
    r"|users\\[^\\]+\\appdata\\local\\(microsoft|packages|programs)\\)",
    re.IGNORECASE,
)
# Deleted files whose folder is forgotten. An upgrade of Windows leaves a hundred thousand of them,
# which their type or the rest of their path still gives away.
LOST = re.compile(r"^(\[orphaned\]|\(folder no longer known\))\\", re.IGNORECASE)
LOST_SYSTEM = re.compile(
    r"\.(manifest|mum|cat|mui|mun|xrm-ms|winmd|pri|pnf|inf|inf_loc|mof|mfl|ps1xml|psd1|p7x|xbf"
    r"|pckgdep|etl|adm[lx]|sdb|nls|resx|pyc)$"
    r"|_31bf3856ad364e35_|_b77a5c561934e089_|~31bf3856ad364e35~|_none_[0-9a-f]{16}"
    r"|(^|\\)(winsxs|system32|syswow64|serviceprofiles|softwaredistribution|windowsapps"
    r"|microsoft\.system\.package\.metadata|[^\\]+__8wekyb3d8bbwe)(\\|$)",
    re.IGNORECASE,
)
LOST_PROFILE = re.compile(r"^([^\\]+\\)?appdata\\", re.IGNORECASE)
METADATA = re.compile(r"^\$[A-Z][A-Za-z]+($|:)")


def of_interest(path: str, everything: bool = False) -> bool:
    path = path.replace("/", "\\").lstrip("\\")
    if everything:
        return True
    if lost := LOST.match(path):
        path = path[lost.end() :]
        if LOST_SYSTEM.search(path):
            return False
        if LOST_PROFILE.match(path):
            return path.lower().endswith(PROGRAMS)
    if METADATA.match(path):
        return False
    if not SYSTEM.match(path):
        return True
    return path.lower().endswith(PROGRAMS) and not EXPECTED.match(path)


LEFT_OUT = (
    "{count:,} files that belong to Windows, its programs or caches were not made into events. "
    "Extract again with every file to see them."
)
