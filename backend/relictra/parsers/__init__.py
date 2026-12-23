from .base import (
    About,
    Fields,
    ParsedEvent,
    ParseFailure,
    ParseIssue,
    Parser,
    SourceFile,
)
from .browser import BrowserParser
from .chromium import CacheParser, SessionParser
from .container import ContainerParser
from .evtx import EvtxParser
from .ntfs import JournalParser, MftParser
from .registry import RegistryParser
from .shell import JumpListParser, LnkParser, PrefetchParser, RecycleBinParser
from .tabular import ENCODINGS, READERS, TabularParser
from .textlogs import PcaParser, PowerShellHistoryParser
from .usage import DeviceLogParser, UsageParser

PARSERS: dict[str, Parser] = {
    p.id: p
    for p in (
        ContainerParser("ewf"), ContainerParser("raw_disk"), ContainerParser("zip"),
        EvtxParser(), RegistryParser(), PrefetchParser(), LnkParser(), JumpListParser(),
        RecycleBinParser(), MftParser(), JournalParser(), BrowserParser(), UsageParser(),
        SessionParser(), CacheParser(), PcaParser(), PowerShellHistoryParser(), DeviceLogParser(),
        *(TabularParser(id_) for id_ in READERS),
    )
}

__all__ = [
    "ENCODINGS", "PARSERS", "READERS", "About", "Fields", "ParseFailure", "ParseIssue",
    "ParsedEvent", "Parser", "SourceFile", "TabularParser",
]
