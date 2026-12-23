"""Names for Windows events whose meaning Microsoft documents.

A rule says what the record states, in the words of the record. It never says why something
happened or who was at the keyboard. Events without a rule are kept as "windows.event".
"""

from collections.abc import Callable
from dataclasses import dataclass

SECURITY = "Microsoft-Windows-Security-Auditing"
SCM = "Service Control Manager"
RDP = "Microsoft-Windows-TerminalServices-LocalSessionManager"
TASKS = "Microsoft-Windows-TaskScheduler"
DEFENDER = "Microsoft-Windows-Windows Defender"
SYSMON = "Microsoft-Windows-Sysmon"

LOGON_TYPES = {
    "0": "system", "2": "interactive", "3": "network", "4": "batch", "5": "service", "7": "unlock",
    "8": "network cleartext", "9": "new credentials", "10": "remote interactive",
    "11": "cached interactive",
}

# How a disk is connected: STORAGE_BUS_TYPE in Microsoft's documentation
BUSES = {
    "1": "SCSI", "3": "ATA", "7": "USB", "8": "RAID", "9": "iSCSI", "10": "SAS", "11": "SATA",
    "12": "SD card", "13": "MMC", "14": "a virtual bus", "15": "a virtual disk file",
    "17": "NVMe",
}


class Data(dict):
    """Event fields. Windows writes "-" for "no value"."""

    def get(self, key, default=None):
        value = super().get(key)
        if value is None or isinstance(value, (dict, list)):
            return default
        value = str(value).strip()
        return default if value in ("", "-") else value

    def account(self, side: str) -> str | None:
        name, domain = self.get(f"{side}UserName"), self.get(f"{side}DomainName")
        return f"{domain}\\{name}" if name and domain else name


@dataclass(frozen=True)
class Rule:
    event_type: str
    summary: Callable[[Data], str]
    user: str = "Subject"  # which account in the record the event is about


def _with(text: str, *parts: tuple[str, str | None]) -> str:
    return text + "".join(f" {word} {value}" for word, value in parts if value)


def _logon(verb: str):
    def text(d: Data) -> str:
        kind = d.get("LogonType")
        address = d.get("IpAddress")
        return _with(
            verb, ("for", d.account("Target")), ("from", address),
            ("with type", kind and f"{kind} ({LOGON_TYPES.get(kind, 'other')})"),
        )

    return text


def _account(verb: str):
    return lambda d: _with(verb, ("", d.account("Target")), ("by", d.account("Subject"))).replace(
        "  ", " "
    )


def _object(verb: str):
    return lambda d: _with(
        verb, ("to", d.get("ObjectName")), ("by", d.account("Subject")),
        ("using", d.get("ProcessName")),
    )


def _plain(text: str):
    return lambda d: text


def _member(verb: str):
    return lambda d: _with(
        verb, ("", d.get("MemberSid")), ("in group", d.account("Target")),
        ("by", d.account("Subject")),
    ).replace("  ", " ")


def _session(verb: str):
    return lambda d: _with(verb, ("for", d.get("User")), ("from", d.get("Address")))


def _disk(d: Data) -> str:
    maker, serial = d.get("Manufacturer"), d.get("SerialNumber")
    text = _with(
        "Disk connected or removed:", ("", maker if maker != "NULL" else None),
        ("", d.get("Model")), ("serial", serial),
    ).replace("  ", " ")
    if way := BUSES.get(d.get("BusType")):
        text += f", connected by {way}"
    # A case or adapter has a serial number of its own, under which Windows lists the USB device.
    # With "&" in it, Windows made it up.
    bus, _, rest = (d.get("ParentId") or "").partition("\\")
    device = rest.rpartition("\\")[2]
    if bus == "USB" and device and "&" not in device and device != serial:
        text += f", in the USB device with serial {device}"
    return text


RULES: dict[tuple[str, str], Rule] = {
    (SECURITY, "4624"): Rule("logon.success", _logon("Logon recorded"), "Target"),
    (SECURITY, "4625"): Rule("logon.failed", _logon("Failed logon recorded"), "Target"),
    (SECURITY, "4634"): Rule("logon.ended", _logon("Logoff recorded"), "Target"),
    (SECURITY, "4647"): Rule("logon.ended", _logon("User-initiated logoff recorded"), "Target"),
    (SECURITY, "4648"): Rule(
        "logon.explicit_credentials",
        lambda d: _with("Logon attempted with explicit credentials", ("for", d.account("Target")),
                        ("by", d.account("Subject"))),
    ),
    (SECURITY, "4672"): Rule(
        "logon.special_privileges",
        lambda d: _with("Special privileges assigned to new logon", ("for", d.account("Subject"))),
    ),
    (SECURITY, "4800"): Rule("session.locked", _logon("Workstation locked"), "Target"),
    (SECURITY, "4801"): Rule("session.unlocked", _logon("Workstation unlocked"), "Target"),
    (SECURITY, "4688"): Rule(
        "process.created",
        lambda d: _with("Process created:", ("", d.get("NewProcessName")),
                        ("by", d.account("Subject"))).replace("  ", " "),
    ),
    (SECURITY, "4689"): Rule(
        "process.exited",
        lambda d: _with("Process exited:", ("", d.get("ProcessName"))).replace("  ", " "),
    ),
    (SECURITY, "4663"): Rule("file.access_attempt", _object("Access attempt recorded")),
    (SECURITY, "4656"): Rule("file.handle_requested", _object("Handle requested")),
    (SECURITY, "4660"): Rule(
        "file.object_deleted",
        lambda d: _with("Object deleted", ("by", d.account("Subject")),
                        ("using", d.get("ProcessName")), ("with handle", d.get("HandleId"))),
    ),
    (SECURITY, "4720"): Rule("account.created", _account("Account created:")),
    (SECURITY, "4722"): Rule("account.enabled", _account("Account enabled:")),
    (SECURITY, "4724"): Rule("account.password_reset", _account("Password reset attempted:")),
    (SECURITY, "4725"): Rule("account.disabled", _account("Account disabled:")),
    (SECURITY, "4726"): Rule("account.deleted", _account("Account deleted:")),
    (SECURITY, "4728"): Rule("group.member_added", _member("Member added:")),
    (SECURITY, "4732"): Rule("group.member_added", _member("Member added:")),
    (SECURITY, "4616"): Rule(
        "system.time_changed",
        lambda d: _with("System time changed", ("from", d.get("PreviousTime")),
                        ("to", d.get("NewTime")), ("by", d.account("Subject"))),
    ),
    (SECURITY, "4697"): Rule(
        "service.installed",
        lambda d: _with("Service installed:", ("", d.get("ServiceName")),
                        ("running", d.get("ServiceFileName"))).replace("  ", " "),
    ),
    (SECURITY, "4698"): Rule(
        "task.created",
        lambda d: _with("Scheduled task created:", ("", d.get("TaskName")),
                        ("by", d.account("Subject"))).replace("  ", " "),
    ),
    (SECURITY, "6416"): Rule(
        "device.recognised",
        lambda d: _with("New external device recognised:",
                        ("", d.get("DeviceDescription") or d.get("DeviceId"))).replace("  ", " "),
    ),
    ("Microsoft-Windows-Eventlog", "1102"): Rule(
        "log.cleared", lambda d: _with("Security log cleared", ("by", d.account("Subject")))
    ),
    ("Microsoft-Windows-Eventlog", "104"): Rule(
        "log.cleared",
        lambda d: _with("Event log cleared:", ("", d.get("Channel")),
                        ("by", d.account("Subject"))).replace("  ", " "),
    ),
    (SCM, "7045"): Rule(
        "service.installed",
        lambda d: _with("Service installed:", ("", d.get("ServiceName")),
                        ("running", d.get("ImagePath"))).replace("  ", " "),
    ),
    (SCM, "7036"): Rule(
        "service.state_changed",
        lambda d: _with("Service", ("", d.get("param1")), ("is now", d.get("param2"))).replace(
            "  ", " "
        ),
    ),
    ("EventLog", "6005"): Rule("system.log_started", _plain("Event log service started")),
    ("EventLog", "6006"): Rule("system.log_stopped", _plain("Event log service stopped")),
    ("EventLog", "6008"): Rule(
        "system.unexpected_shutdown", _plain("The previous shutdown was unexpected")
    ),
    ("Microsoft-Windows-Kernel-General", "12"): Rule(
        "system.started", _plain("Operating system started")
    ),
    ("Microsoft-Windows-Kernel-General", "13"): Rule(
        "system.stopped", _plain("Operating system is shutting down")
    ),
    ("Microsoft-Windows-Kernel-General", "1"): Rule(
        "system.time_changed",
        lambda d: _with("System time changed", ("from", d.get("OldTime")),
                        ("to", d.get("NewTime"))),
    ),
    ("Microsoft-Windows-Kernel-Power", "41"): Rule(
        "system.unexpected_shutdown", _plain("Restarted without a clean shutdown first")
    ),
    (RDP, "21"): Rule("session.logon", _session("Session logon")),
    (RDP, "23"): Rule("session.logoff", _session("Session logoff")),
    (RDP, "24"): Rule("session.disconnected", _session("Session disconnected")),
    (RDP, "25"): Rule("session.reconnected", _session("Session reconnected")),
    (TASKS, "106"): Rule(
        "task.created",
        lambda d: _with("Scheduled task registered:", ("", d.get("TaskName")),
                        ("by", d.get("UserContext"))).replace("  ", " "),
    ),
    (DEFENDER, "1116"): Rule(
        "malware.detected",
        lambda d: _with("Malware reported:", ("", d.get("Threat Name")), ("in", d.get("Path")))
        .replace("  ", " "),
    ),
    (DEFENDER, "1117"): Rule(
        "malware.action",
        lambda d: _with("Action taken on malware:", ("", d.get("Action Name")),
                        ("for", d.get("Threat Name"))).replace("  ", " "),
    ),
    (DEFENDER, "5001"): Rule("protection.disabled", _plain("Real-time protection switched off")),
    ("Microsoft-Windows-PowerShell", "4104"): Rule(
        "script.run",
        lambda d: _with("PowerShell script text recorded:", (
            "", " ".join((d.get("ScriptBlockText") or "").split())[:160]
        )).replace("  ", " "),
    ),
    ("Microsoft-Windows-Bits-Client", "59"): Rule(
        "transfer.started",
        lambda d: _with("Background transfer started", ("from", d.get("url"))),
    ),
    ("Microsoft-Windows-TerminalServices-ClientActiveXCore", "1024"): Rule(
        "remote.connected", lambda d: _with("Remote Desktop used to reach", ("", d.get("Value")))
        .replace("  ", " "),
    ),
    ("Microsoft-Windows-WLAN-AutoConfig", "8001"): Rule(
        "network.connected", lambda d: _with("Connected to Wi-Fi network", ("", d.get("SSID")))
        .replace("  ", " "),
    ),
    ("Microsoft-Windows-NetworkProfile", "10000"): Rule(
        "network.connected", lambda d: _with("Connected to network", ("", d.get("Name")))
        .replace("  ", " "),
    ),
    ("Microsoft-Windows-Partition", "1006"): Rule(
        "disk.state_recorded",
        _disk,
    ),
    (SYSMON, "1"): Rule(
        "process.created",
        lambda d: _with("Process created:", ("", d.get("Image")), ("by", d.get("User"))).replace(
            "  ", " "
        ),
    ),
    (SYSMON, "3"): Rule(
        "network.connection",
        lambda d: _with("Network connection", ("by", d.get("Image")),
                        ("to", d.get("DestinationIp")), ("port", d.get("DestinationPort"))),
    ),
    (SYSMON, "11"): Rule(
        "file.created",
        lambda d: _with("File created:", ("", d.get("TargetFilename")),
                        ("by", d.get("Image"))).replace("  ", " "),
    ),
}
