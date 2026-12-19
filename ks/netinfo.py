"""Read-only system info: network adapters, running processes, host routes."""
import ctypes
import json
import os
import socket
import subprocess
from ctypes import wintypes as wt

IF_OPER_STATUS_UP = 1

# Rows GetIfTable2 returns for NDIS filter drivers bound on top of real adapters.
_FILTER_ROW_MARKERS = ("lightweight filter", "packet scheduler", "native wifi filter",
                       "npcap packet driver", "virtual wifi filter", "-0000", "-0001")


class MIB_IF_ROW2(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", ctypes.c_uint32),
        ("InterfaceGuid", ctypes.c_ubyte * 16),
        ("Alias", ctypes.c_wchar * 257),
        ("Description", ctypes.c_wchar * 257),
        ("PhysicalAddressLength", ctypes.c_uint32),
        ("PhysicalAddress", ctypes.c_ubyte * 32),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * 32),
        ("Mtu", ctypes.c_uint32),
        ("Type", ctypes.c_uint32),
        ("TunnelType", ctypes.c_uint32),
        ("MediaType", ctypes.c_uint32),
        ("PhysicalMediumType", ctypes.c_uint32),
        ("AccessType", ctypes.c_uint32),
        ("DirectionType", ctypes.c_uint32),
        ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
        ("OperStatus", ctypes.c_uint32),
        ("AdminStatus", ctypes.c_uint32),
        ("MediaConnectState", ctypes.c_uint32),
        ("NetworkGuid", ctypes.c_ubyte * 16),
        ("ConnectionType", ctypes.c_uint32),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("Counters", ctypes.c_uint64 * 18),
    ]


def adapters():
    """All network interfaces as dicts: luid, index, alias, description, up, type."""
    iphlp = ctypes.WinDLL("iphlpapi.dll")
    iphlp.GetIfTable2.argtypes = [ctypes.POINTER(ctypes.c_void_p)]
    iphlp.GetIfTable2.restype = ctypes.c_uint32
    iphlp.FreeMibTable.argtypes = [ctypes.c_void_p]
    iphlp.FreeMibTable.restype = None
    table = ctypes.c_void_p()
    rc = iphlp.GetIfTable2(ctypes.byref(table))
    if rc != 0:
        raise OSError(f"GetIfTable2 вернул {rc}")
    try:
        n = ctypes.c_uint32.from_address(table.value).value
        rows = (MIB_IF_ROW2 * n).from_address(table.value + 8)
        out = []
        for r in rows:
            out.append({
                "luid": r.InterfaceLuid,
                "index": r.InterfaceIndex,
                "alias": r.Alias,
                "description": r.Description,
                "up": r.OperStatus == IF_OPER_STATUS_UP,
                "type": r.Type,
            })
        return out
    finally:
        iphlp.FreeMibTable(table)


def is_filter_row(a):
    text = (a["alias"] + " " + a["description"]).lower()
    return any(m in text for m in _FILTER_ROW_MARKERS)


def match_adapters(all_adapters, include, exclude):
    """Adapters whose alias/description contains any include word and no exclude word."""
    inc = [w.lower() for w in include if w.strip()]
    exc = [w.lower() for w in exclude if w.strip()]
    res = []
    for a in all_adapters:
        text = (a["alias"] + " " + a["description"]).lower()
        if any(w in text for w in exc):
            continue
        if any(w in text for w in inc):
            res.append(a)
    return res


# ---------------------------------------------------------------- processes

def processes():
    """List of (pid, exe_path) for processes whose path we can read."""
    psapi = ctypes.WinDLL("psapi.dll")
    k32 = ctypes.WinDLL("kernel32.dll")
    k32.OpenProcess.restype = wt.HANDLE
    k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    k32.QueryFullProcessImageNameW.argtypes = [wt.HANDLE, wt.DWORD, wt.LPWSTR, ctypes.POINTER(wt.DWORD)]
    k32.CloseHandle.argtypes = [wt.HANDLE]
    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000

    size = 4096
    while True:
        arr = (wt.DWORD * size)()
        needed = wt.DWORD()
        if not psapi.EnumProcesses(arr, ctypes.sizeof(arr), ctypes.byref(needed)):
            return []
        if needed.value < ctypes.sizeof(arr):
            break
        size *= 2
    out = []
    for pid in arr[: needed.value // ctypes.sizeof(wt.DWORD)]:
        if not pid:
            continue
        h = k32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            continue
        try:
            buf = ctypes.create_unicode_buffer(1024)
            ln = wt.DWORD(len(buf))
            if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(ln)):
                out.append((pid, buf.value))
        finally:
            k32.CloseHandle(h)
    return out


def match_processes(procs, name_words):
    words = [w.lower() for w in name_words if w.strip()]
    found = set()
    for _pid, path in procs:
        base = os.path.basename(path).lower()
        if any(w in base for w in words):
            found.add(path)
    return sorted(found, key=str.lower)


# ---------------------------------------------------------------- routes

def host_routes():
    """Host routes (/32 and /128) with a real next hop: [(ip, ifindex)].

    VPN clients usually add one for their server so tunnel packets go out via the
    physical adapter. Uses PowerShell because the route table API is verbose.
    """
    ps = ("[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-NetRoute -ErrorAction SilentlyContinue | "
          "Where-Object { ($_.DestinationPrefix -like '*/32' -or $_.DestinationPrefix -like '*/128') "
          "-and $_.NextHop -ne '0.0.0.0' -and $_.NextHop -ne '::' } | "
          "Select-Object DestinationPrefix, ifIndex | ConvertTo-Json -Compress")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                           capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=20,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.TimeoutExpired):
        return []
    txt = r.stdout.strip()
    if not txt:
        return []
    try:
        data = json.loads(txt)
    except ValueError:
        return []
    if isinstance(data, dict):
        data = [data]
    out = []
    for d in data:
        prefix = str(d.get("DestinationPrefix", ""))
        ip = prefix.split("/")[0]
        if ip:
            out.append((ip, int(d.get("ifIndex", 0))))
    return out


def resolve(host):
    """IPs for a hostname (empty list on failure)."""
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return []
    return sorted({i[4][0] for i in infos})


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except OSError:
        return False
