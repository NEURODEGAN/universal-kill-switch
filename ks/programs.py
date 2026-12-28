"""Running programs for the "which one is your VPN" list. Read-only."""
import ctypes
import os
import winreg
from ctypes import wintypes as wt

from . import netinfo

# Adding one of these would let it bypass the VPN, which defeats the whole point.
NOT_VPN = {"chrome", "msedge", "msedgewebview2", "firefox", "opera", "brave", "browser", "vivaldi", "iexplore", "telegram", "ayugram",
           "discord", "whatsapp", "viber", "steam", "steamwebhelper", "epicgameslauncher", "spotify", "utorrent", "qbittorrent",
           "explorer", "onedrive", "zoom", "skype", "slack", "code", "claude", "python", "pythonw", "powershell", "cmd", "node", "bash", "git", "java", "javaw",
           "killswitch"}
_NOT_VPN_DIRS = ("\\windowsapps\\", "\\microsoft", "\\git\\", "\\intel\\", "\\nvidia", "\\realtek\\", "\\amd\\", "\\apple\\", "\\adobe\\", "\\docker\\")
_HINTS = ("vpn", "proxy", "tunnel", "wire", "ray", "shadow", "guard")


def stem(path):
    return os.path.splitext(os.path.basename(path))[0]


def looks_wrong(path):
    return stem(path).lower() in NOT_VPN


def description(path):
    """FileDescription from the exe's version info, or an empty string."""
    v = ctypes.WinDLL("version.dll")
    v.VerQueryValueW.argtypes = [ctypes.c_void_p, wt.LPCWSTR, ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wt.UINT)]
    size = v.GetFileVersionInfoSizeW(path, None)
    if not size:
        return ""
    buf = ctypes.create_string_buffer(size)
    if not v.GetFileVersionInfoW(path, 0, size, buf):
        return ""
    p, n = ctypes.c_void_p(), wt.UINT()
    if not v.VerQueryValueW(buf, "\\VarFileInfo\\Translation", ctypes.byref(p), ctypes.byref(n)) or n.value < 4:
        return ""
    lang, cp = (ctypes.c_uint16 * 2).from_address(p.value)
    if not v.VerQueryValueW(buf, f"\\StringFileInfo\\{lang:04x}{cp:04x}\\FileDescription", ctypes.byref(p), ctypes.byref(n)) or not n.value:
        return ""
    return ctypes.wstring_at(p.value, n.value).split("\0")[0].strip()


def pick_candidates(procs, windir, skip):
    """[(pid, path)] -> unique paths that could be a VPN client, likely ones first."""
    seen, out = {s.lower() for s in skip}, []
    windir = os.path.normcase(windir).rstrip("\\") + "\\"
    for _pid, path in procs:
        key = os.path.normcase(path)
        if key in seen or key.startswith(windir) or looks_wrong(path) or any(d in key for d in _NOT_VPN_DIRS):
            continue
        seen.add(key)
        out.append(path)
    return sorted(out, key=lambda p: (not any(h in stem(p).lower() for h in _HINTS), stem(p).lower()))


def candidates(skip=()):
    return pick_candidates(netinfo.processes(), os.environ.get("WINDIR", r"C:\Windows"), skip)


def local_proxy_on():
    """True when Windows sends browsers to a proxy on this computer (VPN clients in proxy mode)."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Internet Settings") as k:
            on = winreg.QueryValueEx(k, "ProxyEnable")[0]
            server = str(winreg.QueryValueEx(k, "ProxyServer")[0]).lower()
    except OSError:
        return False
    return bool(on) and any(h in server for h in ("127.0.0.1", "localhost", "[::1]"))
