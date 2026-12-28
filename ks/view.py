"""What the window shows for a given system state. Pure logic, no GUI, no WinAPI."""
from dataclasses import dataclass

from .i18n import t


@dataclass(frozen=True)
class Status:
    enabled: bool = False        # switched on in settings
    filters: int = 0             # our filters really present in Windows
    vpn_names: tuple = ()        # connected VPN adapters
    vpn_apps: tuple = ()         # running VPN programs
    resume_at: float = 0
    proxy: bool = False          # Windows uses a local proxy of a running VPN program
    error: str = ""


@dataclass(frozen=True)
class View:
    mode: str        # off | safe | blocked | paused | error
    title: str
    text: str
    button: str
    hint: str
    link_vpn: str    # ok | none   : computer -> VPN
    link_net: str    # ok | open | cut : -> internet


def clock(seconds):
    s = max(0, int(seconds + 0.999))
    return f"{s // 60}:{s % 60:02d}"


def view(st, now=0.0):
    by_proxy = st.proxy and bool(st.vpn_apps)
    vpn = bool(st.vpn_names) or by_proxy
    link = "ok" if vpn else "none"

    def make(mode, title, text, link_vpn, link_net):
        act = {"safe": "off", "blocked": "off", "paused": "now"}.get(mode, "on")
        return View(mode, title, text, t("btn_" + act), t("hint_" + act), link_vpn, link_net)

    if st.error:
        return make("error", t("err_title"), st.error, link, "open")
    if st.filters > 0:  # trust Windows, not the settings file
        if vpn:
            how = t("safe_vpn", name=st.vpn_names[0]) if st.vpn_names else t("safe_proxy")
            return make("safe", t("safe_title"), how, "ok", "ok")
        return make("blocked", t("blocked_title"), t("blocked_text"), "none", "cut")
    if st.resume_at > now:
        return make("paused", t("pause_title", t=clock(st.resume_at - now)), t("pause_text"), link, "open")
    if st.enabled:
        return make("off", t("lost_title"), t("lost_text"), link, "open")
    return make("off", t("off_title"), t("off_text_vpn" if vpn else "off_text"), link, "open")


def notification(old, new):
    """Text for a tray notification when the state changes on its own, or None."""
    if old == "safe" and new == "blocked":
        return t("n_drop")
    if old == "blocked" and new == "safe":
        return t("n_back")
    if old == "paused" and new in ("safe", "blocked"):
        return t("n_resume")
    return None


def mask_ip(ip):
    """Hides the second half of an address so it is safe to show on a recording."""
    if ":" in ip:
        return ":".join(ip.split(":")[:2]) + ":•••"
    return ".".join(ip.split(".")[:2] + ["•••", "•••"])
