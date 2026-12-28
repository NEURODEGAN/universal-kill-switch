"""Applies / removes the kill switch filters and keeps them in sync with the system."""
import ctypes
import ipaddress
import json
import os
import sys
import threading
import time
from datetime import datetime

from . import netinfo, rules, wfp

if getattr(sys, "frozen", False):  # installed app: Program Files is read-only by design
    BASE_DIR = os.path.join(os.environ.get("ProgramData", r"C:\ProgramData"), "KillSwitch")
    os.makedirs(BASE_DIR, exist_ok=True)
else:
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG_PATH = os.path.join(BASE_DIR, "config.json")
STATE_PATH = os.path.join(BASE_DIR, "state.json")
LOG_PATH = os.path.join(BASE_DIR, "killswitch.log")
MUTEX_NAME = "Global\\UniversalKillSwitchWatcher"
LOCK_NAME = "Global\\UniversalKillSwitchLock"

LOOPBACK_IF_TYPE = 24


# ---------------------------------------------------------------- lock

class SystemLock:
    """Cross-process lock: on/off and the watcher must never interleave."""

    def __enter__(self):
        k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        k32.CreateMutexW.restype = ctypes.c_void_p
        k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        self._k32 = k32
        self._h = k32.CreateMutexW(None, False, LOCK_NAME)
        if not self._h:
            raise OSError("не удалось получить блокировку настроек")
        if k32.WaitForSingleObject(self._h, 30_000) not in (0, 0x80):  # WAIT_OBJECT_0, WAIT_ABANDONED
            k32.CloseHandle(ctypes.c_void_p(self._h))
            raise OSError("настройки заняты другим процессом, попробуйте ещё раз")
        return self

    def __exit__(self, *exc):
        self._k32.ReleaseMutex(ctypes.c_void_p(self._h))
        self._k32.CloseHandle(ctypes.c_void_p(self._h))


# ---------------------------------------------------------------- files

def log(msg):
    line = f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}"
    try:
        if os.path.exists(LOG_PATH) and os.path.getsize(LOG_PATH) > 1_000_000:
            os.replace(LOG_PATH, LOG_PATH + ".1")
        with open(LOG_PATH, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass


def _read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def _write_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def load_config():
    if not os.path.exists(CONFIG_PATH):
        _write_json(CONFIG_PATH, rules.DEFAULT_CONFIG)
    return rules.merged_config(_read_json(CONFIG_PATH, {}))


def load_state():
    st = _read_json(STATE_PATH, {})
    st.setdefault("enabled", False)
    st.setdefault("learned_server_ips", [])
    st.setdefault("learned_apps", [])
    st.setdefault("resolved_hosts", {})
    st.setdefault("fingerprint", "")
    st.setdefault("resume_at", 0)
    return st


def save_state(st):
    _write_json(STATE_PATH, st)


def update_config(**changes):
    with SystemLock():
        cfg = load_config()
        cfg.update(changes)
        _write_json(CONFIG_PATH, cfg)
    return cfg


def _save_learned(st):
    """Stores what detection learned without touching on/off, which may have changed meanwhile."""
    fresh = load_state()
    for key in ("learned_server_ips", "learned_apps"):
        fresh[key] += [x for x in st[key] if x not in fresh[key]]
    fresh["resolved_hosts"].update(st["resolved_hosts"])
    save_state(fresh)
    return fresh


# ---------------------------------------------------------------- detection

class Snapshot:
    """What the system looks like right now, and the filters that follow from it."""

    def __init__(self, cfg, state, refresh_routes=True):
        self.cfg = cfg
        all_ad = netinfo.adapters()
        self.vpn_adapters = netinfo.match_adapters(all_ad, cfg["vpn_adapter_match"], cfg["vpn_adapter_exclude"])
        vpn_idx = {a["index"] for a in self.vpn_adapters}
        self.physical_up = [a for a in all_ad if a["up"] and a["index"] not in vpn_idx
                            and a["type"] != LOOPBACK_IF_TYPE and not netinfo.is_filter_row(a)]
        self.vpn_up = any(a["up"] for a in self.vpn_adapters)

        # apps
        self.running_vpn_apps = []
        if cfg["auto_detect_apps"]:
            self.running_vpn_apps = netinfo.match_processes(netinfo.processes(), cfg["vpn_app_match"])
            for p in self.running_vpn_apps:
                if p not in state["learned_apps"]:
                    state["learned_apps"].append(p)
        apps = [p for p in list(cfg["vpn_apps"]) + list(state["learned_apps"]) if os.path.isfile(p)]
        self.apps = sorted(set(apps), key=str.lower)

        # server ips: learned from host routes while VPN is up
        if cfg["auto_learn_server_ips"] and self.vpn_up and refresh_routes:
            learned = rules.learn_server_ips(netinfo.host_routes(), vpn_idx,
                                             {a["index"] for a in self.physical_up})
            for ip in learned:
                if ip not in state["learned_server_ips"]:
                    state["learned_server_ips"].append(ip)
                    log(f"запомнил IP сервера VPN: {ip}")

        manual, hostnames = [], []
        for item in cfg["vpn_server_ips"]:
            nets, bad = rules.parse_networks([item])
            if nets:
                manual += nets
            else:
                hostnames += bad
        for host in hostnames:
            ips = netinfo.resolve(host)
            if ips:
                state["resolved_hosts"][host] = ips
            for ip in state["resolved_hosts"].get(host, []):
                manual.append(ipaddress.ip_network(ip))
        learned_nets, _ = rules.parse_networks(state["learned_server_ips"])
        self.servers = sorted(set(manual + learned_nets), key=lambda n: (n.version, n))

        dns_nets, _ = rules.parse_networks(cfg["allow_dns_servers"])
        self.dns = [n.network_address for n in dns_nets]

        ifaces = [(a["luid"], a["alias"]) for a in self.vpn_adapters]
        self.specs = rules.build(cfg, ifaces, self.apps, self.servers, self.dns)
        self.fingerprint = rules.fingerprint(self.specs)


# ---------------------------------------------------------------- WFP

def _wfp_conditions(spec, app_cache):
    out = []
    for c in spec.conds:
        if c.kind == "loopback":
            out.append((wfp.COND_FLAGS, wfp.FWP_MATCH_FLAGS_ALL_SET, wfp.FWP_UINT32,
                        wfp.FWP_CONDITION_FLAG_IS_LOOPBACK))
        elif c.kind == "iface":
            out.append((wfp.COND_IP_LOCAL_INTERFACE, wfp.FWP_MATCH_EQUAL, wfp.FWP_UINT64, c.value))
        elif c.kind == "app":
            if c.value not in app_cache:
                app_cache[c.value] = wfp.app_id_blob(c.value)
            out.append((wfp.COND_ALE_APP_ID, wfp.FWP_MATCH_EQUAL, wfp.FWP_BYTE_BLOB_TYPE, app_cache[c.value]))
        elif c.kind == "remote":
            net = c.value
            if net.version == 4:
                out.append((wfp.COND_IP_REMOTE_ADDRESS, wfp.FWP_MATCH_EQUAL, wfp.FWP_V4_ADDR_MASK,
                            (int(net.network_address), int(net.netmask))))
            else:
                out.append((wfp.COND_IP_REMOTE_ADDRESS, wfp.FWP_MATCH_EQUAL, wfp.FWP_V6_ADDR_MASK,
                            (net.network_address.packed, net.prefixlen)))
        elif c.kind == "remote_port":
            out.append((wfp.COND_IP_REMOTE_PORT, wfp.FWP_MATCH_EQUAL, wfp.FWP_UINT16, c.value))
        elif c.kind == "local_port":
            out.append((wfp.COND_IP_LOCAL_PORT, wfp.FWP_MATCH_EQUAL, wfp.FWP_UINT16, c.value))
        elif c.kind == "proto":
            out.append((wfp.COND_IP_PROTOCOL, wfp.FWP_MATCH_EQUAL, wfp.FWP_UINT8, c.value))
        else:
            raise ValueError(c.kind)
    return out


def our_filters(engine):
    return [f for f in engine.list_filters() if f["provider"] == rules.PROVIDER_KEY]


def apply(specs):
    """Atomically replaces our filters with `specs`. Returns (added, skipped_names)."""
    app_cache, skipped, added = {}, [], 0
    with wfp.Engine() as eng:
        existing = our_filters(eng)
        eng.begin()
        try:
            eng.add_provider(rules.PROVIDER_KEY, "Universal Kill Switch", "Blocks traffic outside the VPN")
            eng.add_sublayer(rules.SUBLAYER_KEY, rules.PROVIDER_KEY, "Universal Kill Switch",
                             "Kill switch rules")
            for f in existing:
                eng.delete_filter(f["key"])
            for s in specs:
                try:
                    conds = _wfp_conditions(s, app_cache)
                except OSError as e:
                    skipped.append(f"{s.name}: {e}")
                    continue
                action = wfp.FWP_ACTION_PERMIT if s.action == "permit" else wfp.FWP_ACTION_BLOCK
                eng.add_filter(s.key, f"KillSwitch: {s.name}", wfp.LAYERS[s.layer], rules.SUBLAYER_KEY,
                               rules.PROVIDER_KEY, action, s.weight, conds)
                added += 1
            eng.commit()
        except BaseException:
            eng.abort()
            raise
    return added, skipped


def selftest():
    """Adds every filter inside a transaction and rolls it back: proves WFP accepts
    them without touching the network. Returns (added, skipped, total_system_filters)."""
    cfg, st = load_config(), load_state()
    snap = Snapshot(cfg, st)
    app_cache, skipped, added = {}, [], 0
    with wfp.Engine() as eng:
        total = len(eng.list_filters())
        eng.begin()
        try:
            eng.add_provider(rules.PROVIDER_KEY, "Universal Kill Switch (test)", "selftest")
            eng.add_sublayer(rules.SUBLAYER_KEY, rules.PROVIDER_KEY, "Universal Kill Switch (test)", "selftest")
            for s in snap.specs:
                try:
                    conds = _wfp_conditions(s, app_cache)
                except OSError as e:
                    skipped.append(f"{s.name}: {e}")
                    continue
                action = wfp.FWP_ACTION_PERMIT if s.action == "permit" else wfp.FWP_ACTION_BLOCK
                eng.add_filter(uuid4_like(s), f"KillSwitch test: {s.name}", wfp.LAYERS[s.layer],
                               rules.SUBLAYER_KEY, rules.PROVIDER_KEY, action, s.weight, conds)
                added += 1
        finally:
            eng.abort()
    return snap, added, skipped, total


def uuid4_like(spec):
    import uuid
    return uuid.uuid5(rules.NAMESPACE, "selftest|" + str(spec.key))


def remove():
    with wfp.Engine() as eng:
        existing = our_filters(eng)
        eng.begin()
        try:
            for f in existing:
                eng.delete_filter(f["key"])
            eng.delete_sublayer(rules.SUBLAYER_KEY)
            eng.delete_provider(rules.PROVIDER_KEY)
            eng.commit()
        except BaseException:
            eng.abort()
            raise
    return len(existing)


def active_filter_count():
    with wfp.Engine() as eng:
        return len(our_filters(eng))


# ---------------------------------------------------------------- high level

def enable(from_pause=False):
    cfg, st = load_config(), load_state()
    snap = Snapshot(cfg, st)
    with SystemLock():
        if from_pause and not load_state()["resume_at"]:  # user pressed "off" meanwhile
            return snap, 0, []
        added, skipped = apply(snap.specs)
        st = _save_learned(st)
        st["enabled"] = True
        st["resume_at"] = 0
        st["fingerprint"] = snap.fingerprint
        save_state(st)
    log(f"защита включена, фильтров {added}")
    for s in skipped:
        log(f"пропущено: {s}")
    return snap, added, skipped


def disable(resume_at=0):
    with SystemLock():
        n = remove()
        st = load_state()
        st["enabled"] = False
        st["resume_at"] = resume_at
        st["fingerprint"] = ""
        save_state(st)
    log(f"защита выключена, удалено фильтров {n}")
    return n


def pause(seconds):
    """Opens the internet for a while. The watcher turns protection back on by itself."""
    n = disable(resume_at=time.time() + seconds)
    log(f"пауза на {int(seconds)} с")
    return n


def sync_once(force_routes=True, force=False):
    """If enabled, re-applies filters when the system changed. Returns True if re-applied."""
    st = load_state()
    if not st["enabled"]:
        if st["resume_at"] and time.time() >= st["resume_at"]:
            enable(from_pause=True)
            log("пауза закончилась")
            return True
        return False
    cfg = load_config()
    snap = Snapshot(cfg, st, refresh_routes=force_routes)
    with SystemLock():
        st = _save_learned(st)
        if not st["enabled"]:  # turned off while we were looking around
            return False
        if snap.fingerprint == st["fingerprint"] and not force:
            return False
        added, skipped = apply(snap.specs)
        st["fingerprint"] = snap.fingerprint
        save_state(st)
    log(f"правила обновлены, фильтров {added}")
    for s in skipped:
        log(f"пропущено: {s}")
    return True


# ---------------------------------------------------------------- watcher

class SingleInstance:
    def __init__(self, name=MUTEX_NAME):
        k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
        k32.CreateMutexW.restype = ctypes.c_void_p
        self.h = k32.CreateMutexW(None, True, name)
        self.already = ctypes.get_last_error() == 183  # ERROR_ALREADY_EXISTS
        self._k32 = k32

    def release(self):
        if self.h:
            self._k32.CloseHandle(ctypes.c_void_p(self.h))
            self.h = None


def watcher_running():
    probe = SingleInstance()
    running = probe.already
    probe.release()
    return running


def watch_loop(stop_event=None):
    """Keeps filters in sync. Never removes protection on errors (fails closed)."""
    stop_event = stop_event or threading.Event()
    last_routes = 0.0
    log("слежение запущено")
    while not stop_event.is_set():
        try:
            cfg = load_config()
            now = time.time()
            refresh = now - last_routes >= 15
            if refresh:
                last_routes = now
            sync_once(force_routes=refresh)
        except Exception as e:  # keep running, protection stays as it was
            log(f"ошибка слежения: {e}")
            cfg = rules.DEFAULT_CONFIG
        stop_event.wait(max(1, int(cfg.get("poll_seconds", 3))))
    log("слежение остановлено")
