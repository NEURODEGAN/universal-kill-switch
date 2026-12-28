"""Turns settings + detected state into a list of WFP filter specs. Pure logic, no WinAPI."""
import hashlib
import ipaddress
import json
import uuid
from dataclasses import dataclass, field

NAMESPACE = uuid.UUID("6b1f3c2e-7a0d-4f5e-9c1b-2d8e4a6f0b31")
PROVIDER_KEY = uuid.uuid5(NAMESPACE, "provider")
SUBLAYER_KEY = uuid.uuid5(NAMESPACE, "sublayer")

W_LOOPBACK = 15
W_VPN_IFACE = 14
W_VPN_APP = 13
W_VPN_SERVER = 12
W_LAN = 11
W_SERVICE = 10
W_BLOCK = 0

LAN_V4 = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16",
          "224.0.0.0/4", "255.255.255.255/32"]
LAN_V6 = ["fe80::/10", "fc00::/7", "ff00::/8"]

DEFAULT_CONFIG = {
    "allow_lan": True,
    "allow_dhcp": True,
    "vpn_adapter_match": [
        "tap", "tun", "wintun", "wireguard", "openvpn", "data channel offload", "nordlynx",
        "amnezia", "hiddify", "sing-box", "singbox", "outline", "clash", "mihomo", "proton",
        "surfshark", "mullvad", "windscribe", "expressvpn", "warp", "happ", "v2ray", "xray",
        "nekoray", "nekobox", "throne", "karing", "hysteria",
    ],
    "vpn_adapter_exclude": [
        "virtualbox", "hyper-v", "vmware", "bluetooth", "loopback", "wan miniport",
        "kernel debug", "teredo", "isatap", "6to4", "wi-fi direct", "ip-https",
    ],
    "auto_detect_apps": True,
    "vpn_app_match": [
        "openvpn", "wireguard", "amneziawg", "amnezia", "xray", "v2ray", "sing-box", "singbox",
        "hiddify", "nekoray", "nekobox", "throne", "karing", "clash", "mihomo", "happ",
        "outline", "tun2socks", "hysteria", "tuic", "naive", "shadowsocks", "ss-local",
        "trojan", "protonvpn", "nordvpn", "surfshark", "windscribe", "mullvad", "expressvpn",
        "warp-svc", "psiphon", "lantern", "obfs4proxy", "lyrebird", "tor.exe",
    ],
    "vpn_apps": [],
    "auto_learn_server_ips": True,
    "vpn_server_ips": [],
    "allow_dns_servers": [],
    "poll_seconds": 3,
    "language": "",
    "window_zoom": 1.0,
}


@dataclass(frozen=True)
class Cond:
    kind: str   # loopback | iface | app | remote | remote_port | local_port | proto
    value: object


@dataclass(frozen=True)
class FilterSpec:
    name: str
    layer: str          # connect4 | connect6 | recv4 | recv6
    action: str         # permit | block
    weight: int
    conds: tuple = field(default_factory=tuple)

    @property
    def key(self):
        return uuid.uuid5(NAMESPACE, f"{self.layer}|{self.name}")


def merged_config(user_cfg):
    cfg = json.loads(json.dumps(DEFAULT_CONFIG))
    for k, v in (user_cfg or {}).items():
        if k in cfg:
            cfg[k] = v
    return cfg


def parse_networks(items):
    """IPs / CIDRs -> list of ip_network; invalid entries are returned separately."""
    nets, bad = [], []
    for s in items:
        s = str(s).strip()
        if not s:
            continue
        try:
            nets.append(ipaddress.ip_network(s, strict=False))
        except ValueError:
            bad.append(s)
    return nets, bad


def _layers(version):
    return ("connect4", "recv4") if version == 4 else ("connect6", "recv6")


def build(cfg, vpn_ifaces, vpn_apps, server_nets, dns_servers):
    """cfg: merged config; vpn_ifaces: [(luid, label)]; vpn_apps: [path];
    server_nets: [ip_network]; dns_servers: [ip_address]. Returns sorted [FilterSpec]."""
    specs = []
    all_layers = ("connect4", "recv4", "connect6", "recv6")

    for layer in all_layers:
        specs.append(FilterSpec("allow loopback", layer, "permit", W_LOOPBACK, (Cond("loopback", True),)))
        specs.append(FilterSpec("block everything else", layer, "block", W_BLOCK))

    for luid, label in sorted(set(vpn_ifaces)):
        for layer in all_layers:
            specs.append(FilterSpec(f"allow vpn adapter {label} [{luid}]", layer, "permit", W_VPN_IFACE,
                                    (Cond("iface", luid),)))

    for path in sorted(set(vpn_apps), key=str.lower):
        for layer in all_layers:
            specs.append(FilterSpec(f"allow vpn app {path.lower()}", layer, "permit", W_VPN_APP,
                                    (Cond("app", path),)))

    for net in sorted(set(server_nets), key=lambda n: (n.version, n)):
        for layer in _layers(net.version):
            specs.append(FilterSpec(f"allow vpn server {net}", layer, "permit", W_VPN_SERVER,
                                    (Cond("remote", net),)))

    if cfg.get("allow_lan"):
        for s in LAN_V4 + LAN_V6:
            net = ipaddress.ip_network(s)
            for layer in _layers(net.version):
                specs.append(FilterSpec(f"allow lan {net}", layer, "permit", W_LAN, (Cond("remote", net),)))

    if cfg.get("allow_dhcp"):
        specs.append(FilterSpec("allow dhcp", "connect4", "permit", W_SERVICE,
                                (Cond("proto", 17), Cond("remote_port", 67))))
        specs.append(FilterSpec("allow dhcp", "recv4", "permit", W_SERVICE,
                                (Cond("proto", 17), Cond("local_port", 68))))
        specs.append(FilterSpec("allow dhcpv6", "connect6", "permit", W_SERVICE,
                                (Cond("proto", 17), Cond("remote_port", 547))))
        specs.append(FilterSpec("allow dhcpv6", "recv6", "permit", W_SERVICE,
                                (Cond("proto", 17), Cond("local_port", 546))))

    for ip in sorted(set(dns_servers), key=lambda a: (a.version, a)):
        net = ipaddress.ip_network(ip)
        layer = "connect4" if ip.version == 4 else "connect6"
        for proto in (17, 6):
            specs.append(FilterSpec(f"allow dns {ip} proto {proto}", layer, "permit", W_SERVICE,
                                    (Cond("remote", net), Cond("proto", proto), Cond("remote_port", 53))))

    specs.sort(key=lambda s: (s.layer, -s.weight, s.name))
    return specs


def fingerprint(specs):
    h = hashlib.sha256()
    for s in specs:
        h.update(repr((s.name, s.layer, s.action, s.weight, s.conds)).encode())
    return h.hexdigest()


def learn_server_ips(routes, vpn_if_indexes, physical_if_indexes):
    """From host routes pick ones that leave through a physical adapter (VPN server endpoints)."""
    found = []
    for ip, ifindex in routes:
        if ifindex in vpn_if_indexes or ifindex not in physical_if_indexes:
            continue
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if addr.is_private or addr.is_loopback or addr.is_multicast or addr.is_link_local or addr.is_unspecified:
            continue
        found.append(str(addr))
    return sorted(set(found))
