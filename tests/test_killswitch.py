import ctypes
import ipaddress
import json
import os
import subprocess
import sys
import unittest
import uuid

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ks import netinfo, rules, wfp  # noqa: E402


class StructLayout(unittest.TestCase):
    """Sizes/offsets must match the 64-bit Windows SDK layouts exactly."""

    def test_sizes(self):
        self.assertEqual(ctypes.sizeof(wfp.GUID), 16)
        self.assertEqual(ctypes.sizeof(wfp.FWP_BYTE_BLOB), 16)
        self.assertEqual(ctypes.sizeof(wfp.FWP_VALUE0), 16)
        self.assertEqual(ctypes.sizeof(wfp.FWP_CONDITION_VALUE0), 16)
        self.assertEqual(ctypes.sizeof(wfp.FWPM_FILTER_CONDITION0), 40)
        self.assertEqual(ctypes.sizeof(wfp.FWPM_ACTION0), 20)
        self.assertEqual(ctypes.sizeof(wfp.FWP_V6_ADDR_AND_MASK), 17)
        self.assertEqual(ctypes.sizeof(wfp.FWPM_PROVIDER0), 64)
        self.assertEqual(ctypes.sizeof(wfp.FWPM_SUBLAYER0), 72)
        self.assertEqual(ctypes.sizeof(wfp.FWPM_FILTER0), 200)
        self.assertEqual(ctypes.sizeof(netinfo.MIB_IF_ROW2), 1352)

    def test_filter_offsets(self):
        F = wfp.FWPM_FILTER0
        self.assertEqual(F.displayData.offset, 16)
        self.assertEqual(F.flags.offset, 32)
        self.assertEqual(F.providerKey.offset, 40)
        self.assertEqual(F.layerKey.offset, 64)
        self.assertEqual(F.subLayerKey.offset, 80)
        self.assertEqual(F.weight.offset, 96)
        self.assertEqual(F.numFilterConditions.offset, 112)
        self.assertEqual(F.filterCondition.offset, 120)
        self.assertEqual(F.action.offset, 128)
        self.assertEqual(F.filterId.offset, 176)

    def test_guid_roundtrip(self):
        u = wfp.LAYER_ALE_AUTH_CONNECT_V4
        g = wfp.GUID.from_uuid(u)
        self.assertEqual(hex(g.Data1), "0xc38d57d1")
        self.assertEqual(g.to_uuid(), u)


class Rules(unittest.TestCase):
    def cfg(self, **kw):
        c = rules.merged_config({})
        c.update(kw)
        return c

    def test_minimal_has_block_and_loopback_on_every_layer(self):
        specs = rules.build(self.cfg(allow_lan=False, allow_dhcp=False), [], [], [], [])
        self.assertEqual(len(specs), 8)
        for layer in ("connect4", "connect6", "recv4", "recv6"):
            mine = [s for s in specs if s.layer == layer]
            self.assertEqual({s.action for s in mine}, {"permit", "block"})
            block = [s for s in mine if s.action == "block"][0]
            self.assertEqual(block.weight, 0)
            self.assertEqual(block.conds, ())

    def test_block_is_lowest_weight(self):
        specs = rules.build(self.cfg(), [(1, "tun")], [r"C:\vpn.exe"],
                            [ipaddress.ip_network("1.2.3.4/32")], [ipaddress.ip_address("1.1.1.1")])
        for s in specs:
            if s.action == "permit":
                self.assertGreater(s.weight, rules.W_BLOCK)

    def test_address_families_stay_on_their_layers(self):
        specs = rules.build(self.cfg(), [], [], [ipaddress.ip_network("1.2.3.4/32"),
                                                 ipaddress.ip_network("2001:db8::1/128")], [])
        for s in specs:
            for c in s.conds:
                if c.kind == "remote":
                    self.assertEqual(s.layer.endswith("4"), c.value.version == 4, s)

    def test_keys_unique_and_stable(self):
        a = rules.build(self.cfg(), [(5, "a"), (6, "b")], [r"C:\x.exe", r"C:\y.exe"],
                        [ipaddress.ip_network("8.8.8.8/32")], [])
        b = rules.build(self.cfg(), [(6, "b"), (5, "a")], [r"C:\y.exe", r"C:\x.exe"],
                        [ipaddress.ip_network("8.8.8.8/32")], [])
        self.assertEqual(len({s.key for s in a}), len(a))
        self.assertEqual(rules.fingerprint(a), rules.fingerprint(b))
        self.assertEqual([s.key for s in a], [s.key for s in b])

    def test_fingerprint_changes_with_adapter(self):
        a = rules.build(self.cfg(), [(5, "a")], [], [], [])
        b = rules.build(self.cfg(), [(7, "a")], [], [], [])
        self.assertNotEqual(rules.fingerprint(a), rules.fingerprint(b))

    def test_lan_toggle(self):
        on = rules.build(self.cfg(allow_lan=True), [], [], [], [])
        off = rules.build(self.cfg(allow_lan=False), [], [], [], [])
        self.assertTrue(any(s.name.startswith("allow lan") for s in on))
        self.assertFalse(any(s.name.startswith("allow lan") for s in off))

    def test_dns_rule_requires_port_53(self):
        specs = rules.build(self.cfg(), [], [], [], [ipaddress.ip_address("9.9.9.9")])
        dns = [s for s in specs if s.name.startswith("allow dns")]
        self.assertEqual(len(dns), 2)
        for s in dns:
            kinds = {c.kind: c.value for c in s.conds}
            self.assertEqual(kinds["remote_port"], 53)
            self.assertEqual(str(kinds["remote"]), "9.9.9.9/32")

    def test_learn_server_ips(self):
        routes = [("185.1.2.3", 20), ("192.168.1.10", 20), ("8.8.8.8", 22), ("9.9.9.9", 99), ("bad", 20)]
        got = rules.learn_server_ips(routes, vpn_if_indexes={22}, physical_if_indexes={20})
        self.assertEqual(got, ["185.1.2.3"])

    def test_parse_networks(self):
        nets, bad = rules.parse_networks(["1.2.3.4", "10.0.0.0/8", "vpn.example.com", ""])
        self.assertEqual([str(n) for n in nets], ["1.2.3.4/32", "10.0.0.0/8"])
        self.assertEqual(bad, ["vpn.example.com"])

    def test_merged_config_ignores_unknown_and_keeps_defaults(self):
        c = rules.merged_config({"allow_lan": False, "junk": 1})
        self.assertFalse(c["allow_lan"])
        self.assertNotIn("junk", c)
        self.assertIn("wireguard", c["vpn_adapter_match"])


class Matching(unittest.TestCase):
    def test_adapter_match_and_exclude(self):
        ads = [
            {"alias": "OpenVPN Data Channel Offload for Surfshark", "description": "OpenVPN Data Channel Offload"},
            {"alias": "Ethernet 3", "description": "VirtualBox Host-Only Ethernet Adapter"},
            {"alias": "Беспроводная сеть", "description": "Intel(R) Wi-Fi 6 AX201 160MHz"},
            {"alias": "Teredo Tunneling Pseudo-Interface", "description": "Teredo"},
            {"alias": "wg0", "description": "WireGuard Tunnel"},
        ]
        cfg = rules.merged_config({})
        got = [a["alias"] for a in netinfo.match_adapters(ads, cfg["vpn_adapter_match"], cfg["vpn_adapter_exclude"])]
        self.assertEqual(got, ["OpenVPN Data Channel Offload for Surfshark", "wg0"])

    def test_process_match(self):
        procs = [(1, r"C:\Program Files\WireGuard\wireguard.exe"), (2, r"C:\Windows\explorer.exe"),
                 (3, r"C:\v2rayN\bin\xray\xray.exe"), (4, r"C:\Program Files\WhatsApp\WhatsApp.exe")]
        got = netinfo.match_processes(procs, rules.DEFAULT_CONFIG["vpn_app_match"])
        self.assertEqual(got, [r"C:\Program Files\WireGuard\wireguard.exe", r"C:\v2rayN\bin\xray\xray.exe"])


class LiveReadOnly(unittest.TestCase):
    """Read-only calls against this machine (no admin needed, nothing changes)."""

    def test_adapters_match_powershell(self):
        mine = {a["index"]: a["alias"] for a in netinfo.adapters()}
        r = subprocess.run(["powershell", "-NoProfile", "-Command",
                            "[Console]::OutputEncoding=[Text.Encoding]::UTF8; Get-NetAdapter | Select-Object Name, ifIndex | ConvertTo-Json -Compress"],
                           capture_output=True, text=True, encoding="utf-8")
        ps = json.loads(r.stdout)
        ps = [ps] if isinstance(ps, dict) else ps
        self.assertTrue(ps)
        for a in ps:
            self.assertEqual(mine.get(a["ifIndex"]), a["Name"])

    def test_processes_include_self(self):
        paths = [p.lower() for _pid, p in netinfo.processes()]
        self.assertIn(os.path.abspath(sys.executable).lower(), paths)

    def test_app_id_blob(self):
        blob = wfp.app_id_blob(sys.executable)
        text = blob.decode("utf-16-le", errors="ignore").lower()
        self.assertIn("\\device\\", text)
        self.assertTrue(text.endswith("python.exe\x00") or text.endswith("python.exe"))


if __name__ == "__main__":
    unittest.main()
