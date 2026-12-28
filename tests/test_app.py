import os
import sys
import tempfile
import threading
import time
import unittest
import xml.dom.minidom
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ks import autostart, core, i18n, programs  # noqa: E402
from ks.view import Status, clock, mask_ip, notification, view  # noqa: E402

VPN = ("wg0",)


class ViewLogic(unittest.TestCase):
    def setUp(self):
        i18n.use("ru")

    def mode(self, **kw):
        return view(Status(**kw), now=1000).mode

    def test_modes(self):
        self.assertEqual(self.mode(), "off")
        self.assertEqual(self.mode(vpn_names=VPN), "off")
        self.assertEqual(self.mode(enabled=True, filters=50, vpn_names=VPN), "safe")
        self.assertEqual(self.mode(enabled=True, filters=50), "blocked")
        self.assertEqual(self.mode(resume_at=1100), "paused")
        self.assertEqual(self.mode(resume_at=900), "off")
        self.assertEqual(self.mode(error="x"), "error")

    def test_never_claims_protection_without_real_filters(self):
        self.assertEqual(self.mode(enabled=True, filters=0, vpn_names=VPN), "off")

    def test_leftover_filters_are_shown_as_block(self):
        self.assertEqual(self.mode(enabled=False, filters=10), "blocked")

    def test_running_vpn_program_without_adapter_is_not_called_safe(self):
        self.assertEqual(self.mode(enabled=True, filters=5, vpn_apps=("x.exe",)), "blocked")

    def test_vpn_in_proxy_mode_counts_as_vpn(self):
        self.assertEqual(self.mode(enabled=True, filters=5, vpn_apps=("x.exe",), proxy=True), "safe")
        self.assertEqual(self.mode(enabled=True, filters=5, proxy=True), "blocked")  # proxy left on, program is dead

    def test_helpers(self):
        self.assertEqual(clock(300), "5:00")
        self.assertEqual(clock(59.2), "1:00")
        self.assertEqual(mask_ip("185.23.17.4"), "185.23.•••.•••")
        self.assertNotIn("17", mask_ip("2001:db8:17::1"))
        self.assertIn("закрыт", notification("safe", "blocked"))
        self.assertIsNone(notification("off", "safe"))
        self.assertIsNone(notification(None, "blocked"))


class Languages(unittest.TestCase):
    def tearDown(self):
        i18n.use("ru")

    def test_every_phrase_is_translated_with_the_same_fields(self):
        import string
        fields = lambda s: sorted(f for _, f, _, _ in string.Formatter().parse(s) if f)
        for key, row in i18n.TEXT.items():
            self.assertEqual(len(row), len(i18n.LANGS), key)
            for text in row:
                self.assertTrue(text.strip(), key)
                self.assertEqual(fields(text), fields(row[0]), key)
                self.assertNotIn("\u2014", text, key)

    def test_ukrainian_is_not_a_copy_of_russian(self):
        same = [k for k, r in i18n.TEXT.items() if r[0] == r[1]]
        self.assertLessEqual(set(same), {"pause", "pause_title", "tg"})

    def test_language_choice(self):
        self.assertEqual(i18n.system_language(0x0419), "ru")
        self.assertEqual(i18n.system_language(0x0C0A), "es")
        self.assertEqual(i18n.system_language(0x0804), "zh")
        self.assertEqual(i18n.system_language(0x0407), "en")   # German is not translated
        self.assertEqual(i18n.use("hi"), "hi")
        self.assertIn(i18n.use("junk"), i18n.CODES)

    def test_all_states_render_in_all_languages(self):
        for code in i18n.CODES:
            i18n.use(code)
            for st in (Status(), Status(True, 5, VPN), Status(True, 5), Status(resume_at=1100), Status(True), Status(error="x")):
                self.assertTrue(view(st, 1000).title)


class FakeWindows:
    """Stands in for the firewall: remembers what would be applied."""

    def __init__(self):
        self.filters = 0

    def apply(self, specs):
        self.filters = len(specs)
        return len(specs), []

    def remove(self):
        n, self.filters = self.filters, 0
        return n


class OnOff(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.win = FakeWindows()
        p = lambda n: os.path.join(self.dir.name, n)
        for name, val in dict(CONFIG_PATH=p("c.json"), STATE_PATH=p("s.json"), LOG_PATH=p("l.log"),
                              LOCK_NAME=f"Local\\kstest{os.getpid()}", apply=self.win.apply, remove=self.win.remove).items():
            m = mock.patch.object(core, name, val)
            m.start()
            self.addCleanup(m.stop)

    def test_on_off(self):
        core.enable()
        self.assertGreater(self.win.filters, 0)
        self.assertTrue(core.load_state()["enabled"])
        core.disable()
        self.assertEqual(self.win.filters, 0)
        self.assertFalse(core.sync_once(False))
        self.assertEqual(self.win.filters, 0)

    def test_off_during_detection_stays_off(self):
        core.enable()
        real, inside, go = core.Snapshot, threading.Event(), threading.Event()

        def slow(*a, **k):
            s = real(*a, **k)
            s.fingerprint = "changed"
            inside.set()
            go.wait(5)
            return s
        with mock.patch.object(core, "Snapshot", slow):
            t = threading.Thread(target=core.sync_once, args=(False,))
            t.start()
            inside.wait(5)
            core.disable()
            go.set()
            t.join(5)
        self.assertEqual(self.win.filters, 0)
        self.assertFalse(core.load_state()["enabled"])

    def test_pause_resumes_by_itself(self):
        core.enable()
        core.pause(0.3)
        self.assertEqual(self.win.filters, 0)
        self.assertFalse(core.sync_once(False))
        time.sleep(0.4)
        self.assertTrue(core.sync_once(False))
        self.assertGreater(self.win.filters, 0)
        self.assertEqual(core.load_state()["resume_at"], 0)

    def test_off_cancels_pause(self):
        core.enable()
        core.pause(0.1)
        core.disable()
        time.sleep(0.2)
        core.sync_once(False)
        self.assertEqual(self.win.filters, 0)

    def test_failed_apply_does_not_claim_on(self):
        with mock.patch.object(core, "apply", side_effect=OSError("нет прав")):
            with self.assertRaises(OSError):
                core.enable()
        self.assertFalse(core.load_state()["enabled"])

    def test_lan_setting_changes_rules(self):
        core.enable()
        before = self.win.filters
        core.update_config(allow_lan=False)
        self.assertTrue(core.sync_once(False))
        self.assertLess(self.win.filters, before)


class Autostart(unittest.TestCase):
    def test_xml(self):
        x = autostart.task_xml(r"C:\Program Files\KillSwitch\KillSwitch.exe", "--tray", "PC\\Вася & Ко")
        d = xml.dom.minidom.parseString(x.encode("utf-16"))
        get = lambda t: d.getElementsByTagName(t)[0].firstChild.data
        self.assertEqual(get("DisallowStartIfOnBatteries"), "false")
        self.assertEqual(get("ExecutionTimeLimit"), "PT0S")
        self.assertEqual(get("Command"), r"C:\Program Files\KillSwitch\KillSwitch.exe")
        self.assertEqual(get("RunLevel"), "HighestAvailable")


class Programs(unittest.TestCase):
    def test_candidates(self):
        procs = [(1, r"C:\\Windows\\System32\\svchost.exe"), (2, r"C:\\App\\zeta.exe"), (3, r"C:\\X\\MyVPN.exe"), (4, r"C:\\x\\myvpn.exe"),
                 (5, r"C:\\G\\chrome.exe"), (6, r"C:\\S\\known.exe")]
        got = programs.pick_candidates(procs, r"C:\\Windows", [r"C:\\S\\known.exe"])
        self.assertEqual(got, [r"C:\\X\\MyVPN.exe", r"C:\\App\\zeta.exe"])

    def test_browser_is_refused(self):
        self.assertTrue(programs.looks_wrong(r"C:\\G\\Chrome.exe"))
        self.assertFalse(programs.looks_wrong(r"C:\\G\\AmneziaVPN.exe"))

    def test_description_of_system_file(self):
        self.assertTrue(programs.description(os.path.join(os.environ["WINDIR"], "explorer.exe")))


if __name__ == "__main__":
    unittest.main()
