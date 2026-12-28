"""KillSwitch: window + tray icon on top of ks.core.

    app.py              open the window (asks for administrator rights)
    app.py --tray       start hidden in the tray (used by autostart)
    app.py --off        emergency: remove the block, internet works normally
    app.py --cleanup    close the running app, remove the block and autostart (used by the uninstaller)
    app.py --quit       close the running app, protection stays as it is (used by the installer on update)
"""
import ctypes
import json
import os
import queue
import socket
import subprocess
import sys
import threading
import time
import urllib.request
import webbrowser
from tkinter import filedialog

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)

from ks import autostart, core, i18n, netinfo, programs  # noqa: E402
from ks.i18n import t  # noqa: E402
from ks.view import Status, mask_ip, notification, view  # noqa: E402

VERSION = "1.0"
CHANNEL = "https://t.me/NEURODEGAN"
PAUSES = (5, 30, 60)  # minutes
FROZEN = getattr(sys, "frozen", False)
DEMO = not FROZEN and "--demo" in sys.argv   # interface only, for development: no rules, no admin
APP_MUTEX, SHOW_EVENT, QUIT_EVENT = "Global\\KillSwitchApp", "Global\\KillSwitchAppShow", "Global\\KillSwitchAppQuit"
MB_YESNO, MB_ICONWARN, MB_ICONERR, MB_ICONINFO, IDYES = 4, 0x30, 0x10, 0x40, 6

k32 = ctypes.WinDLL("kernel32.dll", use_last_error=True)
for _f in ("CreateEventW", "OpenEventW"):
    getattr(k32, _f).restype = ctypes.c_void_p
k32.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
k32.SetEvent.argtypes = [ctypes.c_void_p]


def message(text, flags=MB_ICONINFO, parent=0):
    return ctypes.windll.user32.MessageBoxW(parent, text, "NEURODEGAN KillSwitch", flags)


def command(*args):
    if FROZEN:
        return sys.executable, subprocess.list2cmdline(args)
    pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    return (pyw if os.path.exists(pyw) else sys.executable), subprocess.list2cmdline([os.path.abspath(__file__), *args])


def signal(name):
    h = k32.OpenEventW(2, False, name)  # EVENT_MODIFY_STATE
    if not h:
        return False
    k32.SetEvent(h)
    return True


def quit_running(timeout=15):
    if not signal(QUIT_EVENT):
        return True
    end = time.time() + timeout
    while time.time() < end:
        probe = core.SingleInstance(APP_MUTEX)
        busy = probe.already
        probe.release()
        if not busy:
            return True
        time.sleep(0.2)
    return False


def stop_others():
    """Installer/uninstaller only: closes leftover copies (a forgotten message box also locks the files)."""
    if not FROZEN:
        return
    me = os.path.normcase(sys.executable)
    for pid, path in netinfo.processes():
        if pid != os.getpid() and os.path.normcase(path) == me:
            subprocess.run(["taskkill", "/F", "/PID", str(pid)], capture_output=True, creationflags=0x08000000)


# ---------------------------------------------------------------- system state

def read_status():
    if DEMO:
        return DEMO_STATES[demo_step[0] % len(DEMO_STATES)]
    st = core.load_state()
    try:
        cfg = core.load_config()
        ads = [a for a in netinfo.match_adapters(netinfo.adapters(), cfg["vpn_adapter_match"], cfg["vpn_adapter_exclude"])
               if a["up"] and not netinfo.is_filter_row(a)]
        apps = netinfo.match_processes(netinfo.processes(), cfg["vpn_app_match"])
        return Status(st["enabled"], core.active_filter_count(), tuple(a["alias"] for a in ads), tuple(apps), st["resume_at"],
                      programs.local_proxy_on())
    except OSError as e:
        return Status(st["enabled"], error=str(e))


demo_step = [int(os.environ.get("KS_DEMO_STEP", 0))]
DEMO_STATES = [Status(vpn_names=("SurfsharkWireGuard",)),
               Status(True, 50, ("SurfsharkWireGuard",)),
               Status(True, 46),
               Status(resume_at=time.time() + 272, vpn_names=("SurfsharkWireGuard",))]


def direct_connection():
    """True when something gets out past the VPN. A blocked attempt fails at once, unlike a DNS lookup."""
    try:
        socket.create_connection(("1.1.1.1", 443), 3).close()
        return True
    except OSError:
        return False


def lookup_ip():
    """Current public address and country, or None when the internet is unreachable."""
    for url in ("https://api.country.is/", "https://api.ipify.org?format=json"):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
            with urllib.request.urlopen(req, timeout=6) as r:
                d = json.load(r)
            if d.get("ip"):
                return d["ip"], d.get("country", "")
        except (OSError, ValueError):
            continue
    return None


# ---------------------------------------------------------------- window

def run_app(hidden):
    import customtkinter as ctk
    import pystray
    from ks import art

    FACE, LINE, INK, DIM = "#121318", "#262932", "#f3f4f7", "#9aa1ae"
    ctk.set_appearance_mode("dark")

    class App(ctk.CTk):
        W, H = 800, 480

        def __init__(self):
            super().__init__(fg_color=art.BG)
            self.title("NEURODEGAN KillSwitch")
            self.zoom = 1.0
            fit = min(self.winfo_screenwidth() / self.W, (self.winfo_screenheight() - 90) / self.H) / self._get_window_scaling()
            saved = 1.0 if DEMO else core.load_config()["window_zoom"]
            self.set_zoom(max(0.6, min(float(saved), fit)) if isinstance(saved, (int, float)) else 1.0)
            self.geometry(f"{int(self.W * self.zoom)}x{int(self.H * self.zoom)}")
            self.minsize(int(self.W * 0.8), int(self.H * 0.8)) if fit > 0.8 else None
            self.zoom_timer = None
            self.ui = queue.Queue()        # callables to run on the window thread
            self.busy = False
            self.stop = threading.Event()
            self.mode = None
            self.ip = None
            self.ip_shown = False
            self.view = None
            self.pics = {}
            self.build()
            ico = os.path.join(core.BASE_DIR, "app.ico") if not DEMO else os.path.join(os.environ["TEMP"], "ks_demo.ico")
            try:
                art.icon().save(ico, sizes=[(16, 16), (32, 32), (48, 48), (256, 256)])
                self.after(300, lambda: self.iconbitmap(ico))
            except OSError:
                pass
            self.protocol("WM_DELETE_WINDOW", self.hide)
            item = pystray.MenuItem
            can_pause = lambda _i: self.mode in ("safe", "blocked")
            self.tray = pystray.Icon("KillSwitch", art.icon("off", 64), "NEURODEGAN KillSwitch", pystray.Menu(
                item(lambda _i: t("tray_open"), lambda: self.ui.put(self.show), default=True),
                item(lambda _i: self.view.button if self.view else t("btn_on"), lambda: self.ui.put(self.toggle)),
                *[item(lambda _i, m=m: f"{t('pause')}: {pause_label(m)}", self.tray_pause(m), visible=can_pause) for m in PAUSES],
                pystray.Menu.SEPARATOR,
                item(lambda _i: t("tray_exit"), lambda: self.ui.put(self.quit_app))))
            self.tray.run_detached()
            threading.Thread(target=self.poll_loop, daemon=True).start()
            if not DEMO:
                threading.Thread(target=self.watch, daemon=True).start()
                threading.Thread(target=self.listen, args=(SHOW_EVENT, self.show), daemon=True).start()
                threading.Thread(target=self.listen, args=(QUIT_EVENT, self.close), daemon=True).start()
            self.bind("<Configure>", self.on_resize, add="+")
            self.after(50, self.pump)
            if DEMO and os.environ.get("KS_DEMO_MENU"):
                self.after(800, self.toggle_languages)
            if DEMO and os.environ.get("KS_DEMO_GUIDE"):
                self.after(800, self.open_guide)

        def tray_pause(self, minutes):
            return lambda: self.ui.put(lambda: self.pause(minutes))

        # ---- size: everything grows together with the window
        def set_zoom(self, zoom):
            self.zoom = round(zoom, 2)
            self.pics = {}
            ctk.set_widget_scaling(self.zoom)

        def on_resize(self, event):
            if event.widget is self:
                if self.zoom_timer:
                    self.after_cancel(self.zoom_timer)
                self.zoom_timer = self.after(120, self.apply_resize)  # wait until dragging settles

        def apply_resize(self):
            self.zoom_timer = None
            k = self._get_window_scaling()
            zoom = round(min(self.winfo_width() / k / self.W, self.winfo_height() / k / self.H), 2)
            if self.state() == "iconic" or not 0.5 <= zoom <= 6 or abs(zoom - self.zoom) < 0.015:
                return
            self.set_zoom(zoom)
            self.paint_all()
            if not DEMO:
                try:
                    core.update_config(window_zoom=self.zoom)
                except OSError as e:
                    core.log(f"размер окна не сохранился: {e}")

        def paint_all(self):
            self.lbl_logo.configure(image=self.picture("logo", lambda k: art.logo(int(104 * k)), 104, 104))
            if self.view:
                self.paint_power()
                self.paint_route()

        # ---- layout
        def font(self, size, bold=False):
            if i18n.current() == "zh":  # the default fallback draws traditional shapes
                return ctk.CTkFont("Microsoft YaHei UI", size, "bold" if bold else "normal")
            return ctk.CTkFont("Segoe UI Semibold" if bold else "Segoe UI", size)

        def build(self):
            self.root_frame = ctk.CTkFrame(self, fg_color=art.BG, width=self.W, height=self.H)
            self.root_frame.place(relx=.5, rely=.5, anchor="center")
            self.root_frame.grid_propagate(False)
            self.root_frame.columnconfigure(1, weight=1)
            self.root_frame.rowconfigure(0, weight=1)
            left = ctk.CTkFrame(self.root_frame, fg_color="transparent", width=420)
            left.pack_propagate(False)
            left.grid(row=0, column=0, sticky="nsew", pady=(6, 18))
            self.power = ctk.CTkLabel(left, text="", cursor="hand2")
            self.power.pack()
            self.power.bind("<Button-1>", lambda _e: self.toggle())
            self.power.bind("<Enter>", lambda _e: self.paint_power(True))
            self.power.bind("<Leave>", lambda _e: self.paint_power(False))
            self.lbl_hint = ctk.CTkLabel(left, text="", font=self.font(13), text_color=DIM, height=18)
            self.lbl_hint.place(relx=.5, y=246, anchor="center")
            self.lbl_title = ctk.CTkLabel(left, text=t("checking"), font=self.font(27, True), text_color=INK)
            self.lbl_title.pack(pady=(4, 2))
            self.lbl_text = ctk.CTkLabel(left, text="", font=self.font(14), text_color=DIM, wraplength=370, height=42)
            self.lbl_text.pack()
            self.route = ctk.CTkLabel(left, text="")
            self.route.pack(pady=(14, 0))
            names = ctk.CTkFrame(left, fg_color="transparent", width=348, height=20)
            names.pack()
            for x, name in ((.13, t("pc")), (.5, "VPN"), (.87, t("net"))):
                ctk.CTkLabel(names, text=name, font=self.font(12), text_color=DIM, height=18).place(relx=x, rely=.5, anchor="center")

            right = ctk.CTkFrame(self.root_frame, fg_color="transparent")
            right.grid(row=0, column=1, sticky="nsew", padx=(0, 24), pady=(16, 20))
            brand = ctk.CTkFrame(right, fg_color="transparent")
            brand.pack(fill="x")
            self.lbl_logo = ctk.CTkLabel(brand, text="", cursor="hand2")
            self.lbl_logo.configure(image=self.picture("logo", lambda k: art.logo(int(104 * k)), 104, 104))
            self.lbl_logo.pack(side="left")
            words = ctk.CTkFrame(brand, fg_color="transparent")
            words.pack(side="left", padx=(8, 0))
            ctk.CTkLabel(words, text="NEURODEGAN", font=ctk.CTkFont("Segoe UI Black", 26), text_color=INK, height=32).pack(anchor="w")
            ctk.CTkLabel(words, text="KillSwitch", font=self.font(20, True), text_color=art.BRAND, height=26).pack(anchor="w")

            code = i18n.current().upper()
            self.btn_lang = ctk.CTkButton(right, text=code + "  ▾", width=58, height=28, corner_radius=8, fg_color=FACE, hover_color="#1c1e25",
                                          border_width=1, border_color=LINE, text_color=INK, font=self.font(12, True), command=self.toggle_languages)
            self.btn_lang.place(relx=1, y=0, anchor="ne")

            style = dict(height=38, corner_radius=10, fg_color=FACE, hover_color="#1c1e25", border_width=1, border_color=LINE,
                         text_color=INK, font=self.font(14), text_color_disabled="#596273")
            row = ctk.CTkFrame(right, fg_color="transparent")
            row.pack(fill="x", pady=(6, 0))
            row.columnconfigure((1, 2, 3), weight=1, uniform="b")
            ctk.CTkLabel(row, text=t("pause"), font=self.font(14), text_color=DIM).grid(row=0, column=0, padx=(2, 10))
            self.btn_pause = []
            for n, m in enumerate(PAUSES):
                b = ctk.CTkButton(row, text=pause_label(m), width=60, command=lambda m=m: self.pause(m), **style)
                b.grid(row=0, column=n + 1, sticky="ew", padx=(0 if n == 0 else 6, 0))
                self.btn_pause.append(b)
            self.btn_ip = ctk.CTkButton(right, text=t("check_ip"), command=self.check_ip, **style)
            self.btn_ip.pack(fill="x", pady=(8, 0))
            self.lbl_ip = ctk.CTkLabel(right, text="", font=self.font(13), text_color=DIM, height=24, cursor="hand2")
            self.lbl_ip.pack(pady=(2, 2))
            self.lbl_ip.bind("<Button-1>", lambda _e: self.reveal_ip())

            box = ctk.CTkFrame(right, fg_color=FACE, corner_radius=12, border_width=1, border_color=LINE)
            box.pack(fill="x")
            cfg = core.load_config() if not DEMO else {"allow_lan": True}
            self.sw_auto = self.switch(box, t("autostart"), not DEMO and autostart.enabled(), self.set_autostart)
            self.sw_lan = self.switch(box, t("lan"), cfg["allow_lan"], self.set_lan)
            line = ctk.CTkFrame(box, fg_color="transparent")
            line.pack(fill="x", padx=16, pady=(8, 12))
            ctk.CTkLabel(line, text=t("not_found"), font=self.font(14), text_color=INK).pack(side="left")
            ctk.CTkButton(line, text=t("what_do"), width=96, height=28, corner_radius=8, fg_color="#24262e", hover_color="#30333d",
                          text_color=INK, font=self.font(13), command=self.open_guide).pack(side="right", padx=(0, 6))

            ctk.CTkLabel(right, text=t("free", v=VERSION), font=self.font(12), text_color="#7a8291",
                         height=18).pack(side="bottom", pady=(8, 0))
            ctk.CTkButton(right, text=t("tg") + "  t.me/NEURODEGAN", height=46, corner_radius=10, fg_color=art.BRAND,
                          hover_color="#ffa64d", text_color="#160a00", font=self.font(15, True),
                          command=lambda: open_link(CHANNEL)).pack(side="bottom", fill="x")
            self.lbl_logo.bind("<Button-1>", lambda _e: open_link(CHANNEL))

        def toggle_languages(self):
            if getattr(self, "lang_menu", None):
                return self.close_languages()
            box = self.lang_menu = ctk.CTkFrame(self.root_frame, fg_color="#15161b", corner_radius=12, border_width=1, border_color="#33363f")
            for code, name in i18n.LANGS:
                on = code == i18n.current()
                ctk.CTkButton(box, text=("✓   " if on else "      ") + name, anchor="w", width=190, height=34, corner_radius=8, fg_color="transparent",
                              hover_color="#24262e", text_color=art.BRAND if on else INK, font=self.font(14),
                              command=lambda c=code: self.set_language(c)).pack(padx=6, pady=(6 if code == "ru" else 0, 6 if code == "hi" else 0))
            box.place(relx=1, x=-24, y=50, anchor="ne")
            box.lift()
            self.away = self.bind("<Button-1>", self.click_away, add="+")

        def click_away(self, event):
            w = str(event.widget)
            if getattr(self, "lang_menu", None) and not w.startswith((str(self.lang_menu), str(self.btn_lang))):
                self.close_languages()

        def close_languages(self):
            if getattr(self, "lang_menu", None):
                self.lang_menu.destroy()
                self.lang_menu = None

        def set_language(self, code):
            self.close_languages()
            if code == i18n.current():
                return
            i18n.use(code)
            if not DEMO:
                try:
                    core.update_config(language=code)
                except OSError as e:
                    core.log(f"язык не сохранился: {e}")
            if getattr(self, "guide", None) and self.guide.winfo_exists():
                self.guide.destroy()
            old = self.root_frame
            self.build()
            old.destroy()
            self.view = None
            self.refresh_now()

        def switch(self, parent, text, value, on_change):
            line = ctk.CTkFrame(parent, fg_color="transparent")
            line.pack(fill="x", padx=16, pady=(10, 0))
            ctk.CTkLabel(line, text=text, font=self.font(14), text_color=INK).pack(side="left")
            s = ctk.CTkSwitch(line, text="", width=44, progress_color=art.COLORS["safe"], button_color="#f4f6fa",
                              button_hover_color="#ffffff", fg_color="#3a4250")
            s.configure(command=lambda: on_change(bool(s.get())))
            if value:
                s.select()
            s.pack(side="right")
            return s

        def picture(self, key, make, w, h):
            if key not in self.pics:  # render at the real pixel size so it stays sharp on scaled displays
                k = self._get_window_scaling() * self.zoom
                self.pics[key] = ctk.CTkImage(make(k), size=(w, h))
            return self.pics[key]

        def paint_power(self, hover=False):
            mode = self.view.mode if self.view else "off"
            self.power.configure(image=self.picture(("p", mode, hover), lambda k: art.power_button(mode, int(250 * k), hover), 250, 250))

        def paint_route(self):
            v = self.view
            self.route.configure(image=self.picture(
                ("r", v.link_vpn, v.link_net), lambda k: art.route(v.link_vpn, v.link_net, int(348 * k), int(62 * k)), 348, 62))

        # ---- state
        def pump(self):
            try:
                while True:
                    self.ui.get_nowait()()
            except queue.Empty:
                pass
            if not self.stop.is_set():
                self.after(50, self.pump)

        def poll_loop(self):
            while not self.stop.is_set():
                self.refresh_now()
                self.stop.wait(1.0)

        def refresh_now(self):
            st = read_status()
            self.ui.put(lambda: self.render(st))

        def render(self, st):
            v = view(st, time.time())
            if v == self.view:
                return
            old, self.view, self.mode = self.mode, v, v.mode
            self.lbl_title.configure(text=v.title, text_color=INK if v.mode in ("off", "error") else art.COLORS[v.mode])
            self.lbl_text.configure(text=v.text)
            self.lbl_hint.configure(text=v.hint)
            if old != v.mode or not self.power.cget("image"):
                self.paint_power()
            self.paint_route()
            for b in self.btn_pause:
                b.configure(state="normal" if v.mode in ("safe", "blocked") else "disabled")
            if old != v.mode:
                self.lbl_ip.configure(text="")
                self.tray.icon = art.icon(v.mode if v.mode in ("safe", "blocked", "paused") else "off", 64)
                self.tray.title = f"KillSwitch: {v.title}"[:120]
                note = notification(old, v.mode)
                if note and not self.busy:
                    try:
                        self.tray.notify(note, "NEURODEGAN KillSwitch")
                    except OSError:
                        pass
            self.tray.update_menu()

        def watch(self):
            inst = core.SingleInstance()
            while inst.already and not self.stop.is_set():  # the console version is already watching
                inst.release()
                self.stop.wait(5)
                inst = core.SingleInstance()
            try:
                core.watch_loop(self.stop)
            finally:
                inst.release()

        def listen(self, name, action):
            h = k32.CreateEventW(None, False, False, name)
            while not self.stop.is_set():
                if k32.WaitForSingleObject(h, 500) == 0:
                    self.ui.put(action)

        # ---- actions
        def work(self, job):
            if self.busy:
                return
            self.busy = True
            self.lbl_title.configure(text=t("wait"), text_color=INK)

            def go():
                err = None
                try:
                    job()
                except Exception as e:
                    err = str(e)
                    core.log(f"ошибка: {e}")
                st = read_status()

                def done():
                    self.view = None
                    self.render(st)
                    self.busy = False
                    if err:
                        message(t("failed", e=err), MB_ICONERR, self.hwnd())
                self.ui.put(done)
            threading.Thread(target=go, daemon=True).start()

        def hwnd(self):
            return ctypes.windll.user32.GetAncestor(self.winfo_id(), 2) if self.winfo_viewable() else 0

        def toggle(self):
            if self.busy or not self.view:
                return
            if DEMO:
                demo_step[0] += 1
                return self.refresh_now()
            if self.mode in ("safe", "blocked"):
                return self.work(core.disable)
            if self.view.link_vpn == "none" and message(
                    t("q_novpn"), MB_YESNO | MB_ICONWARN, self.hwnd()) != IDYES:
                return
            self.work(self.turn_on)

        def turn_on(self):
            core.enable()
            # without the app running after a reboot, a reconnected VPN would stay blocked
            if not autostart.enabled():
                ok, err = autostart.enable(*command("--tray"))
                if ok:
                    self.ui.put(self.sw_auto.select)
                else:
                    core.log(f"автозапуск не включился: {err}")

        def pause(self, minutes):
            if self.mode in ("safe", "blocked") and not DEMO:
                self.work(lambda: core.pause(minutes * 60))

        def set_autostart(self, on):
            if DEMO:
                return
            if not on and self.mode in ("safe", "blocked", "paused") and message(
                    t("q_auto"), MB_YESNO | MB_ICONWARN, self.hwnd()) != IDYES:
                self.sw_auto.select()
                return

            def job():
                ok, err = autostart.enable(*command("--tray")) if on else autostart.disable()
                if not ok:
                    self.ui.put(self.sw_auto.deselect if on else self.sw_auto.select)
                    raise OSError(err)
            self.work(job)

        def set_lan(self, on):
            if not DEMO:
                self.work(lambda: (core.update_config(allow_lan=on), core.sync_once(force_routes=False)))

        def open_guide(self):
            if getattr(self, "guide", None) and self.guide.winfo_exists():
                return self.guide.focus_force()
            g = self.guide = ctk.CTkToplevel(self, fg_color=art.BG)
            g.title(t("g_title"))
            g.geometry(f"{int(520 * self.zoom)}x{int(500 * self.zoom)}+{self.winfo_x() + 60}+{max(0, self.winfo_y() - 10)}")
            g.resizable(False, False)
            g.transient(self)
            self.guide_all = False
            self.fill_guide()
            g.after(150, lambda: g.winfo_exists() and (g.grab_set(), g.focus_force()))

        def fill_guide(self):
            g = self.guide
            for w in g.winfo_children():
                w.destroy()
            if DEMO:
                found, added = ([] if os.environ["KS_DEMO_GUIDE"] == "2" else [r"C:\VPN\Surfshark.exe"]), []
            else:
                st, cfg = core.load_state(), core.load_config()
                running = netinfo.match_processes(netinfo.processes(), cfg["vpn_app_match"])
                found = [p for p in dict.fromkeys(running + st["learned_apps"]) if os.path.isfile(p)]
                added = [p for p in cfg["vpn_apps"] if os.path.isfile(p)]
            ctk.CTkLabel(g, text=t("g_title"), font=self.font(22, True), text_color=INK).pack(anchor="w", padx=24, pady=(16, 6))

            if found:
                names = ", ".join(sorted({programs.stem(p).split(".")[0] for p in found}, key=str.lower))
                head, text, col = t("g_ok"), t("g_ok_text", names=names), art.COLORS["safe"]
            elif added:
                head, text, col = t("g_done"), t("g_done_text"), art.COLORS["safe"]
            else:
                head, text, col = t("g_no"), t("g_no_text"), art.BRAND
            card = ctk.CTkFrame(g, fg_color=FACE, corner_radius=12, border_width=1, border_color=LINE)
            card.pack(fill="x", padx=24)
            ctk.CTkLabel(card, text=head, font=self.font(15, True), text_color=col, height=22).pack(anchor="w", padx=16, pady=(10, 0))
            ctk.CTkLabel(card, text=text, font=self.font(13), text_color=DIM, height=20, wraplength=440, justify="left").pack(anchor="w", padx=16, pady=(0, 10))

            small = dict(height=28, corner_radius=8, font=self.font(13))
            if found and not self.guide_all:
                ctk.CTkLabel(g, justify="left", font=self.font(15), text_color=INK, text=t("g_next")).pack(anchor="w", padx=24, pady=(20, 0))
                ctk.CTkButton(g, text=t("g_got"), height=44, corner_radius=10, fg_color=art.BRAND, hover_color="#ffa64d", text_color="#160a00",
                              font=self.font(15, True), command=g.destroy).pack(fill="x", padx=24, pady=(26, 0))

                def more():
                    self.guide_all = True
                    self.fill_guide()
                ctk.CTkButton(g, text=t("g_other"), command=more, fg_color="#24262e", hover_color="#30333d",
                              text_color=INK, **small).pack(pady=(12, 0))
                return

            ctk.CTkLabel(g, justify="left", font=self.font(14), text_color=INK, text=t("g_steps")).pack(anchor="w", padx=24, pady=(12, 8))

            box = ctk.CTkScrollableFrame(g, fg_color=FACE, corner_radius=12, border_width=1, border_color=LINE, height=170)
            box.pack(fill="both", expand=True, padx=24)

            def row(path, label, action, accent):
                line = ctk.CTkFrame(box, fg_color="transparent", width=432, height=30)
                line.pack_propagate(False)
                line.pack(anchor="w", pady=2, padx=(4, 0))
                ctk.CTkButton(line, text=label, width=110, command=action, fg_color=art.BRAND if accent else "#24262e",
                              hover_color="#ffa64d" if accent else "#30333d", text_color="#160a00" if accent else INK, **small).pack(side="right")
                title = (programs.description(path) or programs.stem(path))[:28]
                ctk.CTkLabel(line, text=title, font=self.font(14), text_color=INK, height=28).pack(side="left")
                ctk.CTkLabel(line, text=os.path.basename(path)[:20], font=self.font(12), text_color="#7a8291", height=28).pack(side="left", padx=8)

            for p in added:
                row(p, t("g_remove"), lambda p=p: self.change_vpn(p, False), False)
            for p in programs.candidates(skip=found + added)[:60]:
                row(p, t("g_mine"), lambda p=p: self.change_vpn(p, True), True)

            foot = ctk.CTkFrame(g, fg_color="transparent")
            foot.pack(fill="x", padx=24, pady=(10, 14))
            ctk.CTkButton(foot, text=t("g_refresh"), width=130, command=self.fill_guide, fg_color="#24262e", hover_color="#30333d",
                          text_color=INK, **small).pack(side="left")
            ctk.CTkButton(foot, text=t("g_browse"), width=200, command=self.browse_vpn, fg_color="#24262e",
                          hover_color="#30333d", text_color=INK, **small).pack(side="right")

        def browse_vpn(self):
            path = filedialog.askopenfilename(parent=self.guide, title=t("g_pick"), filetypes=[("EXE", "*.exe")])
            if path:
                self.change_vpn(os.path.normpath(path), True)

        def change_vpn(self, path, add):
            if DEMO or self.busy:
                return
            if add and programs.looks_wrong(path):
                return message(t("g_bad", n=os.path.basename(path)), MB_ICONWARN, self.hwnd())
            if add and message(t("g_sure", n=os.path.basename(path)), MB_YESNO, self.hwnd()) != IDYES:
                return

            def job():
                apps = [a for a in core.load_config()["vpn_apps"] if a.lower() != path.lower()]
                core.update_config(vpn_apps=apps + [path] if add else apps)
                core.sync_once(force_routes=False)
                self.ui.put(lambda: self.guide.winfo_exists() and self.fill_guide())
            self.work(job)

        def check_ip(self):
            blocked = self.mode == "blocked"
            self.btn_ip.configure(state="disabled", text=t("checking"))

            def go():
                res = ("185.23.17.4", "NL") if DEMO else None if blocked and not direct_connection() else lookup_ip()
                self.ui.put(lambda: self.show_ip(res))
            threading.Thread(target=go, daemon=True).start()

        def show_ip(self, res):
            self.btn_ip.configure(state="normal", text=t("check_ip"))
            self.ip, self.ip_shown = res, False
            if res:
                self.lbl_ip.configure(text=self.ip_line(), text_color=INK)
            else:
                blocked = self.mode == "blocked"
                self.lbl_ip.configure(text=t("ip_closed" if blocked else "ip_fail"),
                                      text_color=art.COLORS["blocked"] if blocked else DIM)

        def reveal_ip(self):
            if self.ip and self.lbl_ip.cget("text"):
                self.ip_shown = not self.ip_shown
                self.lbl_ip.configure(text=self.ip_line())

        def ip_line(self):
            ip, country = self.ip
            return f"{t('ip_seen', ip=ip if self.ip_shown else mask_ip(ip))}  {country}   {t('hide' if self.ip_shown else 'show')}"

        # ---- window / exit
        def show(self):
            self.deiconify()
            self.lift()
            self.focus_force()

        def hide(self):
            self.withdraw()
            if not getattr(self, "told", False):
                self.told = True
                self.tray.notify(t("hidden_on" if self.mode in ("safe", "blocked") else "hidden_off"), "NEURODEGAN KillSwitch")

        def quit_app(self):
            if not DEMO and self.mode in ("safe", "blocked", "paused"):
                ans = message(t("q_quit"), MB_YESNO | MB_ICONWARN)
                if ans != IDYES:
                    return
                try:
                    core.disable()
                except OSError as e:
                    message(t("off_fail", e=e), MB_ICONERR)
                    return
            self.close()

        def close(self):
            self.stop.set()
            self.tray.stop()
            self.destroy()

    app = App()
    if hidden:
        app.withdraw()
    app.mainloop()


def pause_label(minutes):
    return t("hour") if minutes == 60 else t("min", n=minutes)


def open_link(url):
    # the app is elevated; let Explorer open the browser so it does not run as administrator
    try:
        subprocess.Popen([os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "explorer.exe"), url])
    except OSError:
        webbrowser.open(url)


def main():
    args = sys.argv[1:]
    i18n.use(os.environ.get("KS_DEMO_LANG", "") if DEMO else core.load_config()["language"])
    if DEMO:
        return run_app(False)
    if "--selfcheck" in args:  # build test: everything is packed and the pictures render
        import customtkinter
        import pystray  # noqa: F401
        from ks import art
        customtkinter.CTk().destroy()
        art.power_button("safe", 64), art.route("ok", "cut", 100, 20), art.icon("safe", 64), art.logo(64)
        return 0
    if not netinfo.is_admin():
        exe, params = command(*args)
        return 0 if ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1) > 32 else 1
    if "--quit" in args:
        quit_running()
        stop_others()
        return 0
    if "--cleanup" in args:
        quit_running()
        stop_others()
        try:
            core.disable()
        except OSError as e:
            core.log(f"ошибка удаления правил: {e}")
            return 1
        autostart.disable()
        return 0
    if "--off" in args:
        try:
            core.disable()
            message(t("off_done"))
            return 0
        except OSError as e:
            message(t("off_fail", e=e), MB_ICONERR)
            return 1
    inst = core.SingleInstance(APP_MUTEX)
    if inst.already:
        signal(SHOW_EVENT)
        return 0
    try:
        run_app("--tray" in args)
    finally:
        inst.release()
    return 0


if __name__ == "__main__":
    sys.exit(main())
