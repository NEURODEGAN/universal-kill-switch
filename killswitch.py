"""Universal Kill Switch for Windows.

Blocks all internet traffic that does not go through a VPN, using the Windows
Filtering Platform. Works with any VPN: it allows the VPN adapter, the VPN
programs and the VPN server addresses, and blocks everything else.

Usage (needs administrator rights, asks for them automatically):
    killswitch.py              interactive menu
    killswitch.py on           enable and keep watching (Ctrl+C keeps protection on)
    killswitch.py off          disable, internet works normally
    killswitch.py status       show state
    killswitch.py detect       show what was found, change nothing
    killswitch.py selftest     check Windows accepts every rule, then roll back (safe)
    killswitch.py watch        background watcher (used by autostart)
    killswitch.py autostart on|off
"""
import ctypes
import os
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ks import core, netinfo  # noqa: E402

TASK_NAME = "UniversalKillSwitch"
SCRIPT = os.path.abspath(__file__)


def _setup_console():
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass


def relaunch_as_admin(args):
    exe = sys.executable
    extra = ["--pause"] if args and args[0].lower() in ("on", "off", "status", "detect", "autostart",
                                                        "selftest") else []
    if args and args[0].lower() == "watch":
        exe = _pythonw()
    params = subprocess.list2cmdline([SCRIPT] + args + extra)
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    if rc <= 32:
        print("Нужны права администратора. Запуск отменён.")
        return 1
    return 0


# ---------------------------------------------------------------- output

def print_detect(snap):
    print("\nVPN-адаптеры:")
    shown = [a for a in snap.vpn_adapters if not netinfo.is_filter_row(a)]
    if not shown:
        print("  не найдены (подключите VPN или добавьте слово из названия адаптера в vpn_adapter_match)")
    for a in shown:
        state = "подключен" if a["up"] else "отключен"
        print(f"  {a['alias']}  ({a['description']})  {state}")

    print("\nVPN-программы, которым разрешён интернет:")
    if not snap.apps:
        print("  нет (запустите VPN-клиент или впишите путь к exe в vpn_apps)")
    for p in snap.apps:
        mark = "  сейчас запущена" if p in snap.running_vpn_apps else ""
        print(f"  {p}{mark}")

    print("\nIP серверов VPN:")
    if not snap.servers:
        print("  пока нет (узнаются автоматически, когда VPN подключен)")
    for n in snap.servers:
        print(f"  {n}")

    print("\nРеальные сетевые адаптеры (через них интернет будет закрыт):")
    for a in snap.physical_up:
        print(f"  {a['alias']}  ({a['description']})")
    lan = "разрешена" if snap.cfg["allow_lan"] else "закрыта"
    print(f"\nЛокальная сеть (роутер, принтеры): {lan}")
    if snap.dns:
        print("DNS без VPN разрешён к: " + ", ".join(map(str, snap.dns)))
    print(f"Всего правил: {len(snap.specs)}")


def print_status():
    st = core.load_state()
    try:
        n = core.active_filter_count()
    except OSError as e:
        n = None
        print(f"Не удалось прочитать фильтры: {e}")
    if st["enabled"] and n:
        print(f"Защита ВКЛЮЧЕНА, активных фильтров: {n}")
    elif n:
        print(f"Защита выключена в настройках, но в системе осталось фильтров: {n}. Выполните off.")
    else:
        print("Защита ВЫКЛЮЧЕНА, интернет работает без ограничений")
    print("Слежение за VPN: " + ("работает" if core.watcher_running() else "не запущено"))
    print("Автозапуск: " + ("включен" if autostart_enabled() else "выключен"))


# ---------------------------------------------------------------- autostart

def _pythonw():
    cand = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    return cand if os.path.exists(cand) else sys.executable


def autostart_enabled():
    r = subprocess.run(["schtasks", "/Query", "/TN", TASK_NAME], capture_output=True,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    return r.returncode == 0


def autostart(on):
    if on:
        tr = subprocess.list2cmdline([_pythonw(), SCRIPT, "watch"])
        r = subprocess.run(["schtasks", "/Create", "/TN", TASK_NAME, "/TR", tr, "/SC", "ONLOGON",
                            "/RL", "HIGHEST", "/F"], capture_output=True, text=True)
    else:
        r = subprocess.run(["schtasks", "/Delete", "/TN", TASK_NAME, "/F"], capture_output=True, text=True)
    ok = r.returncode == 0
    print(("Автозапуск включен" if on else "Автозапуск выключен") if ok else
          f"Не получилось: {(r.stderr or r.stdout).strip()}")
    return ok


def start_background_watch():
    """Starts the hidden watcher process if none is running."""
    if core.watcher_running():
        return
    subprocess.Popen([_pythonw(), SCRIPT, "watch"],
                     creationflags=getattr(subprocess, "DETACHED_PROCESS", 0x8)
                     | getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000),
                     close_fds=True)
    for _ in range(30):  # give it a moment so the status line is accurate
        if core.watcher_running():
            break
        time.sleep(0.1)


# ---------------------------------------------------------------- commands

def cmd_on(foreground=True):
    snap, added, skipped = core.enable()
    print(f"Защита ВКЛЮЧЕНА. Фильтров: {added}")
    for s in skipped:
        print(f"  пропущено: {s}")
    if not snap.vpn_adapters and not snap.apps:
        print("Внимание: не найден ни VPN-адаптер, ни VPN-программа. Интернет будет закрыт полностью,"
              " пока не подключите VPN.")
    if not foreground:
        return
    if core.watcher_running():
        print("Слежение уже работает в фоне.")
        return
    print("Слежу за VPN (Ctrl+C или закрытие окна: защита останется включенной).")
    inst = core.SingleInstance()
    try:
        core.watch_loop()
    except KeyboardInterrupt:
        pass
    finally:
        inst.release()


def cmd_watch():
    inst = core.SingleInstance()
    if inst.already:
        return
    try:
        core.watch_loop()
    finally:
        inst.release()


def menu():
    while True:
        print("\n========== Universal Kill Switch ==========")
        print_status()
        print("\n1 - Включить защиту")
        print("2 - Выключить защиту")
        print("3 - Что найдено (адаптеры, программы, серверы)")
        print("4 - Открыть настройки")
        print("5 - " + ("Выключить" if autostart_enabled() else "Включить") + " автозапуск при входе в Windows")
        print("0 - Выход")
        choice = input("> ").strip()
        try:
            if choice == "1":
                cmd_on(foreground=False)
                start_background_watch()
            elif choice == "2":
                n = core.disable()
                print(f"Защита ВЫКЛЮЧЕНА, удалено фильтров: {n}")
            elif choice == "3":
                print_detect(core.Snapshot(core.load_config(), core.load_state()))
            elif choice == "4":
                core.load_config()
                os.startfile(core.CONFIG_PATH)
                print("После сохранения настроек выберите 1, чтобы применить.")
            elif choice == "5":
                autostart(not autostart_enabled())
            elif choice == "0":
                return
        except OSError as e:
            print(f"Ошибка: {e}")


def main(argv):
    _setup_console()
    args = argv[1:]
    cmd = args[0].lower() if args else "menu"
    if cmd in ("-h", "--help", "help"):
        print(__doc__)
        return 0
    if not netinfo.is_admin():
        return relaunch_as_admin(args)
    try:
        if cmd == "menu":
            menu()
        elif cmd == "on":
            cmd_on()
        elif cmd == "off":
            n = core.disable()
            print(f"Защита ВЫКЛЮЧЕНА, удалено фильтров: {n}")
        elif cmd == "status":
            print_status()
        elif cmd == "detect":
            print_detect(core.Snapshot(core.load_config(), core.load_state()))
        elif cmd == "watch":
            cmd_watch()
        elif cmd == "selftest":
            snap, added, skipped, total = core.selftest()
            print(f"Фильтров в системе сейчас: {total}")
            print(f"Тест: Windows приняла {added} из {len(snap.specs)} правил, всё откатено, сеть не тронута.")
            for s in skipped:
                print(f"  пропущено: {s}")
            print("ТЕСТ ПРОЙДЕН" if added == len(snap.specs) - len(skipped) else "ТЕСТ НЕ ПРОЙДЕН")
        elif cmd == "autostart" and len(args) > 1 and args[1] in ("on", "off"):
            autostart(args[1] == "on")
        else:
            print(__doc__)
            return 2
    except OSError as e:
        print(f"Ошибка: {e}")
        core.log(f"ошибка команды {cmd}: {e}")
        return 1
    return 0


if __name__ == "__main__":
    argv = list(sys.argv)
    pause = "--pause" in argv
    if pause:
        argv.remove("--pause")
    code = main(argv)
    if pause:
        input("\nНажмите Enter, чтобы закрыть окно")
    sys.exit(code)
