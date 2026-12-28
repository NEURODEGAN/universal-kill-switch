"""Start with Windows through Task Scheduler: runs elevated without a UAC prompt at logon."""
import os
import subprocess
import tempfile
from xml.sax.saxutils import escape

TASK_NAME = "UniversalKillSwitch"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def task_xml(command, arguments, user):
    # schtasks defaults would not start on battery and would kill the task after 72 hours
    return f"""<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Universal Kill Switch</Description></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>{escape(user)}</UserId></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{escape(user)}</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>{escape(command)}</Command><Arguments>{escape(arguments)}</Arguments></Exec></Actions>
</Task>
"""


def _schtasks(*args):
    r = subprocess.run(["schtasks", *args], capture_output=True, text=True, errors="replace", creationflags=_NO_WINDOW)
    return r.returncode == 0, (r.stderr or r.stdout).strip()


def enabled():
    return _schtasks("/Query", "/TN", TASK_NAME)[0]


def enable(command, arguments):
    user = f"{os.environ.get('USERDOMAIN', '.')}\\{os.environ.get('USERNAME', '')}"
    fd, path = tempfile.mkstemp(suffix=".xml")
    try:
        with os.fdopen(fd, "w", encoding="utf-16") as f:
            f.write(task_xml(command, arguments, user))
        return _schtasks("/Create", "/TN", TASK_NAME, "/XML", path, "/F")
    finally:
        os.remove(path)


def disable():
    return _schtasks("/Delete", "/TN", TASK_NAME, "/F") if enabled() else (True, "")
