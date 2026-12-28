# Builds dist\NEURODEGAN-KillSwitch-Setup.exe. Needs Python 3.13 and Inno Setup 6 (winget install JRSoftware.InnoSetup).
$ErrorActionPreference = "Stop"
$root = Split-Path $PSScriptRoot
Set-Location $root
$py = "$root\build\venv\Scripts\python.exe"
if (-not (Test-Path $py)) {
    py -3.13 -m venv "$root\build\venv"
    & $py -m pip install -q pyinstaller==6.22.3 customtkinter==6.0.0 pillow==13.0.0 pystray==0.19.5
}
& $py -B -m unittest discover -s tests
if ($LASTEXITCODE) { throw "tests failed" }
& $py -B build_files\make_icon.py build
& $py -m PyInstaller app.py --name KillSwitch --noconfirm --clean --windowed --uac-admin --log-level WARN `
    --icon "$root\build\app.ico" --version-file "$root\build_files\version.txt" --collect-data customtkinter --add-data "$root\assets\logo.png;assets" `
    --distpath build\dist --workpath build\work --specpath build
if ($LASTEXITCODE) { throw "PyInstaller failed" }
$iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw "Inno Setup 6 not found" }
& $iscc /Qp build_files\setup.iss
if ($LASTEXITCODE) { throw "Inno Setup failed" }
Get-FileHash dist\NEURODEGAN-KillSwitch-Setup.exe -Algorithm SHA256 | Format-List Hash, Path
