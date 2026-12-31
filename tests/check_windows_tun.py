"""Run from an x64 MSVC developer shell, after prepare.py --dest candidate.

    python tests/check_windows_tun.py candidate

Exercise the actual address helper with fake IP Helper results and selected
process/client methods with small Qt doubles. No driver, live tunnel, real
Qt event loop, credentials or elevated privileges are needed. A packaged
shutdown / Fast Startup / reconnect test is still required before release.
"""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory


def excerpt(source, begin, end):
    if source.count(begin) != 1 or source.count(end) != 1:
        raise ValueError(f"Check updated source around {begin}")
    start = source.index(begin)
    return source[start:source.index(end, start)]


def run(root):
    tests = Path(__file__).resolve().parent
    server = (root / "ipc/ipcserverprocess.cpp").read_text(encoding="utf-8")
    client = (root / "client/core/protocols/xrayProtocol.cpp").read_text(encoding="utf-8")
    fixture = (tests / "tun_lifetime.cpp.in").read_text(encoding="utf-8")
    fixture = fixture.replace("// SERVER", excerpt(
        server, "#ifdef Q_OS_WIN\nbool IpcServerProcess::attachOwner()", "void IpcServerProcess::terminate()"
    )).replace("// CLIENT", excerpt(
        client, "ErrorCode XrayProtocol::startTun2Socks()", "ErrorCode XrayProtocol::setupRouting()"
    ))
    with TemporaryDirectory() as temp:
        work = Path(temp)
        driver = work / "tun_lifetime.cpp"
        driver.write_text(fixture, encoding="utf-8")
        for source in (tests / "windows_tun.cpp", driver):
            subprocess.run([
                "cl.exe", "/nologo", "/std:c++17", "/EHsc", "/W4", "/WX", "/utf-8",
                "/I" + str(root / "service/server"), str(source), "iphlpapi.lib", "ws2_32.lib",
            ], cwd=work, check=True)
            subprocess.run([str(work / (source.stem + ".exe"))], cwd=work, timeout=15, check=True)


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve())
