"""Compile the route helper and exact production cleanup methods with MSVC.
Actual Windows IP Helper operations use a documentation-only IPv6 prefix.
"""
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

def run(root):
    tests=Path(__file__).resolve().parent
    source=(root/"ipc/ipcserver.cpp").read_text(encoding="utf-8")
    start="bool IpcServer::admitXrayStart()"
    end="#endif\n\nqint64 IpcServer::xrayCurrentToken()"
    if source.count(start)!=1 or source.count(end)!=1: raise RuntimeError("Session source boundary changed")
    methods=source[source.index(start):source.index(end,source.index(start))]
    template=(tests/"session_cleanup.cpp.in").read_text(encoding="utf-8")
    with TemporaryDirectory() as tmp:
        work=Path(tmp)
        cleanup=work/"session_cleanup.cpp"
        cleanup.write_text(template.replace("// SESSION_METHODS",methods),encoding="utf-8")
        for file in (tests/"windows_ipv6.cpp",cleanup):
            subprocess.run(["cl.exe","/nologo","/std:c++17","/EHsc","/W4","/WX","/utf-8",
                "/I"+str(root/"service/server"),str(file),"iphlpapi.lib","ws2_32.lib"],cwd=work,check=True)
            subprocess.run([str(work/(file.stem+".exe"))],cwd=work,timeout=20,check=True)
        result=subprocess.run([str(work/"windows_ipv6.exe"),"--real"],cwd=work,timeout=20)
        if result.returncode==77:
            print("Real IP Helper test unavailable: missing IPv6 loopback or privileges; not counted as passed.")
        elif result.returncode!=0:
            raise RuntimeError(f"Real IP Helper failure: {result.returncode}")
if __name__=="__main__":
    run(Path(sys.argv[1]).resolve())
