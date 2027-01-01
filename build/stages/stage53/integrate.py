"""Source-bound VoPreN 1.0.2 Windows IPv6 lifetime integration."""
from pathlib import Path
import subprocess
import sys

def integrate(root):
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=root, text=True).strip()
    if git("status", "--porcelain"):
        raise RuntimeError("IPv6 integration requires a clean source tree")
    changes = {}
    def rep(p, a, b):
        s = changes.get(p, (root/p).read_text(encoding="utf-8"))
        if s.count(a) != 1:
            raise RuntimeError(f"IPv6 anchor mismatch {p}: {a[:100]}")
        changes[p] = s.replace(a,b)
    here = Path(__file__).resolve().parent
    for name, dest in (
        ("ipv6_routes_win.h","service/server/ipv6_routes_win.h"),
        ("connection_diagnostics_win.h","common/connection_diagnostics_win.h"),
    ):
        if (root/dest).exists(): raise RuntimeError("Unexpected existing "+dest)
        changes[dest] = (here/name).read_text(encoding="utf-8")
    r="service/server/router_win.cpp"
    h="service/server/router_win.h"
    i="ipc/ipcserver.cpp"
    ih="ipc/ipcserver.h"
    xp="client/core/protocols/xrayProtocol.cpp"
    rep(h, "#include <iphlpapi.h>", "#include <iphlpapi.h>\n#include \"ipv6_routes_win.h\"")
    rep(h, "    static QList<QString> kIpv6Subnets;", """    vopren::Ipv6RouteSet m_ipv6Routes;
    QMultiMap<QString, MIB_IPFORWARDROW> m_xrayRows;
    QMap<DWORD,NET_LUID> m_xrayInterfaces;
    bool m_xrayRouting = false;""")
    rep(h, "    QNetworkInterface findLoopbackIface();", "")
    rep(h, "    bool StopRoutingIpv6();", """    bool StopRoutingIpv6();
    void beginXrayRouting() { m_xrayRouting = true; }
    bool endXrayRouting();""")
    rep(r, '#include "tun_address_win.h"', '#include "tun_address_win.h"\n#include "../../common/connection_diagnostics_win.h"')
    rep(r, 'QList<QString> RouterWin::kIpv6Subnets = { "fc00::/7", "2000::/4", "3000::/4" };', '')
    source=(root/r).read_text(encoding="utf-8")
    tail=source[source.index("QNetworkInterface RouterWin::findLoopbackIface()"):]
    if not tail.endswith("    return false;\n}\n"):
        raise RuntimeError("Unexpected IPv6 tail")
    rep(r,tail,'''namespace {
thread_local ULONGLONG ipv6Started = 0;
void ipv6Trace(const char* operation, unsigned slot, DWORD status)
{
    vopren::connectionTrace(operation,status,GetTickCount64()-ipv6Started,slot);
}
}
bool RouterWin::StopRoutingIpv6()
{
    const auto start = GetTickCount64();
    ipv6Started = start;
    NET_LUID luid{};
    DWORD status = vopren::ipv6Loopback(luid);
    vopren::connectionTrace("ipv6-loopback",status,GetTickCount64()-start);
    if (status == NO_ERROR) status = m_ipv6Routes.stop(luid,{},ipv6Trace);
    vopren::connectionTrace("ipv6-install",status,GetTickCount64()-start);
    return status == NO_ERROR;
}

bool RouterWin::StartRoutingIpv6()
{
    const auto start = GetTickCount64();
    ipv6Started = start;
    const DWORD status = m_ipv6Routes.start({},ipv6Trace);
    vopren::connectionTrace("ipv6-cleanup",status,GetTickCount64()-start);
    return status == NO_ERROR;
}

bool RouterWin::endXrayRouting()
{
    // The generic IPv4 list contains other protocols' legacy state. Use only
    // the rows created while this Xray TUN owned the session.
    bool ok = true;
    m_xrayRouting = false;
    if (!m_xrayRows.isEmpty()) {
        DWORD bytes = 0;
        DWORD status = GetIpForwardTable(nullptr,&bytes,FALSE);
        if (status != ERROR_INSUFFICIENT_BUFFER) return false;
        auto* table = static_cast<PMIB_IPFORWARDTABLE>(malloc(bytes));
        if (!table) return false;
        status = GetIpForwardTable(table,&bytes,FALSE);
        if (status != NO_ERROR) { free(table); return false; }
        for (auto it = m_xrayRows.begin(); it != m_xrayRows.end();) {
            const auto old = it.value();
            status = ERROR_NOT_FOUND;
            for (DWORD n=0;n<table->dwNumEntries;++n) {
                auto row = table->table[n];
                if (row.dwForwardDest == old.dwForwardDest && row.dwForwardMask == old.dwForwardMask &&
                    row.dwForwardNextHop == old.dwForwardNextHop && row.dwForwardIfIndex == old.dwForwardIfIndex) {
                    NET_LUID luid{};
                    if (ConvertInterfaceIndexToLuid(row.dwForwardIfIndex,&luid)!=NO_ERROR ||
                        !m_xrayInterfaces.contains(old.dwForwardIfIndex) ||
                        luid.Value != m_xrayInterfaces.value(old.dwForwardIfIndex).Value ||
                        row.dwForwardProto != old.dwForwardProto || row.dwForwardMetric1 != old.dwForwardMetric1) {
                        status = ERROR_INVALID_DATA; break;
                    }
                    status = DeleteIpForwardEntry(&row);
                    break;
                }
            }
            vopren::connectionTrace("ipv4-owned-cleanup",status,0);
            if (status == NO_ERROR || status == ERROR_NOT_FOUND || status == ERROR_INVALID_DATA)
                it = m_xrayRows.erase(it);
            else ++it;
            if (status != NO_ERROR && status != ERROR_NOT_FOUND) ok = false;
        }
        free(table);
    }
    if (m_xrayRows.isEmpty()) m_xrayInterfaces.clear();
    return ok;
}
''')
    rep(r, "    ipfrow.dwForwardMetric5 = 0;\n\n    for (int i = 0; i < ips.size(); ++i) {",
        """    ipfrow.dwForwardMetric5 = 0;

    NET_LUID xrayLuid{};
    if (m_xrayRouting &&
        (ConvertInterfaceIndexToLuid(ipfrow.dwForwardIfIndex,&xrayLuid)!=NO_ERROR ||
         (m_xrayInterfaces.contains(ipfrow.dwForwardIfIndex) &&
          m_xrayInterfaces.value(ipfrow.dwForwardIfIndex).Value != xrayLuid.Value))) {
        free(pIpForwardTable);
        return 0;
    }
    for (int i = 0; i < ips.size(); ++i) {""")
    # Only successful creations enter the Xray-specific ledger; never
    # claim pre-existing rows. Ordinary upstream non-Xray behavior is retained.
    rep(r, "            m_ipForwardRows.insert(ip, ipfrow);\n            success_count++;\n        }\n        else if (dwStatus == ERROR_OBJECT_ALREADY_EXISTS) {\n            m_ipForwardRows.insert(ip, ipfrow);",
        "            if (m_xrayRouting) {\n                m_xrayInterfaces.insert(ipfrow.dwForwardIfIndex,xrayLuid);\n                m_xrayRows.insert(ip,ipfrow);\n            }\n            else m_ipForwardRows.insert(ip, ipfrow);\n            success_count++;\n        }\n        else if (dwStatus == ERROR_OBJECT_ALREADY_EXISTS) {\n            if (!m_xrayRouting) m_ipForwardRows.insert(ip, ipfrow);")
    # Do not delete a borrowed IPv4 route during Xray split route adjustments.
    rep(r, "            dwStatus = DeleteIpForwardEntry(&pIpForwardTable->table[i]);",
        """            if (m_xrayRouting) {
                bool owned = false;
                for (const auto& row : m_xrayRows) {
                    if (row.dwForwardDest == ipfrow.dwForwardDest &&
                        row.dwForwardMask == ipfrow.dwForwardMask &&
                        row.dwForwardNextHop == ipfrow.dwForwardNextHop &&
                        row.dwForwardIfIndex == ipfrow.dwForwardIfIndex &&
                        row.dwForwardMetric1 == ipfrow.dwForwardMetric1 &&
                        row.dwForwardProto == ipfrow.dwForwardProto) { owned = true; break; }
                }
                if (!owned) continue;
            }
            dwStatus = DeleteIpForwardEntry(&pIpForwardTable->table[i]);""")
    rep(r, "                m_ipForwardRows.remove(ipMap.value(ipfrow.dwForwardDest).first);",
        """                if (m_xrayRouting) {
                    for (auto it=m_xrayRows.begin();it!=m_xrayRows.end();) {
                        const auto row=it.value();
                        if (row.dwForwardDest==ipfrow.dwForwardDest &&
                            row.dwForwardMask==ipfrow.dwForwardMask &&
                            row.dwForwardNextHop==ipfrow.dwForwardNextHop &&
                            row.dwForwardIfIndex==ipfrow.dwForwardIfIndex)
                            it=m_xrayRows.erase(it);
                        else ++it;
                    }
                } else m_ipForwardRows.remove(ipMap.value(ipfrow.dwForwardDest).first);""")
    rep(r, """    const DWORD status = vopren::ensureTunAddress(
        reinterpret_cast<PCWSTR>(dev.utf16()), subnet.toLatin1().constData());""",
        """    const auto start = GetTickCount64();
    const DWORD status = vopren::ensureTunAddress(
        reinterpret_cast<PCWSTR>(dev.utf16()), subnet.toLatin1().constData());
    vopren::connectionTrace("tun-ipv4-ready",status,GetTickCount64()-start);""")
    rep(i, '#include "tapcontroller_win.h"', '#include "tapcontroller_win.h"\n    #include "../service/server/router_win.h"\n    #include "../common/connection_diagnostics_win.h"')
    rep(ih, "#include <QLocalServer>", "#include <QLocalServer>\n#include <QLocalSocket>\n#include <QPointer>")
    rep(ih, "    int m_localpid = 0;", """    int m_localpid = 0;
#ifdef Q_OS_WIN
    qint64 m_vpnToken = 0;
    int m_vpnProcessId = 0;
    bool m_vpnProtected = false;
    bool m_cleanupPending = false;
    bool finishVpnSession(qint64 token, bool unexpected);
    bool admitXrayStart();
#endif""")
    rep(ih, "        QSharedPointer<IpcServerProcess> ipcProcess;", """#ifdef Q_OS_WIN
        qint64 xrayToken = 0;
        QPointer<QLocalSocket> ownerSocket;
#endif
        QSharedPointer<IpcServerProcess> ipcProcess;""")
    rep("ipc/ipcserverprocess.h", "    bool releaseOwner();", """    bool releaseOwner();
    bool isTunChild() const { return m_tunChild; }
    bool stopOwnedTun() {
        if (!m_tunChild) return false;
        if (m_process->state() == QProcess::NotRunning) return true;
        m_process->kill();
        return m_process->waitForFinished(1500) || m_process->state() == QProcess::NotRunning;
    }
    bool ownsTun(const QString& name) const {
        return m_hasOwner && !m_retired && m_tunChild &&
            m_process->state() == QProcess::Running &&
            m_process->arguments().contains(QStringLiteral("tun://") + name);
    }""")
    rep(i, '#include <QDateTime>', '#include <QDateTime>\n#include <QCoreApplication>')
    rep(i, "    connect(&m_pingHelper, &PingHelper::connectionLose, this, &IpcServer::connectionLose);",
        """    connect(&m_pingHelper, &PingHelper::connectionLose, this, &IpcServer::connectionLose);
#ifdef Q_OS_WIN
    if (QCoreApplication::instance())
        connect(QCoreApplication::instance(), &QCoreApplication::aboutToQuit, this, [this]() {
            if (m_vpnToken) finishVpnSession(m_vpnToken,true);
        });
#endif""")
    rep(i, "    ProcessDescriptor pd(this);", """    ProcessDescriptor pd(this);
#ifdef Q_OS_WIN
    pd.xrayToken = Xray::getInstance().currentToken();
#endif""")
    rep(i, "        QObject::connect(socket, &QLocalSocket::disconnected, this, [this, id]() {",
        "        it->ownerSocket = socket;\n        QObject::connect(socket, &QLocalSocket::disconnected, this, [this, id]() {")
    rep(i, """            if (owner->ipcProcess->releaseOwner())
                m_processes.erase(owner);""",
        """            const bool tun = owner->ipcProcess->isTunChild();
            const auto token = owner->xrayToken;
            if (owner->ipcProcess->releaseOwner()) {
                const bool stopped = !tun || owner->ipcProcess->stopOwnedTun();
                if (stopped) m_processes.erase(owner);
                if (tun && token != 0) {
                    if (token == m_vpnToken && id == m_vpnProcessId) finishVpnSession(token,true);
                    else if (!m_vpnToken && token == Xray::getInstance().currentToken()) {
                        bool newer = false;
                        for (const auto& pd : m_processes)
                            if (pd.xrayToken == token) newer = true;
                        if (!newer) Xray::getInstance().stop(token); // failed before routing
                    }
                }
            }""")
    rep(i, "    return Router::createTun(dev, subnet);", """#ifdef Q_OS_WIN
    if (dev.startsWith(QStringLiteral("tun2-"))) {
        const auto token = Xray::getInstance().currentToken();
        int ownerId = 0;
        for (auto it=m_processes.cbegin();it!=m_processes.cend();++it)
            if (it->xrayToken == token && it->ipcProcess->ownsTun(dev)) {
                if (ownerId) return false;
                ownerId = it.key();
            }
        if (!token || !ownerId || m_cleanupPending || (m_vpnToken && (m_vpnToken != token || m_vpnProcessId != ownerId))) {
            vopren::connectionTrace("tun-owner-mismatch",ERROR_INVALID_STATE,0);
            return false;
        }
        if (!m_vpnToken) {
            m_vpnToken = token;
            m_vpnProcessId = ownerId;
            RouterWin::Instance().beginXrayRouting();
        }
    }
#endif
    return Router::createTun(dev, subnet);""")
    rep(i, "    return KillSwitch::instance()->enableKillSwitch(configStr, vpnAdapterIndex);",
        """#ifdef Q_OS_WIN
    if (m_vpnToken && m_vpnToken == Xray::getInstance().currentToken())
        m_vpnProtected = true;
#endif
    return KillSwitch::instance()->enableKillSwitch(configStr, vpnAdapterIndex);""")
    rep(i, "    return KillSwitch::instance()->refresh(enabled);", """#ifdef Q_OS_WIN
    if (m_vpnToken && enabled) m_vpnProtected = true;
#endif
    return KillSwitch::instance()->refresh(enabled);""")
    rep(i, "    return Xray::getInstance().start(cfg);", """#ifdef Q_OS_WIN
    // The previous TUN owner must complete teardown before a new engine
    // can replace it. A late endpoint disconnect cannot touch a newer token.
    if (!admitXrayStart()) {
        vopren::connectionTrace("previous-vpn-cleanup-pending",ERROR_BUSY,0);
        return 0;
    }
#endif
    return Xray::getInstance().start(cfg);""")
    rep(i, "    return Xray::getInstance().stop(token);", """#ifdef Q_OS_WIN
    if (token && token == m_vpnToken) return finishVpnSession(token,false);
#endif
    return Xray::getInstance().stop(token);""")
    rep(i, "    return Xray::getInstance().start(cfg) != 0;", "    return xrayStartOwned(cfg) != 0;")
    rep(i, "    return Xray::getInstance().stopAny();", "    return xrayStopOwned(Xray::getInstance().currentToken());")
    # The owned TUN may already have disappeared when the client loses IPC.
    dns="client/platforms/windows/daemon/dnsutilswindows.cpp"
    rep(dns, '#include "dnsutilswindows.h"', '#include "dnsutilswindows.h"\n#include "../../../../common/connection_diagnostics_win.h"')
    rep(dns, "  MIB_IF_ROW2 entry;\n  if (ConvertInterfaceAliasToLuid((wchar_t*)ifname.utf16(),\n                                  &entry.InterfaceLuid) != 0) {",
        """  MIB_IF_ROW2 entry{};
  const auto start = GetTickCount64();
  const DWORD aliasStatus = ConvertInterfaceAliasToLuid((wchar_t*)ifname.utf16(), &entry.InterfaceLuid);
  vopren::connectionTrace("dns-alias",aliasStatus,GetTickCount64()-start);
  if (aliasStatus != NO_ERROR) {""")
    rep(dns, "  if (GetIfEntry2(&entry) != NO_ERROR) {",
        """  const DWORD ifaceStatus = GetIfEntry2(&entry);
  vopren::connectionTrace("dns-interface",ifaceStatus,GetTickCount64()-start);
  if (ifaceStatus != NO_ERROR) {""")
    rep(dns, "  DWORD v4result = m_setInterfaceDnsSettingsProcAddr(guid, &settings);",
        """  const auto start = GetTickCount64();
  DWORD v4result = m_setInterfaceDnsSettingsProcAddr(guid, &settings);
  vopren::connectionTrace("dns-ipv4",v4result,GetTickCount64()-start);""")
    rep(dns, "  DWORD v6result = m_setInterfaceDnsSettingsProcAddr(guid, &settings);",
        """  DWORD v6result = m_setInterfaceDnsSettingsProcAddr(guid, &settings);
  vopren::connectionTrace("dns-ipv6",v6result,GetTickCount64()-start);""")
    rep(dns, "  MIB_IF_ROW2 entry;\n  DWORD error;", "  MIB_IF_ROW2 entry{};\n  DWORD error;")
    rep(dns, "  if (error == ERROR_FILE_NOT_FOUND) {", "  if (error == ERROR_FILE_NOT_FOUND || error == ERROR_NOT_FOUND) {\n    m_luid = 0;")
    rep(dns, "  QList<QHostAddress> empty;\n  if (m_setInterfaceDnsSettingsProcAddr == nullptr) {\n    return updateResolversNetsh(entry.InterfaceIndex, empty);\n  }\n  return updateResolversWin32(entry.InterfaceGuid, empty);",
        """  QList<QHostAddress> empty;
  const bool ok = m_setInterfaceDnsSettingsProcAddr == nullptr
      ? updateResolversNetsh(entry.InterfaceIndex, empty)
      : updateResolversWin32(entry.InterfaceGuid, empty);
  if (ok) m_luid = 0;
  return ok;""")
    # A failed engine stop must retain the token instead of falsely reporting
    # a successful retry on an already-cleared token.
    xr="service/server/xray.cpp"
    rep(xr, "        stopXray();\n        m_currentToken = 0;", "        if (!stopXray()) return 0;\n        m_currentToken = 0;")
    old="    m_currentToken = 0;\n    m_exclusive = false;\n    m_ownerTimer.stop();\n    return stopXray();"
    raw=(root/xr).read_text(encoding="utf-8")
    if raw.count(old)!=2: raise RuntimeError("Unexpected Xray stop variants")
    changes[xr]=changes[xr].replace(old,"    if (!stopXray()) return false;\n    m_currentToken = 0;\n    m_exclusive = false;\n    m_ownerTimer.stop();\n    return true;")
    rep(i, "    return Xray::getInstance().start(cfg, true);",
        """#ifdef Q_OS_WIN
    if (!admitXrayStart()) return 0;
#endif
    return Xray::getInstance().start(cfg, true);""")
    # Windows QtRO processing and teardown execute in one service thread.
    # No nested Qt event loop or asynchronous mapped-reduction is introduced.
    rep(i, "qint64 IpcServer::xrayCurrentToken()", """#ifdef Q_OS_WIN
bool IpcServer::admitXrayStart()
{
    if (!m_vpnToken) return true;
    const auto owner = m_processes.find(m_vpnProcessId);
    const bool gone = owner == m_processes.end() || owner->ownerSocket.isNull() ||
        owner->ownerSocket->state() == QLocalSocket::UnconnectedState;
    // Reconcile only the proven disconnected endpoint (or a previously
    // failed owned cleanup) before admitting this connection.
    if (!gone && !m_cleanupPending) return false;
    return finishVpnSession(m_vpnToken,true);
}
bool IpcServer::finishVpnSession(qint64 token, bool unexpected)
{
    if (!token || token != m_vpnToken) return true;
    const auto current = Xray::getInstance().currentToken();
    if (current && current != token) return false;
    const auto start = GetTickCount64();
    m_cleanupPending = true;
    // Keep the existing firewall alive during cleanup. On an unexpected
    // exit of a protected VPN, fail closed rather than allowing all traffic.
    const bool barrier = !m_vpnProtected || KillSwitch::instance()->disableAllTraffic();
    if (!barrier) {
        vopren::connectionTrace("cleanup-firewall-barrier",ERROR_GEN_FAILURE,GetTickCount64()-start);
        return false;
    }
    const bool dns = Router::restoreResolvers();
    const bool ipv4 = RouterWin::Instance().endXrayRouting();
    const auto owner = m_processes.find(m_vpnProcessId);
    const bool tun = owner == m_processes.end() || owner->ipcProcess->stopOwnedTun();
    const bool engine = Xray::getInstance().stop(token);
    const bool ipv6 = Router::StartRoutingIpv6();
    const bool firewall = (unexpected && m_vpnProtected) ||
        (!(ipv6 && dns && ipv4 && tun && engine) && m_vpnProtected)
        ? KillSwitch::instance()->disableAllTraffic()
        : KillSwitch::instance()->disableKillSwitch();
    vopren::connectionTrace("cleanup-ipv6",ipv6?NO_ERROR:ERROR_GEN_FAILURE,GetTickCount64()-start);
    vopren::connectionTrace("cleanup-dns",dns?NO_ERROR:ERROR_GEN_FAILURE,GetTickCount64()-start);
    vopren::connectionTrace("cleanup-ipv4",ipv4?NO_ERROR:ERROR_GEN_FAILURE,GetTickCount64()-start);
    vopren::connectionTrace("cleanup-tun",tun?NO_ERROR:ERROR_GEN_FAILURE,GetTickCount64()-start);
    vopren::connectionTrace("cleanup-xray",engine?NO_ERROR:ERROR_GEN_FAILURE,GetTickCount64()-start);
    vopren::connectionTrace("cleanup-firewall",firewall?NO_ERROR:ERROR_GEN_FAILURE,GetTickCount64()-start);
    const bool ok = ipv6 && dns && ipv4 && tun && engine && firewall;
    if (ok) { m_vpnToken = 0; m_vpnProcessId = 0; m_vpnProtected = false; m_cleanupPending = false; }
    return ok;
}
#endif

qint64 IpcServer::xrayCurrentToken()""")
    rep(xp, '#include "xrayProtocol.h"', '#include "xrayProtocol.h"\n#ifdef Q_OS_WIN\n#include "../../../common/connection_diagnostics_win.h"\n#endif')
    rep(xp, "        auto disableKillSwitch = iface->disableKillSwitch();",
        """#ifndef Q_OS_WIN
        auto disableKillSwitch = iface->disableKillSwitch();""")
    rep(xp, "        auto xrayStop = iface->xrayStopOwned(m_xrayToken);",
        """#endif
#ifdef Q_OS_WIN
        const auto cleanupStart = GetTickCount64();
#endif
        auto xrayStop = iface->xrayStopOwned(m_xrayToken);""")
    rep(xp, '        if (!xrayStop.waitForFinished() || !xrayStop.returnValue())\n            qWarning() << "Failed to stop xray";',
        '''        const bool stopped = xrayStop.waitForFinished() && xrayStop.returnValue();
#ifdef Q_OS_WIN
        vopren::connectionTrace("client-cleanup",stopped?NO_ERROR:ERROR_GEN_FAILURE,GetTickCount64()-cleanupStart);
#endif
        if (!stopped) qWarning() << "Failed to stop xray";''')
    rep(xp, "                const int inetAdapterIndex = NetworkUtilities::AdapterIndexTo(QHostAddress(m_remoteAddress));",
        """                const auto setupStart = GetTickCount64();
                const int inetAdapterIndex = NetworkUtilities::AdapterIndexTo(QHostAddress(m_remoteAddress));""")
    for msg, phase in (
        ("Failed to assign IP address for TUN","client-tun-ipv4"),
        ("Failed to set DNS resolvers for TUN","client-dns"),
        ("Windows TUN address is ambiguous","client-tun-ambiguous"),
        ("Windows TUN adapter or uplink not ready","client-tun-uplink"),
        ("Failed to enable killswitch","client-killswitch"),
        ("Failed to set routes for TUN","client-ipv4-routes"),
        ("Failed to disable IPv6 routing","client-ipv6-routes"),
        ("Failed to enable peer traffic","client-peer-traffic"),
    ):
        a='qCritical() << "'+msg+'";'
        # Keep all diagnostic values synthetic/fixed. The service logs native
        # IPv6/TUN codes; the client logs generic IPC or validation failure.
        rep(xp,a,'#ifdef Q_OS_WIN\n                    vopren::connectionTrace("'+phase+'",ERROR_GEN_FAILURE,GetTickCount64()-setupStart);\n#endif\n                    '+a)
    for p,s in changes.items():
        (root/p).write_text(s,encoding="utf-8",newline="\n")
    git("add","--",*sorted(changes))
    git("diff","--cached","--check")
    git("commit","-m","Windows: idempotent IPv6 route and owned Xray session lifecycle")
    print("IPv6 route/session integration:",len(changes),"files")

if __name__=="__main__":
    integrate(Path(sys.argv[1]).resolve())
