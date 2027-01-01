// Non-secret, bounded-by-Windows Application event log diagnostics.
// Only fixed labels and integers are accepted from the call sites.
#pragma once
#include <winsock2.h>
#include <windows.h>
#include <QString>
namespace vopren {
inline void connectionTrace(const char* stage, DWORD status, quint64 elapsed,
                            unsigned detail = 0) {
    const QString value = QStringLiteral("VoPreN 1.0.2: stage=%1 status=%2 elapsed_ms=%3 detail=%4")
        .arg(QString::fromLatin1(stage)).arg(status).arg(elapsed).arg(detail);
    HANDLE source = RegisterEventSourceW(nullptr,L"VoPreN");
    if (!source) return;
    LPCWSTR strings[] = {reinterpret_cast<LPCWSTR>(value.utf16())};
    ReportEventW(source,status == NO_ERROR ? EVENTLOG_INFORMATION_TYPE : EVENTLOG_WARNING_TYPE,
                 0,101,nullptr,1,0,strings,nullptr);
    DeregisterEventSource(source);
}
}
