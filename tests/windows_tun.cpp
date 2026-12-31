// Run from an x64 Native Tools Command Prompt after preparing the source:
// cl /std:c++17 /EHsc /W4 /WX tests\windows_tun.cpp /Icandidate\service\server iphlpapi.lib ws2_32.lib
// This test never creates an interface or changes the Windows address table.
#include "tun_address_win.h"
#include <cstdio>
#include <cstdlib>

#define CHECK(cond) do { if (!(cond)) { std::fprintf(stderr, "Failed at line %d\n", __LINE__); std::exit(1); } } while (false)

namespace {
struct Fake {
    DWORD aliasStatus = NO_ERROR;
    DWORD createStatus = NO_ERROR;
    DWORD readStatus = NO_ERROR;
    NL_DAD_STATE dad = IpDadStatePreferred;
    int readyAt = 0;
    int missing = 0;
    int creates = 0;
    int reads = 0;
    bool rebind = false;
    bool differentInterface = false;
    bool differentAddress = false;
    bool wrongPrefix = false;
    bool skipSource = false;
    ULONGLONG time = 0;
} f;

NETIO_STATUS WINAPI resolve(PCWSTR alias, PNET_LUID luid)
{
    CHECK(wcscmp(alias, L"tun2-test") == 0);
    luid->Value = f.rebind && f.reads ? 2 : 1;
    return f.aliasStatus;
}

NETIO_STATUS WINAPI create(const MIB_UNICASTIPADDRESS_ROW *row)
{
    CHECK(++f.creates == 1);
    CHECK(row->InterfaceLuid.Value == 1 && row->OnLinkPrefixLength == 32);
    CHECK(row->Address.si_family == AF_INET);
    CHECK(ntohl(row->Address.Ipv4.sin_addr.s_addr) == 0x0a210002);
    return f.createStatus;
}

NETIO_STATUS WINAPI readAddress(PMIB_UNICASTIPADDRESS_ROW row)
{
    CHECK(row->InterfaceLuid.Value == 1 && row->InterfaceIndex == 0);
    CHECK(++f.reads <= 201);
    row->InterfaceIndex = 14;
    if (f.reads <= f.missing)
        return ERROR_NOT_FOUND;
    if (f.differentInterface)
        row->InterfaceLuid.Value++;
    if (f.differentAddress)
        row->Address.Ipv4.sin_addr.s_addr++;
    if (f.wrongPrefix)
        row->OnLinkPrefixLength = 24;
    row->SkipAsSource = f.skipSource;
    row->DadState = f.reads < f.readyAt ? IpDadStateTentative : f.dad;
    return f.readStatus;
}

ULONGLONG WINAPI now() { return f.time; }
void WINAPI sleepFake(DWORD millis) { CHECK(millis > 0 && millis <= 50); f.time += millis; }

void run(DWORD expected, const char *ip = "10.33.0.2")
{
    const vopren::WindowsTunApi api{resolve, create, readAddress, now, sleepFake};
    CHECK(vopren::ensureTunAddress(L"tun2-test", ip, api) == expected);
}
}

int main()
{
    run(NO_ERROR);
    CHECK(f.reads == 1 && f.time == 0);
    f = {};
    f.createStatus = ERROR_OBJECT_ALREADY_EXISTS;
    run(NO_ERROR);
    CHECK(f.reads == 1 && f.time == 0);
    f = {};
    f.readyAt = 4;
    f.missing = 1;
    run(NO_ERROR);
    CHECK(f.time == 150);
    f = {};
    f.createStatus = ERROR_OBJECT_ALREADY_EXISTS;
    f.readyAt = 201;
    run(NO_ERROR);
    CHECK(f.time == 10000);
    f = {};
    f.dad = IpDadStateTentative;
    run(ERROR_TIMEOUT);
    CHECK(f.time == 10000);
    f = {};
    f.readStatus = ERROR_NOT_FOUND;
    run(ERROR_TIMEOUT);
    CHECK(f.time == 10000);
    f = {};
    f.dad = IpDadStateDuplicate;
    run(ERROR_DUP_NAME);
    f = {};
    f.dad = IpDadStateInvalid;
    run(ERROR_INVALID_STATE);
    f = {};
    f.dad = IpDadStateDeprecated;
    run(ERROR_INVALID_STATE);
    f = {};
    f.rebind = true;
    run(ERROR_RETRY);
    f = {};
    f.differentInterface = true;
    run(ERROR_INVALID_DATA);
    f = {};
    f.differentAddress = true;
    run(ERROR_INVALID_DATA);
    f = {};
    f.wrongPrefix = true;
    run(ERROR_INVALID_DATA);
    f = {};
    f.skipSource = true;
    run(ERROR_INVALID_DATA);
    f = {};
    f.aliasStatus = ERROR_FILE_NOT_FOUND;
    run(ERROR_FILE_NOT_FOUND);
    CHECK(!f.creates && !f.reads);
    f = {};
    f.createStatus = ERROR_ACCESS_DENIED;
    run(ERROR_ACCESS_DENIED);
    CHECK(f.creates == 1 && !f.reads);
    f = {};
    f.readStatus = ERROR_ACCESS_DENIED;
    run(ERROR_ACCESS_DENIED);
    CHECK(f.reads == 1);
    f = {};
    run(ERROR_INVALID_PARAMETER, "broken");
    CHECK(!f.creates && !f.reads);
    std::puts("18 Windows TUN address cases passed");
}
