// Vopren Windows IPv6 route transaction. Existing entries are never owned
// merely because their keys match. Only successful native creates are owned.
#pragma once
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <array>
#include <cstring>

namespace vopren {
struct Ipv6Api {
    decltype(&::GetIpForwardEntry2) read = ::GetIpForwardEntry2;
    decltype(&::CreateIpForwardEntry2) add = ::CreateIpForwardEntry2;
    decltype(&::DeleteIpForwardEntry2) erase = ::DeleteIpForwardEntry2;
    decltype(&::GetIpForwardTable2) table = ::GetIpForwardTable2;
    decltype(&::FreeMibTable) free = ::FreeMibTable;
};
using RouteTrace = void (*)(const char*, unsigned, DWORD);
inline void trace(RouteTrace log, const char* operation, unsigned slot, DWORD status) {
    if (log) log(operation, slot, status);
}
inline bool samePrefix(const MIB_IPFORWARD_ROW2& a, const MIB_IPFORWARD_ROW2& b) {
    return a.DestinationPrefix.Prefix.si_family == AF_INET6 &&
        b.DestinationPrefix.Prefix.si_family == AF_INET6 &&
        a.DestinationPrefix.PrefixLength == b.DestinationPrefix.PrefixLength &&
        std::memcmp(&a.DestinationPrefix.Prefix.Ipv6.sin6_addr,
                    &b.DestinationPrefix.Prefix.Ipv6.sin6_addr, sizeof(IN6_ADDR)) == 0;
}
inline bool sameKey(const MIB_IPFORWARD_ROW2& a, const MIB_IPFORWARD_ROW2& b) {
    return samePrefix(a,b) && a.InterfaceLuid.Value == b.InterfaceLuid.Value &&
        a.NextHop.si_family == AF_INET6 && b.NextHop.si_family == AF_INET6 &&
        a.NextHop.Ipv6.sin6_scope_id == b.NextHop.Ipv6.sin6_scope_id &&
        std::memcmp(&a.NextHop.Ipv6.sin6_addr, &b.NextHop.Ipv6.sin6_addr, sizeof(IN6_ADDR)) == 0;
}
inline bool compatible(const MIB_IPFORWARD_ROW2& a, const MIB_IPFORWARD_ROW2& b) {
    return sameKey(a,b) && a.Protocol == MIB_IPPROTO_NETMGMT &&
        a.Metric == 0 && a.ValidLifetime == 0xffffffffu &&
        a.PreferredLifetime == 0xffffffffu && !a.Publish;
}
inline bool sameOwnedRow(const MIB_IPFORWARD_ROW2& a, const MIB_IPFORWARD_ROW2& b) {
    return compatible(a,b) && a.Origin == b.Origin &&
        a.Loopback == b.Loopback && a.AutoconfigureAddress == b.AutoconfigureAddress &&
        a.Immortal == b.Immortal && a.SitePrefixLength == b.SitePrefixLength;
}
inline MIB_IPFORWARD_ROW2 ipv6Key(NET_LUID luid, unsigned i) {
    MIB_IPFORWARD_ROW2 row{};
    InitializeIpForwardEntry(&row);
    row.InterfaceLuid = luid;
    row.DestinationPrefix.Prefix.si_family = AF_INET6;
    row.NextHop.si_family = AF_INET6;
    auto& addr = row.DestinationPrefix.Prefix.Ipv6.sin6_addr;
    // These are exactly the three existing VoPreN IPv6 suppression prefixes.
    addr.u.Byte[0] = static_cast<UCHAR>(i == 0 ? 0xfc : i == 1 ? 0x20 : 0x30);
    row.DestinationPrefix.PrefixLength = static_cast<UCHAR>(i == 0 ? 7 : 4);
    row.SitePrefixLength = row.DestinationPrefix.PrefixLength;
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row.ValidLifetime = row.PreferredLifetime = 0xffffffffu;
    row.Loopback = TRUE;
    row.AutoconfigureAddress = FALSE;
    row.Publish = FALSE;
    row.Immortal = TRUE;
    return row;
}
// Identify by interface type, not index/locale or a display name.
inline DWORD ipv6Loopback(NET_LUID& luid) {
    PMIB_IF_TABLE2 table = nullptr;
    DWORD status = GetIfTable2(&table);
    if (status != NO_ERROR) return status;
    unsigned count = 0;
    for (ULONG i=0; i<table->NumEntries; ++i) {
        const auto& iface = table->Table[i];
        if (iface.Type != IF_TYPE_SOFTWARE_LOOPBACK ||
            iface.OperStatus != IfOperStatusUp) continue;
        MIB_IPINTERFACE_ROW ip{};
        InitializeIpInterfaceEntry(&ip);
        ip.InterfaceLuid = iface.InterfaceLuid;
        ip.Family = AF_INET6;
        if (GetIpInterfaceEntry(&ip) == NO_ERROR) {
            luid = iface.InterfaceLuid; ++count;
        }
    }
    FreeMibTable(table);
    return count == 1 ? NO_ERROR : count ? ERROR_DUP_NAME : ERROR_NOT_FOUND;
}

class Ipv6RouteSet {
    struct Slot { bool owned = false; bool verified = false; MIB_IPFORWARD_ROW2 row{}; };
    std::array<Slot,3> slots_{};
    DWORD inspect(const MIB_IPFORWARD_ROW2& key, MIB_IPFORWARD_ROW2& row,
                  const Ipv6Api& api) const {
        PMIB_IPFORWARD_TABLE2 table = nullptr;
        DWORD status = api.table(AF_INET6, &table);
        if (status != NO_ERROR) return status;
        bool conflict = false;
        for (ULONG i=0; i<table->NumEntries; ++i) {
            const auto& candidate = table->Table[i];
            if (samePrefix(candidate,key) && !sameKey(candidate,key))
                conflict = true;
        }
        api.free(table);
        if (conflict) return ERROR_INVALID_DATA;
        row = key;
        status = api.read(&row);
        if (status == NO_ERROR && !compatible(row,key)) return ERROR_INVALID_DATA;
        return status;
    }
    DWORD remove(unsigned i, const Ipv6Api& api, RouteTrace log) {
        auto& slot = slots_[i];
        if (!slot.owned) return NO_ERROR;
        auto row = slot.row;
        DWORD status = api.read(&row);
        trace(log,"delete-read",i,status);
        if (status == ERROR_NOT_FOUND) { slot = {}; return NO_ERROR; }
        if (status != NO_ERROR) return status;
        if (!(slot.verified ? sameOwnedRow(row,slot.row) : compatible(row,slot.row))) {
            // Changed or replaced by another owner. Never delete it.
            slot = {};
            trace(log,"delete-conflict",i,ERROR_INVALID_DATA);
            return ERROR_INVALID_DATA;
        }
        status = api.erase(&row);
        trace(log,"delete",i,status);
        if (status != NO_ERROR && status != ERROR_NOT_FOUND) return status;
        row = slot.row;
        status = api.read(&row);
        trace(log,"delete-verify",i,status);
        if (status == ERROR_NOT_FOUND) { slot = {}; return NO_ERROR; }
        // A surviving or concurrently recreated route must not be deleted
        // again merely because its key matches after a successful deletion.
        slot = {};
        return status == NO_ERROR ? ERROR_ALREADY_EXISTS : status;
    }
public:
    DWORD stop(NET_LUID luid, const Ipv6Api& api = {}, RouteTrace log = nullptr) {
        std::array<bool,3> created{};
        DWORD failure = NO_ERROR;
        for (unsigned i=0;i<slots_.size();++i) {
            const auto key = ipv6Key(luid,i);
            auto& slot = slots_[i];
            if (slot.owned && !sameKey(slot.row,key)) {
                failure = remove(i,api,log);
                if (failure != NO_ERROR) break;
            }
            MIB_IPFORWARD_ROW2 row{};
            DWORD status = inspect(key,row,api);
            trace(log,"add-read",i,status);
            if (status == NO_ERROR) {
                if (slot.owned && slot.verified && !sameOwnedRow(row,slot.row)) slot = {};
                trace(log,slot.owned ? "already-owned" : "already-present-unowned",i,NO_ERROR);
                continue;
            }
            if (status != ERROR_NOT_FOUND) { failure = status; break; }
            slot = {};
            auto request = key;
            status = api.add(&request);
            trace(log,"create",i,status);
            if (status == NO_ERROR) {
                slot = {true,false,key};
                created[i] = true;
            } else if (status != ERROR_OBJECT_ALREADY_EXISTS) {
                failure = status; break;
            }
            status = inspect(key,row,api);
            trace(log,"create-verify",i,status);
            if (status != NO_ERROR) { failure = status; break; }
            if (created[i]) slot = {true,true,row};
        }
        if (failure != NO_ERROR) {
            for (unsigned i=0;i<slots_.size();++i)
                if (created[i]) trace(log,"rollback",i,remove(i,api,log));
        }
        return failure;
    }
    DWORD start(const Ipv6Api& api = {}, RouteTrace log = nullptr) {
        DWORD result = NO_ERROR;
        for (unsigned i=0;i<slots_.size();++i) {
            DWORD status = remove(i,api,log);
            if (status != NO_ERROR) result = status;
        }
        return result;
    }
};
} // namespace vopren
