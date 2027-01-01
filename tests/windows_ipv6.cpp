// Targeted, deterministic route fault-injection plus isolated real API test.
#include "ipv6_routes_win.h"
#include <cassert>
#include <vector>
#include <iostream>
#include <cstdlib>
using namespace vopren;
static std::vector<MIB_IPFORWARD_ROW2> rows;
static int failSlot=-1;
static int createCount=0, deleteCount=0;
static bool failDelete=false, raceCreate=false, failRead=false;
static DWORD WINAPI rd(PMIB_IPFORWARD_ROW2 row) {
    if (failRead) return ERROR_ACCESS_DENIED;
    for (auto& r:rows) if(sameKey(*row,r)) { *row=r; return NO_ERROR; }
    return ERROR_NOT_FOUND;
}
static DWORD WINAPI add(const MIB_IPFORWARD_ROW2* row) {
    ++createCount;
    if (failSlot>=0 && row->DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte[0]==
        static_cast<UCHAR>(failSlot)) return ERROR_ACCESS_DENIED;
    for(auto& r:rows) if(sameKey(*row,r)) return ERROR_OBJECT_ALREADY_EXISTS;
    rows.push_back(*row);
    if (raceCreate) {raceCreate=false;return ERROR_OBJECT_ALREADY_EXISTS;}
    return NO_ERROR;
}
static DWORD WINAPI del(const MIB_IPFORWARD_ROW2* row) {
    ++deleteCount;
    if(failDelete) return ERROR_ACCESS_DENIED;
    for(auto it=rows.begin();it!=rows.end();++it)
        if(sameKey(*it,*row)){rows.erase(it);return NO_ERROR;}
    return ERROR_NOT_FOUND;
}
static DWORD WINAPI tbl(ADDRESS_FAMILY, PMIB_IPFORWARD_TABLE2* table) {
    auto* p=static_cast<PMIB_IPFORWARD_TABLE2>(std::calloc(1,sizeof(MIB_IPFORWARD_TABLE2)+rows.size()*sizeof(MIB_IPFORWARD_ROW2)));
    assert(p); p->NumEntries=static_cast<ULONG>(rows.size());
    for(size_t i=0;i<rows.size();++i)p->Table[i]=rows[i];
    *table=p;return NO_ERROR;
}
static void WINAPI fre(PVOID table){std::free(table);}
static const Ipv6Api api{rd,add,del,tbl,fre};
static void reset(){ rows.clear();createCount=deleteCount=0;failSlot=-1;failDelete=raceCreate=failRead=false;}
static void testReal(){
    NET_LUID luid{};
    DWORD status=ipv6Loopback(luid);
    if(status!=NO_ERROR){std::cerr<<"real loopback: "<<status<<"\n";std::exit(status==ERROR_NOT_FOUND?77:2);}
    auto row=ipv6Key(luid,1);
    // Documentation-only prefix, never the global IPv6 suppression routes.
    const auto parsed=InetPtonW(AF_INET6,L"2001:db8:beef:102::",&row.DestinationPrefix.Prefix.Ipv6.sin6_addr);
    assert(parsed==1);
    row.DestinationPrefix.PrefixLength=64;
    row.SitePrefixLength=64;
    auto probe=row;
    status=GetIpForwardEntry2(&probe);
    if(status!=ERROR_NOT_FOUND){std::cerr<<"real prefix not demonstrably absent: "<<status<<"\n";std::exit(3);}
    status=CreateIpForwardEntry2(&row);
    if(status!=NO_ERROR){std::cerr<<"real create: "<<status<<"\n";std::exit(status==ERROR_ACCESS_DENIED?77:4);}
    probe=row;
    DWORD readStatus=GetIpForwardEntry2(&probe);
    bool matched=readStatus==NO_ERROR && compatible(probe,row);
    DWORD duplicate=CreateIpForwardEntry2(&row);
    DWORD deleted=DeleteIpForwardEntry2(&row);
    auto after=row;
    DWORD absent=GetIpForwardEntry2(&after);
    std::cout<<"real read="<<readStatus<<" compatible="<<matched<<" duplicate="<<duplicate<<" delete="<<deleted<<" absent="<<absent<<"\n";
    if(!matched || duplicate!=ERROR_OBJECT_ALREADY_EXISTS || deleted!=NO_ERROR || absent!=ERROR_NOT_FOUND)std::exit(5);
    std::cout<<"Real Windows IP Helper loopback transaction PASS\n";
}
int main(int argc,char** argv){
    if(argc>1 && std::strcmp(argv[1],"--real")==0){testReal();return 0;}
    NET_LUID luid{};luid.Value=123;
    {reset();Ipv6RouteSet set;assert(set.stop(luid,api)==NO_ERROR);assert(rows.size()==3 && createCount==3);
     assert(set.stop(luid,api)==NO_ERROR && createCount==3);assert(set.start(api)==NO_ERROR && rows.empty() && deleteCount==3);
     assert(set.start(api)==NO_ERROR && deleteCount==3);}
    {reset();for(unsigned i=0;i<3;++i)rows.push_back(ipv6Key(luid,i));Ipv6RouteSet set;
     assert(set.stop(luid,api)==NO_ERROR && !createCount);assert(set.start(api)==NO_ERROR && rows.size()==3 && !deleteCount);}
    {reset();rows.push_back(ipv6Key(luid,1));Ipv6RouteSet set;assert(set.stop(luid,api)==NO_ERROR && createCount==2);
     assert(set.start(api)==NO_ERROR && rows.size()==1 && sameKey(rows[0],ipv6Key(luid,1)));}
    {reset();auto conflict=ipv6Key(luid,1);conflict.Metric=8;rows.push_back(conflict);Ipv6RouteSet set;
     assert(set.stop(luid,api)==ERROR_INVALID_DATA && rows.size()==1 && rows[0].Metric==8);}
    {reset();auto conflict=ipv6Key(luid,2);conflict.InterfaceLuid.Value=456;rows.push_back(conflict);Ipv6RouteSet set;
     assert(set.stop(luid,api)==ERROR_INVALID_DATA && rows.size()==1 && rows[0].InterfaceLuid.Value==456);}
    {reset();rows.push_back(ipv6Key(luid,0));failSlot=0x30;Ipv6RouteSet set;
     assert(set.stop(luid,api)==ERROR_ACCESS_DENIED && rows.size()==1 && sameKey(rows[0],ipv6Key(luid,0)));}
    {reset();raceCreate=true;Ipv6RouteSet set;assert(set.stop(luid,api)==NO_ERROR);
     assert(set.start(api)==NO_ERROR && rows.size()==1 && sameKey(rows[0],ipv6Key(luid,0)));}
    {reset();Ipv6RouteSet set;assert(set.stop(luid,api)==NO_ERROR);failDelete=true;
     assert(set.start(api)==ERROR_ACCESS_DENIED && rows.size()==3);failDelete=false;
     assert(set.start(api)==NO_ERROR && rows.empty());}
    {reset();Ipv6RouteSet set;assert(set.stop(luid,api)==NO_ERROR);rows[0].Metric=55;
     assert(set.start(api)==ERROR_INVALID_DATA && rows.size()==1 && rows[0].Metric==55);
     assert(set.start(api)==NO_ERROR && rows.size()==1);}
    {reset();Ipv6RouteSet set;assert(set.stop(luid,api)==NO_ERROR);
     rows.erase(rows.begin());assert(set.start(api)==NO_ERROR && rows.empty());}
    {reset();failRead=true;Ipv6RouteSet set;assert(set.stop(luid,api)==ERROR_ACCESS_DENIED && !createCount && !deleteCount);}
    {reset();Ipv6RouteSet set;assert(set.stop(luid,api)==NO_ERROR);NET_LUID other{};other.Value=456;
     assert(set.stop(other,api)==NO_ERROR && rows.size()==3 && rows[0].InterfaceLuid.Value==456);
     assert(set.start(api)==NO_ERROR && rows.empty());}
    std::cout<<"12 IPv6 transaction scenarios PASS (fault-injection, no real routes)\n";
}
