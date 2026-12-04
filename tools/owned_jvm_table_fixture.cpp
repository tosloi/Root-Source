// Owned data-only JVM-table fixture. No table destination is ever invoked.
#include <Windows.h>
#include <cstdint>
#include <cstring>
alignas(4096) unsigned char ownedTableStorage[25*1024*1024+4096]{};
__declspec(noinline) void OwnedInsideCode() { }
extern "C" __declspec(dllexport) bool PrepareOwnedTable(size_t offset,uintptr_t destination,size_t slot,bool malformed) {
 if(offset>sizeof(ownedTableStorage)-233*sizeof(uintptr_t)||offset%4096||slot<4||slot>=233)return false;
 memset(ownedTableStorage,0,sizeof(ownedTableStorage));
 auto* table=reinterpret_cast<uintptr_t*>(ownedTableStorage+offset);
 for(size_t i=4;i<233;++i)table[i]=reinterpret_cast<uintptr_t>(&OwnedInsideCode);
 table[slot]=destination;if(malformed)table[0]=1;
 return true;
}
