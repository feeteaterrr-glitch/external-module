// 74q4 Luau Structs
// version-70bb79661b974de9
// dumped 207/214
// dump time: 5.442s
#pragma once

#include <cstdint>

struct Closure {
    uint8_t memcat; // 0x0
    uint8_t tt; // 0x1
    uint8_t marked; // 0x2
    uint8_t isC; // 0x3
    uint8_t stacksize; // 0x4 (calculated)
    uint8_t nupvalues; // 0x5
    uint8_t preload; // 0x6
    GCObject* gclist; // 0x8
    struct LuaTable* env; // 0x10
    union {
        struct {
            CLOSURE_DEBUGNAME_ENC<const char*> debugname; // 0x0
            lua_CFunction f; // 0x8 (calculated)
            CLOSURE_CONT_ENC<lua_Continuation> cont; // 0x10 (calculated)
            TValue upvals[1]; // 0x18 (calculated)
        } c; // 0x0 (calculated)
        struct {
            Proto* p; // 0x0 (calculated)
            TValue uprefs[1]; // 0x8 (calculated)
        } l; // 0x0 (calculated)
    }; // 0x18 (calculated)
};

struct lua_Callbacks {
    void* userdata; // 0x0 (calculated)
    void (*onallocate)(lua_State* L, size_t osize, size_t nsize); // 0x8 (calculated)
    void (*userthread)(lua_State* LP, lua_State* L); // 0x10 (calculated)
    void (*debugprotectederror)(lua_State* L); // 0x18 (calculated)
    void (*debugbreak)(lua_State* L, lua_Debug* ar); // 0x20 (calculated)
    void (*debugstep)(lua_State* L, lua_Debug* ar); // 0x28 (calculated)
    void (*debuginterrupt)(lua_State* L, lua_Debug* ar); // 0x30 (calculated)
    void (*panic)(lua_State* L, int errcode); // 0x38 (calculated)
    int16_t (*useratom)(lua_State* L, const char* s, size_t l); // 0x40
    void (*interrupt)(lua_State* L, int gc); // 0x48 (calculated)
};

struct Shared {
    char __padding1[0x28];
    void* scriptContext; // 0x28
};

struct global_State {
    size_t totalbytes; // 0x0
    size_t GCthreshold; // 0x1
    int gcgoal; // 0x8
    GCObject* gray; // 0x10
    GCObject* weak; // 0x18
    lua_UdataDirectAccessData udatadirect[130]; // 0x20
    uint8_t gcstate; // 0x29
    uint8_t currentwhite; // 0x2A
    char __padding1[0x10];
    lua_Alloc frealloc; // 0x40
    void* ud; // 0x48
    stringtable strt; // 0x50
    char __padding2[0x10];
    UpVal uvhead; // 0x80
    struct lua_State* mainthread; // 0xA8
    struct lua_Page* freepages[40]; // 0xB0
    char __padding3[0x258];
    struct LuaTable* mt[14]; // 0x448
    char __padding4[0x158];
    TValue pseudotemp; // 0x610
    TValue registry; // 0x620
    int registryfree; // 0x630
    char __padding5[0x8];
    lua_Callbacks cb; // 0x640
    lua_ExecutionCallbacks ecb; // 0x690
    char __padding6[0x1DD8];
    struct lua_Page* allpages; // 0x24B0 (calculated)
    struct lua_Page* allgcopages; // 0x24B8 (calculated)
    struct lua_Page* sweepgcopage; // 0x24C0 (calculated)
    struct lua_jmpbuf* errorjmp; // 0x24C8 (calculated)
    alignas(16) uint8_t ecbdata[512]; // 0x24D0 (calculated)
    lua_Destructor udatagc[128]; // 0x26D0 (calculated)
    char __padding7[0x2198];
    TString* lightuserdataname[128]; // 0x4C68
    struct LuaTable* udatadirectfields[130]; // 0x5068
    char __padding8[0x58];
    GCStats gcstats; // 0x54D0
    char __padding9[0x10];
    GCMetrics gcmetrics; // 0x5598
};

struct stringtable {
    TString** hash; // 0x0
    int size; // 0x8
    char __padding1[0xC];
    uint32_t nuse; // 0x18
};

struct Proto {
    uint8_t memcat; // 0x0
    uint8_t tt; // 0x1
    uint8_t marked; // 0x2
    uint8_t maxstacksize; // 0x3
    uint8_t numparams; // 0x4
    uint8_t is_vararg; // 0x5
    uint8_t nups; // 0x6
    uint8_t flags; // 0x7
    char __padding1[0x4];
    uintptr_t exectarget; // 0xC
    PROTO_LINEINFO_ENC<uint8_t*> lineinfo; // 0x10
    PROTO_DEBUGINSN_ENC<uint8_t*> debuginsn; // 0x18
    PROTO_USERDATA_ENC<void*> userdata; // 0x20 (calculated)
    char __padding2[0x8];
    PROTO_TYPEINFO_ENC<uint8_t*> typeinfo; // 0x30
    char __padding3[0x8];
    PROTO_LOCVARS_ENC<struct LocVar*> locvars; // 0x40
    PROTO_DEBUGNAME_ENC<TString*> debugname; // 0x48
    void* execdata; // 0x50
    char __padding4[0x8];
    TValue* k; // 0x60
    Instruction* code; // 0x68
    PROTO_ABSLINEINFO_ENC<int*> abslineinfo; // 0x70
    PROTO_UPVALUES_ENC<TString**> upvalues; // 0x78
    const Instruction* codeentry; // 0x80
    GCObject* gclist; // 0x88
    struct Proto** p; // 0x90
    int bytecodeid; // 0x98
    int sizep; // 0x9C
    int sizeupvalues; // 0xA0
    char __padding5[0x4];
    int sizek; // 0xA8
    int sizelineinfo; // 0xAC
    char __padding6[0x4];
    int sizecode; // 0xB4
    int sizetypeinfo; // 0xB8
    int sizelocvars; // 0xBC
    FeedbackVectorSlot* feedbackvec; // 0xC0
    uint32_t feedbackvecsize; // 0xC8
    uint32_t funid; // 0xCC
    Proto* optimized; // 0xD0
};

struct CallInfo {
    StkId base; // 0x0
    Proto* p; // 0x8
    StkId func; // 0x10
    StkId top; // 0x18
    const Instruction* savedpc; // 0x20 (calculated)
    int nresults; // 0x28
    unsigned int flags; // 0x2C
};

struct LuaTable {
    uint8_t memcat; // 0x0
    uint8_t tt; // 0x1
    uint8_t marked; // 0x2
    uint8_t nodemask8; // 0x3
    uint8_t lsizenode; // 0x4
    uint8_t safeenv; // 0x5 (calculated)
    uint8_t readonly; // 0x6
    uint8_t tmcache; // 0x7
    int sizearray; // 0x8
    union {
        int lastfree; // 0x0 (calculated)
        int aboundary; // 0x0 (calculated)
    }; // 0xC (calculated)
    LuaNode* node; // 0x10
    TValue* array; // 0x18
    GCObject* gclist; // 0x20
    struct LuaTable* metatable; // 0x28
};

struct lua_State {
    uint8_t memcat; // 0x0
    uint8_t tt; // 0x1
    uint8_t marked; // 0x2
    uint8_t status; // 0x3
    bool singlestep; // 0x4
    bool isactive; // 0x5
    uint8_t activememcat; // 0x6
    TString* namecall; // 0x8
    GCObject* gclist; // 0x10
    global_State* global; // 0x18
    StkId base; // 0x20
    StkId stack_last; // 0x28
    char __padding1[0x8];
    StkId top; // 0x38
    StkId stack; // 0x40
    char __padding2[0x8];
    CallInfo* ci; // 0x50
    CallInfo* base_ci; // 0x58
    RobloxExtraSpace* userdata; // 0x60
    LuaTable* gt; // 0x68
    UpVal* openupval; // 0x70
    unsigned short nCcalls; // 0x78
    unsigned short baseCcalls; // 0x7A
    char __padding3[0x4];
    LSTATE_STACKSIZE_ENC<int> stacksize; // 0x80
};

struct RobloxExtraSpace {
    RobloxExtraSpace* next; // 0x0
    uintptr_t _container; // 0x8
    RobloxExtraSpace* prev; // 0x10
    std::shared_ptr<Shared> shared; // 0x18
    char __padding1[0x18];
    uint64_t capabilities; // 0x40
    char __padding2[0x20];
    std::weak_ptr<uintptr_t> source; // 0x68
    Identity identity; // 0x78
    std::weak_ptr<uintptr_t> actor; // 0x90
};

struct lua_Page {
    lua_Page* listprev; // 0x0
    lua_Page* listnext; // 0x8
    lua_Page* prev; // 0x10
    lua_Page* next; // 0x18
    int pageSize; // 0x20
    int blockSize; // 0x24
    void* freeList; // 0x28
    int freeNext; // 0x30
    int busyBlocks; // 0x34
    char __padding1[0x8];
    char data[1]; // 0x40
};

struct TString {
    uint8_t memcat; // 0x0
    uint8_t tt; // 0x1
    uint8_t marked; // 0x2
    char __padding1[0x2];
    int16_t atom; // 0x6
    TString* next; // 0x8
    TSTRING_HASH_ENC<unsigned int> hash; // 0x10
    unsigned int len; // 0x14
    char data[1]; // 0x18
};