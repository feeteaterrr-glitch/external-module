#pragma once

#define signature_constant_resource 101
#define signature_linear_a_resource 102
#define signature_linear_b_resource 103
#define signature_quadratic_resource 104
#define env_rc 105

#ifndef RC_INVOKED

#include <array>
#include <cstddef>
#include <cstdint>

// Updated for version-70bb79661b974de9 (from NEW OFFSETS)
namespace offsets
{
    namespace data_model
    {
        inline constexpr std::uintptr_t pointer = 0x9b1ef88;
        inline constexpr std::uintptr_t real = 0x1f8;
    }

    namespace instance
    {
        inline constexpr std::uintptr_t name = 0x68;
        inline constexpr std::uintptr_t name_string = 0x0;
        inline constexpr std::uintptr_t children = 0x70;
        inline constexpr std::uintptr_t children_end = 0x8;
        inline constexpr std::uintptr_t children_stride = 0x10;
        inline constexpr std::uintptr_t class_descriptor = 0x18;
        inline constexpr std::uintptr_t class_name = 0x8;
        inline constexpr std::uintptr_t parent = 0x60;
    }

    namespace module_script
    {
        inline constexpr std::uintptr_t self = 0x8;
        inline constexpr std::uintptr_t guid = 0xb8;
        inline constexpr std::uintptr_t is_core_script = 0x130;
        inline constexpr std::uintptr_t state = 0x138;
        inline constexpr std::uintptr_t pointer = 0x120;
    }

    namespace bytecode
    {
        inline constexpr std::uintptr_t pointer = 0x18;
        inline constexpr std::uintptr_t size = 0x28;
        inline constexpr std::uintptr_t capacity = 0x30;
    }

    namespace task_scheduler
    {
        inline constexpr std::uintptr_t pointer = 0x9aae938;
        inline constexpr std::uintptr_t job_start = 0xc8;
        inline constexpr std::uintptr_t job_end = 0xd0;
        inline constexpr std::uintptr_t job_name = 0x18;
    }

    namespace luau_vm
    {
        // Primary layout from NEW OFFSETS/luau_structs.cpp (version-70bb79661b974de9)
        inline constexpr std::uintptr_t lua_state_global = 0x18;
        inline constexpr std::uintptr_t lua_state_global_alt = 0x70;
        inline constexpr std::uintptr_t lua_state_gt = 0x68;
        inline constexpr std::uintptr_t lua_state_userdata = 0x60;

        inline constexpr std::uintptr_t global_state_mainthread = 0xa8;
        inline constexpr std::uintptr_t global_state_mainthread_alt = 0x3e8;
        // Page lists pinned by the Credoxy 3.6.4 dump for version-70bb79661b974de9.
        // 74q4 said 0x24b0/0x24b8/0x24c0; those are stale and read zero.
        inline constexpr std::uintptr_t global_state_sweepgcopage = 0x70;
        inline constexpr std::uintptr_t global_state_allpages = 0x78;
        inline constexpr std::uintptr_t global_state_allgcopages = 0x330;
        // Pointer-encoding key used by PROTO_DEBUGNAME_ENC (Roblox fork).
        inline constexpr std::uintptr_t global_state_ptrenckey = 0x6b8;
        inline constexpr std::uintptr_t global_state_ptrencactive = 0x54c8;

        inline constexpr std::uintptr_t page_next = 0x18;
        inline constexpr std::uintptr_t page_size = 0x20;
        inline constexpr std::uintptr_t page_block_size = 0x24;
        inline constexpr std::uintptr_t page_busy_blocks = 0x34;
        inline constexpr std::uintptr_t page_data = 0x40;

        inline constexpr std::uintptr_t gc_tt = 0x1;
        inline constexpr std::uintptr_t closure_isc = 0x3;
        inline constexpr std::uintptr_t closure_nupvalues = 0x5;
        inline constexpr std::uintptr_t closure_env = 0x10;
        inline constexpr std::uintptr_t closure_l_p = 0x18;
        inline constexpr std::uintptr_t closure_l_uprefs = 0x20;

        inline constexpr std::uintptr_t proto_nups = 0x6;
        inline constexpr std::uintptr_t proto_source = 0x8;    // PROTO_SOURCE_ENC (74q4); ~-encoded when ptrencactive
        inline constexpr std::uintptr_t proto_locvars = 0x40;
        inline constexpr std::uintptr_t proto_debugname = 0x48;
        inline constexpr std::uintptr_t proto_k = 0x60;
        inline constexpr std::uintptr_t proto_code = 0x68;
        inline constexpr std::uintptr_t proto_codeentry = 0x80;
        inline constexpr std::uintptr_t proto_sizek = 0xa8;
        inline constexpr std::uintptr_t proto_sizecode = 0xb4;

        inline constexpr std::uintptr_t tstring_len = 0x14;
        inline constexpr std::uintptr_t tstring_data = 0x18;
        inline constexpr std::uintptr_t tvalue_tag = 0xc;
        inline constexpr std::uintptr_t tvalue_size = 0x10;

        // Udata: CommonHeader{tt,marked,memcat} then tag at +0x3, len at +0x4,
        // metatable at +0x8, payload at +0x10 (lobject.h Udata).
        inline constexpr std::uintptr_t udata_tag = 0x3;
        inline constexpr std::uintptr_t udata_len = 0x4;
    }

    namespace dyn_bytecode // ty daddy dyn for this awesome bytecode signer
    {
        inline constexpr std::uint32_t key_value = 0x74171870;
        inline constexpr std::array<std::uint8_t, 4> marker{0x32, 0xc4, 0x6a, 1};
        inline constexpr std::size_t minimum_payload = 256;
        inline constexpr std::size_t maximum_payload = 64 * 1024 * 1024;
    }
}

#endif
