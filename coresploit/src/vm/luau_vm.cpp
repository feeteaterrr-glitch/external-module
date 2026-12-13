#include "vm/luau_vm.h"

#include "update/offsets.h"

#include <Luau/Bytecode.h>

#include <iostream>
#include <algorithm>
#include <array>
#include <cstring>
#include <string>

namespace
{
    constexpr std::uint8_t kLuaTBoolean = 1;
    constexpr std::uint8_t kLuaTVector = 4;
    constexpr std::uint8_t kLuaTString = 5;
    constexpr std::uint8_t kLuaTFunction = 7;
    constexpr std::uint8_t kLuaTUserdata = 8;
    constexpr std::uint8_t kLuaTThread = 9;

    constexpr std::uint8_t kGetSprdNups = 13;
    constexpr std::uintptr_t kValueOffset = 0xa0;

    std::uint32_t encode_ad(LuauOpcode op, std::uint8_t a, std::int16_t d)
    {
        return static_cast<std::uint32_t>(op)
            | (static_cast<std::uint32_t>(a) << 8)
            | (static_cast<std::uint32_t>(static_cast<std::uint16_t>(d)) << 16);
    }

    std::uint32_t encode_abc(LuauOpcode op, std::uint8_t a, std::uint8_t b, std::uint8_t c)
    {
        return static_cast<std::uint32_t>(op)
            | (static_cast<std::uint32_t>(a) << 8)
            | (static_cast<std::uint32_t>(b) << 16)
            | (static_cast<std::uint32_t>(c) << 24);
    }
}

luau_vm_t::luau_vm_t(attachment_t& attachment)
    : attachment(attachment)
{
}

bool luau_vm_t::resolve_ipc(ipc_values_t& out_ipc) const
{
    const auto dm = attachment.data_model();
    if (!dm)
        return false;

    const auto folder = dm.find({"CoreGui", "__coresploit_ipc"});
    if (!folder)
        return false;

    out_ipc.active_instance = folder.find_first_child("Active").address();
    out_ipc.aim_x_instance = folder.find_first_child("AimX").address();
    out_ipc.aim_y_instance = folder.find_first_child("AimY").address();
    out_ipc.aim_z_instance = folder.find_first_child("AimZ").address();
    return out_ipc.valid();
}

bool luau_vm_t::read_ipc_aim(const ipc_values_t& ipc, bool& out_active, float& out_x, float& out_y, float& out_z) const
{
    if (!ipc.valid())
        return false;

    auto& memory = attachment.memory();
    const auto active = memory.read<std::int32_t>(ipc.active_instance + kValueOffset);
    out_active = (active != 0);
    if (!out_active)
        return true;

    const auto x = memory.read<double>(ipc.aim_x_instance + kValueOffset);
    const auto y = memory.read<double>(ipc.aim_y_instance + kValueOffset);
    const auto z = memory.read<double>(ipc.aim_z_instance + kValueOffset);
    out_x = static_cast<float>(x);
    out_y = static_cast<float>(y);
    out_z = static_cast<float>(z);
    return true;
}

bool luau_vm_t::validate_lua_state(std::uintptr_t lua_state, std::uintptr_t& out_global_state, vm_layout_t& out_layout) const
{
    if (lua_state < 0x10000)
        return false;

    auto& memory = attachment.memory();
    const auto tt = memory.read<std::uint8_t>(lua_state + offsets::luau_vm::gc_tt);
    if (tt != kLuaTThread)
    {
        // Uncomment if too noisy, but requested to diagnose early rejections:
        std::cout << "[val] fail: tt=" << static_cast<int>(tt) << " != kLuaTThread at lua_state=0x"
                  << std::hex << lua_state << std::dec << '\n';
        return false;
    }

    const std::array<vm_layout_t, 2> candidates{{
        {offsets::luau_vm::lua_state_global, offsets::luau_vm::global_state_mainthread, true},
        {offsets::luau_vm::lua_state_global_alt, offsets::luau_vm::global_state_mainthread_alt, true},
    }};

    for (std::size_t c_idx = 0; c_idx < candidates.size(); ++c_idx)
    {
        const auto& candidate = candidates[c_idx];
        const auto global_state = memory.read<std::uintptr_t>(lua_state + candidate.lua_state_global);
        if (global_state < 0x10000)
        {
            std::cout << "[val] c" << c_idx << " fail: global_state=0x" << std::hex << global_state
                      << " at lua_state=0x" << lua_state << std::dec << '\n';
            continue;
        }

        const auto mainthread = memory.read<std::uintptr_t>(global_state + candidate.global_state_mainthread);
        if (mainthread < 0x10000)
        {
            std::cout << "[val] c" << c_idx << " fail: mainthread=0x" << std::hex << mainthread
                      << " at global_state=0x" << global_state << std::dec << '\n';
            continue;
        }

        if (memory.read<std::uint8_t>(mainthread + offsets::luau_vm::gc_tt) != kLuaTThread)
        {
            std::cout << "[val] c" << c_idx << " fail: mainthread gc_tt != kLuaTThread at mainthread=0x"
                      << std::hex << mainthread << std::dec << '\n';
            continue;
        }

        if (memory.read<std::uintptr_t>(mainthread + candidate.lua_state_global) != global_state)
        {
            std::cout << "[val] c" << c_idx << " fail: round-trip mismatch, mainthread=0x" << std::hex
                      << mainthread << " expected=0x" << global_state
                      << " got=0x" << memory.read<std::uintptr_t>(mainthread + candidate.lua_state_global)
                      << std::dec << '\n';
            continue;
        }

        std::cout << "[+] validate_lua_state PASS (c" << c_idx << "): lua_state=0x" << std::hex << lua_state
                  << " global=0x" << global_state << " mainthread=0x" << mainthread << std::dec << '\n';

        out_global_state = global_state;
        out_layout = candidate;
        return true;
    }

    return false;
}

std::vector<std::uintptr_t> luau_vm_t::find_global_states()
{
    std::vector<std::uintptr_t> global_states;
    auto& memory = attachment.memory();
    const auto base = memory.get_module_address();
    if (!base)
        return global_states;

    const auto scheduler = memory.read<std::uintptr_t>(base + offsets::task_scheduler::pointer);
    if (!scheduler)
        return global_states;

    const auto job_start = memory.read<std::uintptr_t>(scheduler + offsets::task_scheduler::job_start);
    const auto job_end = memory.read<std::uintptr_t>(scheduler + offsets::task_scheduler::job_end);
    if (!job_start || !job_end || job_end <= job_start)
        return global_states;

    const auto count = (job_end - job_start) / offsets::instance::children_stride;
    if (count > 256)
        return global_states;

    std::unordered_set<std::uintptr_t> seen;
    for (std::size_t index = 0; index < count; ++index)
    {
        const auto job = memory.read<std::uintptr_t>(job_start + index * offsets::instance::children_stride);
        if (!job)
            continue;

        const auto job_name = memory.read_string(job + offsets::task_scheduler::job_name);
        if (job_name != "WaitingHybridScriptsJob")
            continue;

        std::cout << "[diag] found WaitingHybridScriptsJob at index " << index << " (addr=0x" << std::hex << job << ")\n" << std::dec;

        // Dump pointers across the job struct to find ScriptContext / lua_State
        for (std::uintptr_t off = 0x0; off <= 0x400; off += sizeof(std::uintptr_t))
        {
            const auto ptr = memory.read<std::uintptr_t>(job + off);
            if (ptr < 0x10000)
                continue;

            // Check if ptr itself is a lua_State
            std::uintptr_t global_state = 0;
            vm_layout_t layout{};
            if (validate_lua_state(ptr, global_state, layout) && seen.insert(global_state).second)
            {
                std::cout << "[+] found global_state directly via job+0x" << std::hex << off << "=0x" << ptr << "\n" << std::dec;
                cached_layout = layout;
                global_states.push_back(global_state);
                continue;
            }

            // Check ScriptContext at ptr + 0x28 or similar offsets
            for (std::uintptr_t sc_off = 0x0; sc_off <= 0x100; sc_off += 0x8)
            {
                const auto sc = memory.read<std::uintptr_t>(ptr + sc_off);
                if (sc < 0x10000)
                    continue;

                // Scan around sc for lua_State
                for (std::uintptr_t l_off = 0x0; l_off <= 0x300; l_off += sizeof(std::uintptr_t))
                {
                    const auto candidate = memory.read<std::uintptr_t>(sc + l_off);
                    if (validate_lua_state(candidate, global_state, layout) && seen.insert(global_state).second)
                    {
                        std::cout << "[+] found global_state via job+0x" << std::hex << off << " -> ptr+0x" << sc_off << " -> +0x" << l_off << "=0x" << candidate << "\n" << std::dec;
                        cached_layout = layout;
                        global_states.push_back(global_state);
                    }
                }
            }
        }
    }

    return global_states;
}

bool luau_vm_t::is_getsprd_proto(std::uintptr_t proto_addr) const
{
    if (proto_addr < 0x10000)
        return false;

    auto& memory = attachment.memory();
    const auto nups = memory.read<std::uint8_t>(proto_addr + offsets::luau_vm::proto_nups);
    if (nups != kGetSprdNups)
        return false;

    const auto numparams = memory.read<std::uint8_t>(proto_addr + 0x4);
    if (numparams < 2)
        return false;

    const auto k_ptr = memory.read<std::uintptr_t>(proto_addr + offsets::luau_vm::proto_k);
    const auto code_ptr = memory.read<std::uintptr_t>(proto_addr + offsets::luau_vm::proto_code);
    const auto sizek = memory.read<std::int32_t>(proto_addr + offsets::luau_vm::proto_sizek);
    const auto sizecode = memory.read<std::int32_t>(proto_addr + offsets::luau_vm::proto_sizecode);
    if (k_ptr < 0x10000 || code_ptr < 0x10000 || sizek <= 0 || sizek > 4096 || sizecode <= 0 || sizecode > 8192)
        return false;

    // Verify constant pool contains gun-related string constants (e.g. "BulletSettings" or "Velocity")
    std::vector<std::uint8_t> k_buf(static_cast<std::size_t>(sizek) * offsets::luau_vm::tvalue_size);
    if (!memory.read_bytes(k_ptr, k_buf.data(), k_buf.size()))
        return false;

    for (std::int32_t i = 0; i < sizek; ++i)
    {
        const auto* slot = k_buf.data() + static_cast<std::size_t>(i) * offsets::luau_vm::tvalue_size;
        const auto tt = *reinterpret_cast<const std::int32_t*>(slot + offsets::luau_vm::tvalue_tag);
        if (tt != kLuaTString)
            continue;

        const auto tstr = *reinterpret_cast<const std::uintptr_t*>(slot);
        if (tstr < 0x10000)
            continue;

        const auto len = memory.read<std::uint32_t>(tstr + offsets::luau_vm::tstring_len);
        if (len == 0 || len > 128)
            continue;

        std::string str(len, '\0');
        if (!memory.read_bytes(tstr + offsets::luau_vm::tstring_data, str.data(), len))
            continue;

        if (str == "BulletSettings" || str == "AssemblyLinearVelocity" || str == "Unit")
            return true;
    }

    return false;
}

bool luau_vm_t::hook_proto(std::uintptr_t proto_addr)
{
    auto& memory = attachment.memory();
    const auto old_k = memory.read<std::uintptr_t>(proto_addr + offsets::luau_vm::proto_k);
    const auto old_code = memory.read<std::uintptr_t>(proto_addr + offsets::luau_vm::proto_code);
    const auto old_sizek = memory.read<std::int32_t>(proto_addr + offsets::luau_vm::proto_sizek);
    const auto old_sizecode = memory.read<std::int32_t>(proto_addr + offsets::luau_vm::proto_sizecode);
    const auto old_maxstack = memory.read<std::uint8_t>(proto_addr + 0x3);

    if (old_k < 0x10000 || old_code < 0x10000 || old_sizek <= 0 || old_sizek > 32760 || old_sizecode <= 0 || old_maxstack >= 254)
        return false;

    const auto new_sizek = old_sizek + 2;
    const auto active_idx = static_cast<std::int16_t>(old_sizek);
    const auto dir_idx = static_cast<std::int16_t>(old_sizek + 1);

    std::vector<std::uint8_t> new_k_buf(static_cast<std::size_t>(new_sizek) * offsets::luau_vm::tvalue_size, 0);
    if (!memory.read_bytes(old_k, new_k_buf.data(), static_cast<std::size_t>(old_sizek) * offsets::luau_vm::tvalue_size))
        return false;

    auto* active_slot = new_k_buf.data() + static_cast<std::size_t>(active_idx) * offsets::luau_vm::tvalue_size;
    *reinterpret_cast<std::int32_t*>(active_slot + offsets::luau_vm::tvalue_tag) = kLuaTBoolean;
    *reinterpret_cast<std::int32_t*>(active_slot) = 0;

    auto* dir_slot = new_k_buf.data() + static_cast<std::size_t>(dir_idx) * offsets::luau_vm::tvalue_size;
    *reinterpret_cast<std::int32_t*>(dir_slot + offsets::luau_vm::tvalue_tag) = kLuaTVector;

    const std::uint8_t tmp_reg = old_maxstack;
    std::vector<std::uint32_t> old_insns(static_cast<std::size_t>(old_sizecode));
    if (!memory.read_bytes(old_code, old_insns.data(), old_insns.size() * sizeof(std::uint32_t)))
        return false;

    std::vector<std::uint32_t> new_insns;
    new_insns.reserve(4 + old_insns.size());
    new_insns.push_back(encode_ad(LOP_LOADK, tmp_reg, active_idx));
    new_insns.push_back(encode_ad(LOP_JUMPIFNOT, tmp_reg, 2));
    new_insns.push_back(encode_ad(LOP_LOADK, tmp_reg, dir_idx));
    new_insns.push_back(encode_abc(LOP_RETURN, tmp_reg, 2, 0));
    new_insns.insert(new_insns.end(), old_insns.begin(), old_insns.end());

    const auto remote_k = memory.allocate(new_k_buf.size());
    const auto remote_code = memory.allocate(new_insns.size() * sizeof(std::uint32_t));
    if (!remote_k || !remote_code)
    {
        if (remote_k) memory.free(remote_k);
        if (remote_code) memory.free(remote_code);
        return false;
    }

    if (!memory.write_bytes(remote_k, new_k_buf.data(), new_k_buf.size()) ||
        !memory.write_bytes(remote_code, new_insns.data(), new_insns.size() * sizeof(std::uint32_t)))
    {
        memory.free(remote_k);
        memory.free(remote_code);
        return false;
    }

    const auto new_maxstack = static_cast<std::uint8_t>(old_maxstack + 1);
    const auto new_sizecode = static_cast<std::int32_t>(new_insns.size());

    if (!memory.write(proto_addr + 0x3, new_maxstack) ||
        !memory.write(proto_addr + offsets::luau_vm::proto_k, remote_k) ||
        !memory.write(proto_addr + offsets::luau_vm::proto_sizek, new_sizek) ||
        !memory.write(proto_addr + offsets::luau_vm::proto_code, remote_code) ||
        !memory.write(proto_addr + offsets::luau_vm::proto_codeentry, remote_code) ||
        !memory.write(proto_addr + offsets::luau_vm::proto_sizecode, new_sizecode))
    {
        return false;
    }

    hooked_proto_t entry{};
    entry.proto_address = proto_addr;
    entry.active_tvalue = remote_k + static_cast<std::size_t>(active_idx) * offsets::luau_vm::tvalue_size;
    entry.dir_tvalue = remote_k + static_cast<std::size_t>(dir_idx) * offsets::luau_vm::tvalue_size;
    hooks.push_back(entry);
    return true;
}

std::size_t luau_vm_t::scan_and_hook_getsprd()
{
    std::size_t newly_hooked = 0;
    auto& memory = attachment.memory();
    const auto global_states = find_global_states();
    if (global_states.empty() || !cached_layout.valid)
        return 0;

    if (cached_layout.lua_state_global != offsets::luau_vm::lua_state_global)
        return 0;

    constexpr std::int32_t min_closure_up0_size = static_cast<std::int32_t>(
        offsets::luau_vm::closure_l_uprefs + offsets::luau_vm::tvalue_tag + sizeof(std::int32_t)
    );

    for (const auto global_state : global_states)
    {
        auto page = memory.read<std::uintptr_t>(global_state + offsets::luau_vm::global_state_allgcopages);
        for (std::size_t page_count = 0; page >= 0x10000 && page_count < 4096; ++page_count)
        {
            const auto next_page = memory.read<std::uintptr_t>(page + offsets::luau_vm::page_next);
            const auto page_size = memory.read<std::int32_t>(page + offsets::luau_vm::page_size);
            const auto block_size = memory.read<std::int32_t>(page + offsets::luau_vm::page_block_size);
            const auto busy_blocks = memory.read<std::int32_t>(page + offsets::luau_vm::page_busy_blocks);

            if (busy_blocks > 0 && block_size >= min_closure_up0_size && block_size <= page_size && page_size <= 0x10000)
            {
                std::vector<std::uint8_t> page_buf(static_cast<std::size_t>(page_size));
                if (memory.read_bytes(page, page_buf.data(), page_buf.size()))
                {
                    for (std::int32_t off = static_cast<std::int32_t>(offsets::luau_vm::page_data);
                         off + block_size <= page_size;
                         off += block_size)
                    {
                        const auto* block = page_buf.data() + off;
                        if (block[offsets::luau_vm::gc_tt] != kLuaTFunction)
                            continue;
                        if (block[offsets::luau_vm::closure_isc] != 0)
                            continue;
                        if (block[offsets::luau_vm::closure_nupvalues] != kGetSprdNups)
                            continue;

                        const auto up0_tt = *reinterpret_cast<const std::int32_t*>(
                            block + offsets::luau_vm::closure_l_uprefs + offsets::luau_vm::tvalue_tag
                        );
                        if (up0_tt != kLuaTUserdata)
                            continue;

                        const auto proto = *reinterpret_cast<const std::uintptr_t*>(block + offsets::luau_vm::closure_l_p);
                        if (proto < 0x10000 || hooked_protos.contains(proto))
                            continue;

                        if (is_getsprd_proto(proto) && hook_proto(proto))
                        {
                            hooked_protos.insert(proto);
                            ++newly_hooked;
                        }
                    }
                }
            }

            page = next_page;
        }
    }

    return newly_hooked;
}

void luau_vm_t::update_hooked_aim(bool active, float x, float y, float z) const
{
    auto& memory = attachment.memory();
    const std::int32_t active_val = active ? 1 : 0;
    const std::array<float, 3> vec{x, y, z};

    for (const auto& hook : hooks)
    {
        memory.write(hook.active_tvalue, active_val);
        if (active)
            memory.write_bytes(hook.dir_tvalue, vec.data(), sizeof(vec));
    }
}

std::size_t luau_vm_t::hooked_count() const
{
    return hooks.size();
}
