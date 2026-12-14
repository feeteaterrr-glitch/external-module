#include "vm/luau_vm.h"

#include "update/offsets.h"

#include <Luau/Bytecode.h>
#include <Luau/BytecodeUtils.h>

#include <iostream>
#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <streambuf>
#include <string>
#include <utility>

namespace
{
    class null_buffer_t final : public std::streambuf
    {
    protected:
        std::streamsize xsputn(const char*, std::streamsize count) override { return count; }
        int overflow(int ch) override { return ch; }
    };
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

std::ostream& luau_vm_t::vlog() const
{
    static null_buffer_t sink;
    static std::ostream null_stream(&sink);
    return verbose ? std::cout : null_stream;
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
    // 0x161 << 32 shaped values are region bases, not heap objects: a real
    // lua_State never sits in the first 64 KB of a 4 GB region.
    const auto is_fake_ptr = [](std::uintptr_t value)
    {
        return value != 0 && (value & 0xffffffffULL) < 0x10000;
    };

    const auto report_fake = [this](const char* what, std::uintptr_t value, std::uintptr_t origin)
    {
        ++rejected_fakes;
        if (!log_rejects)
            return;

        vlog() << "[val] reject: 4GB-aligned fake " << what << "=0x" << std::hex << value;
        if (origin)
            vlog() << " from lua_state=0x" << origin;
        vlog() << std::dec << '\n';
    };

    if (lua_state < 0x10000 || lua_state >= 0x7ff000000000ULL)
        return false;

    if (is_fake_ptr(lua_state))
    {
        report_fake("lua_state", lua_state, 0);
        return false;
    }

    auto& memory = attachment.memory();
    const auto tt = memory.read<std::uint8_t>(lua_state + offsets::luau_vm::gc_tt);
    if (tt != kLuaTThread)
        return false;

    const std::array<vm_layout_t, 2> candidates{{
        {offsets::luau_vm::lua_state_global, offsets::luau_vm::global_state_mainthread, true},
        {offsets::luau_vm::lua_state_global_alt, offsets::luau_vm::global_state_mainthread_alt, true},
    }};

    for (std::size_t c_idx = 0; c_idx < candidates.size(); ++c_idx)
    {
        const auto& candidate = candidates[c_idx];
        const auto global_state = memory.read<std::uintptr_t>(lua_state + candidate.lua_state_global);
        if (global_state < 0x10000 || global_state >= 0x7ff000000000ULL)
            continue;

        if (is_fake_ptr(global_state))
        {
            report_fake("global_state", global_state, lua_state);
            continue;
        }

        const auto mainthread = memory.read<std::uintptr_t>(global_state + candidate.global_state_mainthread);
        if (mainthread < 0x10000 || mainthread >= 0x7ff000000000ULL)
            continue;

        if (memory.read<std::uint8_t>(mainthread + offsets::luau_vm::gc_tt) != kLuaTThread)
            continue;

        if (memory.read<std::uintptr_t>(mainthread + candidate.lua_state_global) != global_state)
            continue;

        vlog() << "[+] validate_lua_state PASS (c" << c_idx << "): lua_state=0x" << std::hex << lua_state
                  << " global=0x" << global_state << " mainthread=0x" << mainthread << std::dec << '\n';

        out_global_state = global_state;
        out_layout = candidate;
        return true;
    }

    return false;
}

std::vector<std::uintptr_t> luau_vm_t::find_global_states()
{
    rejected_fakes = 0;

    std::vector<std::uintptr_t> global_states;
    std::unordered_set<std::uintptr_t> heap_seen;

    // Primary path: heap scan for a global_State that owns a live GC.
    scan_heap_for_global_states(global_states, heap_seen);

    if (!job_route_enabled || !global_states.empty())
    {
        vlog() << "[diag] find_global_states collected=" << std::dec << global_states.size()
                  << " rejected_fakes=" << rejected_fakes
                  << " job_route=" << (job_route_enabled ? "on" : "off") << '\n';
        return global_states;
    }

    vlog() << "[diag] heap scan found nothing, job route enabled, falling back\n";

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

    std::unordered_set<std::uintptr_t> seen = std::move(heap_seen);
    std::unordered_set<std::uintptr_t> tried;
    for (std::size_t index = 0; index < count; ++index)
    {
        const auto job = memory.read<std::uintptr_t>(job_start + index * offsets::instance::children_stride);
        if (!job)
            continue;

        const auto job_name = memory.read_string(job + offsets::task_scheduler::job_name);
        if (job_name != "WaitingHybridScriptsJob")
            continue;

        // --- job struct recon ---
        const auto j18 = memory.read<std::uintptr_t>(job + 0x18);
        const auto j20 = memory.read<std::uintptr_t>(job + 0x20);
        const auto j148 = memory.read<std::uintptr_t>(job + 0x148);
        vlog() << "[job] WaitingHybridScriptsJob=0x" << std::hex << job
                  << " raw:+0x18=0x" << j18 << " +0x20=0x" << j20
                  << " +0x148=0x" << j148 << std::dec << '\n';

        const auto is_low = [](std::uintptr_t value) { return value < 0x1000000000ULL; };
        if (j18 && is_low(j18))
            vlog() << "[job] +0x18=0x" << std::hex << j18 << std::dec
                      << " is tagged/low (< 0x1000000000), not a heap pointer: 74q4 hop cannot traverse it\n";
        if (j20 && is_low(j20))
            vlog() << "[job] +0x20=0x" << std::hex << j20 << std::dec
                      << " is tagged/low (< 0x1000000000), not a heap pointer\n";

        std::size_t heap_fields = 0;
        std::unordered_set<std::uintptr_t> scanned_contexts;
        const std::array<std::pair<const char*, std::uintptr_t>, 3> hops{{
            {"+0x20", 0x20},
            {"+0x148", 0x148},
            {"+0x28", 0x28},
        }};

        for (std::uintptr_t off = 0x0; off <= 0x400; off += sizeof(std::uintptr_t))
        {
            const auto value = memory.read<std::uintptr_t>(job + off);
            if (value < 0x10000 || value >= 0x7ff000000000ULL)
                continue;

            ++heap_fields;
            const auto tt = memory.read<std::uint8_t>(value + offsets::luau_vm::gc_tt);
            vlog() << "[job] +0x" << std::hex << off << "=0x" << value << std::dec
                      << " tt=" << static_cast<int>(tt);
            if (tt == kLuaTThread)
                vlog() << " THREAD";
            vlog() << '\n';

            for (const auto& hop : hops)
            {
                const auto target = memory.read<std::uintptr_t>(value + hop.second);
                if (target < 0x10000 || target >= 0x7ff000000000ULL)
                    continue;
                if (memory.read<std::uint8_t>(target + offsets::luau_vm::gc_tt) != kLuaTThread)
                    continue;

                vlog() << "[job] THREAD via +0x" << std::hex << off << "=0x" << value
                          << " -> " << hop.first << " -> 0x" << target << std::dec << '\n';
            }

            // shared_ptr control block -> Shared -> ScriptContext -> lua_State
            const auto sp_a = memory.read<std::uintptr_t>(value + 0x18);
            const auto sp_b = memory.read<std::uintptr_t>(value + 0x20);
            const bool pair_heap = sp_a >= 0x10000 && sp_a < 0x7ff000000000ULL &&
                                   sp_b >= 0x10000 && sp_b < 0x7ff000000000ULL;
            if (!pair_heap)
                continue;

            vlog() << "[shared] job+0x" << std::hex << off << "=0x" << value
                      << " pair(0x" << sp_a << ",0x" << sp_b << ")" << std::dec << '\n';

            const std::array<std::uintptr_t, 2> blocks{sp_a, sp_b};
            for (const auto block : blocks)
            {
                const auto shared = memory.read<std::uintptr_t>(block + 0x10);
                if (shared < 0x10000 || shared >= 0x7ff000000000ULL)
                    continue;

                const auto script_context = memory.read<std::uintptr_t>(shared + 0x28);
                vlog() << "[shared] cb=0x" << std::hex << block
                          << " -> shared=0x" << shared
                          << " -> script_context=0x" << script_context << std::dec << '\n';

                if (script_context < 0x10000)
                    continue;

                // ScriptContext is a module-range singleton, so the old
                // `>= 0x7ff000000000` gate was rejecting the one address the
                // shared_ptr route actually produced.
                if (!scanned_contexts.insert(script_context).second)
                    continue;

                const auto sc_threads = scan_script_context(script_context);
                for (const auto& hit : sc_threads)
                {
                    std::uintptr_t global_state = 0;
                    vm_layout_t layout{};
                    if (!tried.insert(hit.second).second)
                        continue;
                    if (!validate_lua_state(hit.second, global_state, layout))
                        continue;
                    if (!seen.insert(global_state).second)
                        continue;

                    vlog() << "[+] gs[" << global_states.size() << "] script_context+0x"
                              << std::hex << hit.first << " lua_State=0x" << hit.second
                              << " global=0x" << global_state
                              << " layout={+0x" << layout.lua_state_global << ",+0x" << layout.global_state_mainthread << "}"
                              << std::dec << '\n';
                    cached_layout = layout;
                    global_states.push_back(global_state);
                }
            }
        }

        vlog() << "[job] heap fields in 0x0..0x400: " << std::dec << heap_fields << '\n';

        // Confirmed direct path: job+0x18 -> ptr+0x20 -> +0x148.
        // No longer terminal: the wide scan still runs so every validated
        // lua_State reachable from the job is collected, not just the first.
        const auto p1 = memory.read<std::uintptr_t>(job + 0x18);
        if (p1 >= 0x10000 && p1 < 0x7ff000000000ULL)
        {
            const auto p2 = memory.read<std::uintptr_t>(p1 + 0x20);
            if (p2 >= 0x10000 && p2 < 0x7ff000000000ULL)
            {
                const auto candidate = memory.read<std::uintptr_t>(p2 + 0x148);
                std::uintptr_t global_state = 0;
                vm_layout_t layout{};
                tried.insert(candidate);
                if (validate_lua_state(candidate, global_state, layout) && seen.insert(global_state).second)
                {
                    vlog() << "[+] gs[" << global_states.size() << "] direct job+0x18 -> +0x20 -> +0x148"
                              << " lua_state=0x" << std::hex << candidate
                              << " global=0x" << global_state
                              << " layout={+0x" << layout.lua_state_global << ",+0x" << layout.global_state_mainthread << "}"
                              << std::dec << '\n';
                    cached_layout = layout;
                    global_states.push_back(global_state);
                }
                else
                {
                    vlog() << "[diag] direct candidate 0x" << std::hex << candidate
                              << " did not validate (or was a duplicate)" << std::dec << '\n';
                }
            }
        }

        // Fallback wide scan, always run now.
        for (std::uintptr_t off = 0x0; off <= 0x400; off += sizeof(std::uintptr_t))
        {
            const auto ptr = memory.read<std::uintptr_t>(job + off);
            if (ptr < 0x10000 || ptr >= 0x7ff000000000ULL)
                continue;

            if (!tried.insert(ptr).second)
                continue;

            std::uintptr_t global_state = 0;
            vm_layout_t layout{};
            if (validate_lua_state(ptr, global_state, layout) && seen.insert(global_state).second)
            {
                vlog() << "[+] gs[" << global_states.size() << "] job+0x" << std::hex << off
                          << " direct lua_state=0x" << ptr
                          << " global=0x" << global_state
                          << " layout={+0x" << layout.lua_state_global << ",+0x" << layout.global_state_mainthread << "}"
                          << std::dec << '\n';
                cached_layout = layout;
                global_states.push_back(global_state);
                continue;
            }

            for (std::uintptr_t sc_off = 0x0; sc_off <= 0x100; sc_off += 0x8)
            {
                const auto sc = memory.read<std::uintptr_t>(ptr + sc_off);
                if (sc < 0x10000 || sc >= 0x7ff000000000ULL)
                    continue;

                for (std::uintptr_t l_off = 0x0; l_off <= 0x300; l_off += sizeof(std::uintptr_t))
                {
                    const auto candidate = memory.read<std::uintptr_t>(sc + l_off);
                    if (candidate < 0x10000 || candidate >= 0x7ff000000000ULL)
                        continue;

                    if (!tried.insert(candidate).second)
                        continue;

                    if (validate_lua_state(candidate, global_state, layout) && seen.insert(global_state).second)
                    {
                        vlog() << "[+] gs[" << global_states.size() << "] job+0x" << std::hex << off
                                  << " -> +0x" << sc_off << " -> +0x" << l_off
                                  << " lua_state=0x" << candidate
                                  << " global=0x" << global_state
                                  << " layout={+0x" << layout.lua_state_global << ",+0x" << layout.global_state_mainthread << "}"
                                  << std::dec << '\n';
                        cached_layout = layout;
                        global_states.push_back(global_state);
                    }
                }
            }
        }
    }

    vlog() << "[diag] find_global_states collected=" << std::dec << global_states.size()
              << " rejected_fakes=" << rejected_fakes
              << " log_rejects=" << (log_rejects ? "on" : "off") << '\n';

    return global_states;
}

std::size_t luau_vm_t::scan_heap_for_global_states(std::vector<std::uintptr_t>& out,
                                                   std::unordered_set<std::uintptr_t>& seen)
{
    auto& memory = attachment.memory();
    const auto process = memory.get_process_handle();
    if (!process)
    {
        vlog() << "[scan] no process handle, heap scan skipped\n";
        return 0;
    }

    constexpr std::size_t chunk_size = 1u << 20;
    constexpr std::uintptr_t address_floor = 0x10000;
    constexpr std::uintptr_t address_ceiling = 0x7ff000000000ULL;
    constexpr std::uintptr_t byte_budget = 8ull * 1024 * 1024 * 1024;
    constexpr std::size_t region_floor = 0x10000;
    constexpr std::size_t region_log_cap = 50;
    constexpr std::size_t candidate_log_cap = 50;

    const auto is_heap = [](std::uintptr_t value)
    {
        return value >= 0x10000 && value < 0x7ff000000000ULL;
    };

    const auto is_fake = [](std::uintptr_t value)
    {
        return value != 0 && (value & 0xffffffffULL) < 0x10000;
    };

    std::vector<std::uint8_t> buffer(chunk_size);

    std::size_t regions = 0;
    std::size_t regions_logged = 0;
    std::size_t bytes_scanned = 0;
    std::size_t candidates = 0;
    std::size_t validated = 0;
    std::size_t candidate_logs = 0;

    MEMORY_BASIC_INFORMATION mbi{};
    std::uintptr_t address = address_floor;

    while (address < address_ceiling &&
           VirtualQueryEx(process, reinterpret_cast<LPCVOID>(address), &mbi, sizeof(mbi)) == sizeof(mbi))
    {
        const auto base = reinterpret_cast<std::uintptr_t>(mbi.BaseAddress);
        const auto region_size = static_cast<std::uintptr_t>(mbi.RegionSize);
        if (!region_size)
            break;

        const auto next = base + region_size;

        constexpr DWORD writable =
            PAGE_READWRITE | PAGE_EXECUTE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY;

        const bool wanted = mbi.State == MEM_COMMIT &&
                            mbi.Type == MEM_PRIVATE &&
                            (mbi.Protect & writable) != 0 &&
                            !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) &&
                            region_size >= region_floor &&
                            bytes_scanned < byte_budget;

        if (wanted)
        {
            ++regions;
            if (regions_logged < region_log_cap)
            {
                vlog() << "[heap] region base=0x" << std::hex << base
                          << " size=0x" << region_size << std::dec << '\n';
                ++regions_logged;
            }

            for (std::uintptr_t cursor = base; cursor < next && bytes_scanned < byte_budget; cursor += chunk_size)
            {
                const auto remaining = next - cursor;
                const auto want = static_cast<std::size_t>(remaining < chunk_size ? remaining : chunk_size);

                if (!memory.read_bytes(cursor, buffer.data(), want))
                    break;

                bytes_scanned += want;

                const auto qword = [&](std::size_t off, std::uintptr_t absolute) -> std::uintptr_t
                {
                    if (off + sizeof(std::uintptr_t) <= want)
                        return *reinterpret_cast<const std::uintptr_t*>(buffer.data() + off);
                    return memory.read<std::uintptr_t>(absolute);
                };

                for (std::size_t off = 0; off + sizeof(std::uintptr_t) <= want; off += sizeof(std::uintptr_t))
                {
                    const auto gs = cursor + off;

                    const auto mainthread = qword(
                        off + offsets::luau_vm::global_state_mainthread,
                        gs + offsets::luau_vm::global_state_mainthread);
                    if (!is_heap(mainthread) || is_fake(mainthread))
                        continue;

                    const auto strt_hash = qword(off + 0x50, gs + 0x50);
                    if (!is_heap(strt_hash) || is_fake(strt_hash))
                        continue;

                    const auto strt_nuse = qword(off + 0x68, gs + 0x68) & 0xffffffffULL;
                    if (strt_nuse == 0 || strt_nuse >= 0x100000)
                        continue;

                    if (memory.read<std::uint8_t>(mainthread + offsets::luau_vm::gc_tt) != kLuaTThread)
                        continue;

                    if (memory.read<std::uintptr_t>(mainthread + offsets::luau_vm::lua_state_global) != gs)
                        continue;

                    ++candidates;

                    const auto allgcopages = qword(
                        off + offsets::luau_vm::global_state_allgcopages,
                        gs + offsets::luau_vm::global_state_allgcopages);
                    const auto allpages = qword(
                        off + offsets::luau_vm::global_state_allpages,
                        gs + offsets::luau_vm::global_state_allpages);
                    const auto cb_userdata = qword(off + 0x640, gs + 0x640);

                    if (candidate_logs < candidate_log_cap)
                    {
                        vlog() << "[heap] candidate global=0x" << std::hex << gs
                                  << " mainthread=0x" << mainthread
                                  << " strt.hash=0x" << strt_hash
                                  << " allgcopages=0x" << allgcopages
                                  << " allpages=0x" << allpages << std::dec
                                  << " strt.nuse=" << strt_nuse << '\n';
                        ++candidate_logs;
                    }

                    std::uintptr_t global_state = 0;
                    vm_layout_t layout{};
                    if (!validate_lua_state(mainthread, global_state, layout))
                        continue;

                    ++validated;

                    if (global_state != gs || !seen.insert(global_state).second)
                        continue;

                    if (!is_heap(allgcopages) && !is_heap(allpages))
                    {
                        vlog() << "[heap] rejected 0x" << std::hex << gs << std::dec
                                  << ": both page lists are empty, not the GC-owning state\n";
                        continue;
                    }

                    vlog() << "[+] gs[" << out.size() << "] global=0x" << std::hex << gs
                              << " mainthread=0x" << mainthread
                              << " strt.hash=0x" << strt_hash
                              << " allgcopages(0x" << offsets::luau_vm::global_state_allgcopages << ")=0x" << allgcopages
                              << " allpages(0x" << offsets::luau_vm::global_state_allpages << ")=0x" << allpages
                              << " cb.userdata=0x" << cb_userdata << std::dec
                              << " strt.nuse=" << strt_nuse << '\n';

                    cached_layout = layout;
                    out.push_back(global_state);
                }
            }
        }

        if (next <= address)
            break;
        address = next;
    }

    vlog() << "[scan] regions=" << std::dec << regions
              << " bytes_scanned=" << bytes_scanned
              << " candidates=" << candidates
              << " validated=" << validated << '\n';
    if (regions > regions_logged)
        vlog() << "[scan] region log capped at " << regions_logged
                  << " of " << regions << '\n';

    return validated;
}

std::vector<std::pair<std::uintptr_t, std::uintptr_t>>
luau_vm_t::scan_script_context(std::uintptr_t script_context) const
{
    std::vector<std::pair<std::uintptr_t, std::uintptr_t>> threads;
    std::unordered_set<std::uintptr_t> found;
    auto& memory = attachment.memory();

    const auto is_heap = [](std::uintptr_t value)
    {
        return value >= 0x10000 && value < 0x7ff000000000ULL;
    };

    const auto is_thread = [&](std::uintptr_t value)
    {
        return value >= 0x10000 &&
               memory.read<std::uint8_t>(value + offsets::luau_vm::gc_tt) == kLuaTThread;
    };

    const auto record = [&](const char* tag, std::uintptr_t off, std::uintptr_t target)
    {
        if (!is_thread(target) || !found.insert(target).second)
            return;

        vlog() << "[sc] THREAD " << tag << " +0x" << std::hex << off
                  << " -> lua_State=0x" << target << std::dec << '\n';
        threads.emplace_back(off, target);
    };

    const auto sweep = [&](const char* tag, std::uintptr_t base, std::uintptr_t span)
    {
        if (!is_heap(base))
            return;

        for (std::uintptr_t off = 0x0; off <= span; off += sizeof(std::uintptr_t))
            record(tag, off, memory.read<std::uintptr_t>(base + off));
    };

    vlog() << "[sc] ScriptContext=0x" << std::hex << script_context << std::dec
              << " sweep 0x0..0x800\n";

    for (std::uintptr_t off = 0x0; off <= 0x800; off += sizeof(std::uintptr_t))
    {
        const auto value = memory.read<std::uintptr_t>(script_context + off);
        if (value < 0x10000)
            continue;

        const bool module_range = value >= 0x7ff000000000ULL;
        const auto tt = memory.read<std::uint8_t>(value + offsets::luau_vm::gc_tt);

        vlog() << "[sc] +0x" << std::hex << off << "=0x" << value << std::dec
                  << (module_range ? " module" : " heap")
                  << " tt=" << static_cast<int>(tt);
        if (tt == kLuaTThread)
            vlog() << " THREAD";
        vlog() << '\n';

        if (tt == kLuaTThread && found.insert(value).second)
            threads.emplace_back(off, value);

        // shared_ptr pair -> payload -> RobloxExtraSpace.shared / Shared.scriptContext
        const auto sp_a = memory.read<std::uintptr_t>(value + 0x18);
        const auto sp_b = memory.read<std::uintptr_t>(value + 0x20);
        if (is_heap(sp_a) && is_heap(sp_b))
        {
            vlog() << "[sc] pair at +0x" << std::hex << off
                      << " = (0x" << sp_a << ",0x" << sp_b << ")" << std::dec << '\n';

            for (const auto block : {sp_a, sp_b})
            {
                const auto payload = memory.read<std::uintptr_t>(block + 0x10);
                if (!is_heap(payload))
                    continue;

                const auto p18 = memory.read<std::uintptr_t>(payload + 0x18);
                const auto p28 = memory.read<std::uintptr_t>(payload + 0x28);

                vlog() << "[sc] cb=0x" << std::hex << block << " -> payload=0x" << payload
                          << " payload+0x18=0x" << p18 << " payload+0x28=0x" << p28
                          << std::dec << '\n';

                record("payload+0x18", off, p18);
                record("payload+0x28", off, p28);

                if (is_heap(p18))
                {
                    const auto inner = memory.read<std::uintptr_t>(p18 + 0x10);
                    if (is_heap(inner))
                    {
                        vlog() << "[sc] payload+0x18 -> shared=0x" << std::hex << inner
                                  << std::dec << '\n';
                        record("payload+0x18->+0x10+0x28", off,
                               memory.read<std::uintptr_t>(inner + 0x28));
                        sweep("payload+0x18->+0x10", inner, 0x400);
                    }
                }
            }
        }

        // RobloxExtraSpace: next/prev at 0x0/0x10, shared_ptr<Shared> at 0x18
        const auto n0 = memory.read<std::uintptr_t>(value + 0x0);
        const auto n10 = memory.read<std::uintptr_t>(value + 0x10);
        if (!is_heap(n0) || !is_heap(n10))
            continue;

        vlog() << "[sc] extra_space? +0x" << std::hex << off << "=0x" << value
                  << " next=0x" << n0 << " prev=0x" << n10 << std::dec << '\n';

        const auto sp_ptr = memory.read<std::uintptr_t>(value + 0x18);
        const auto sp_cb = memory.read<std::uintptr_t>(value + 0x20);

        vlog() << "[sc] extra_space.shared(0x" << std::hex << sp_ptr
                  << ",0x" << sp_cb << ")" << std::dec << '\n';

        const std::array<std::uintptr_t, 3> shared_candidates{
            sp_ptr,
            is_heap(sp_cb) ? memory.read<std::uintptr_t>(sp_cb + 0x10) : 0,
            is_heap(sp_ptr) ? memory.read<std::uintptr_t>(sp_ptr) : 0,
        };

        for (const auto shared : shared_candidates)
        {
            if (!is_heap(shared))
                continue;

            const auto sc = memory.read<std::uintptr_t>(shared + 0x28);
            vlog() << "[sc] shared=0x" << std::hex << shared
                      << " -> +0x28=0x" << sc << std::dec << '\n';
            record("shared+0x28", off, sc);
            sweep("shared+0x28", sc, 0x400);
        }
    }

    vlog() << "[sc] threads found: " << std::dec << threads.size() << '\n';
    return threads;
}

void luau_vm_t::dump_proto_debugname(const char* tag, std::uintptr_t proto, std::uintptr_t global_state) const
{
    if (!verbose)
        return;

    auto& memory = attachment.memory();

    const auto is_heap = [](std::uintptr_t value)
    {
        return value >= 0x10000 && value < 0x7ff000000000ULL;
    };

    const auto printable = [](const std::uint8_t* data, std::size_t len)
    {
        std::string out;
        out.reserve(len);
        for (std::size_t i = 0; i < len; ++i)
        {
            const auto ch = static_cast<char>(data[i]);
            out.push_back(ch >= 0x20 && ch < 0x7f ? ch : '.');
        }
        return out;
    };

    const auto hexbytes = [](const std::uint8_t* data, std::size_t len)
    {
        static const char digits[] = "0123456789abcdef";
        std::string out;
        out.reserve(len * 3);
        for (std::size_t i = 0; i < len; ++i)
        {
            if (i)
                out.push_back(' ');
            out.push_back(digits[data[i] >> 4]);
            out.push_back(digits[data[i] & 0xf]);
        }
        return out;
    };

    const auto encoded = memory.read<std::uintptr_t>(proto + offsets::luau_vm::proto_debugname);

    std::array<std::uint64_t, 4> key{};
    for (std::size_t i = 0; i < key.size(); ++i)
        key[i] = memory.read<std::uint64_t>(
            global_state + offsets::luau_vm::global_state_ptrenckey + i * sizeof(std::uint64_t));

    const auto active = memory.read<std::uint8_t>(global_state + offsets::luau_vm::global_state_ptrencactive);
    const auto inverted = ~encoded;

    vlog() << "[name] " << tag << " proto=0x" << std::hex << proto
              << " debugname=0x" << encoded
              << " inverted=0x" << inverted
              << " ptrencactive=" << std::dec << static_cast<int>(active)
              << " key=[";
    for (std::size_t i = 0; i < key.size(); ++i)
        vlog() << "0x" << std::hex << key[i] << (i + 1 < key.size() ? " " : "");
    vlog() << std::dec << "]\n";

    // PROTO_DEBUGNAME_ENC stores ~pointer while ptrencactive is set; the raw
    // field is then not dereferenceable, so the complement is the TString.
    auto tstring = active ? inverted : encoded;
    if (!is_heap(tstring))
        tstring = active ? encoded : inverted;

    if (!is_heap(tstring))
    {
        vlog() << "[name]   neither the field nor its complement is a heap pointer\n";
        return;
    }

    const auto hash = memory.read<std::uint32_t>(tstring + 0x10);
    const auto len = memory.read<std::uint32_t>(tstring + offsets::luau_vm::tstring_len);

    vlog() << "[name]   tstring=0x" << std::hex << tstring
              << " hash=0x" << hash << std::dec << " len=" << len << '\n';

    if (len == 0 || len > 64)
    {
        vlog() << "[name]   len implausible for a debug name, bytes not read\n";
        return;
    }

    std::array<std::uint8_t, 64> raw{};
    if (!memory.read_bytes(tstring + offsets::luau_vm::tstring_data, raw.data(), len))
    {
        vlog() << "[name]   tstring data unreadable at +0x"
                  << std::hex << offsets::luau_vm::tstring_data << std::dec << '\n';
        return;
    }

    vlog() << "[name]   decoded \"" << printable(raw.data(), len) << "\" hex="
              << hexbytes(raw.data(), len) << '\n';
}

void luau_vm_t::dump_proto_code(const char* tag, std::uintptr_t proto,
                                std::int32_t skip_before, std::int32_t max_lines) const
{
    if (!verbose)
        return;

    auto& memory = attachment.memory();

    const auto opname = [](int op) -> const char*
    {
        switch (op)
        {
        case LOP_LOADNIL: return "LOADNIL";
        case LOP_LOADB: return "LOADB";
        case LOP_LOADN: return "LOADN";
        case LOP_LOADK: return "LOADK";
        case LOP_MOVE: return "MOVE";
        case LOP_GETGLOBAL: return "GETGLOBAL";
        case LOP_GETUPVAL: return "GETUPVAL";
        case LOP_GETIMPORT: return "GETIMPORT";
        case LOP_GETTABLE: return "GETTABLE";
        case LOP_SETTABLE: return "SETTABLE";
        case LOP_GETTABLEKS: return "GETTABLEKS";
        case LOP_SETTABLEKS: return "SETTABLEKS";
        case LOP_GETTABLEN: return "GETTABLEN";
        case LOP_NEWTABLE: return "NEWTABLE";
        case LOP_NAMECALL: return "NAMECALL";
        case LOP_CALL: return "CALL";
        case LOP_RETURN: return "RETURN";
        case LOP_JUMP: return "JUMP";
        case LOP_JUMPIF: return "JUMPIF";
        case LOP_JUMPIFNOT: return "JUMPIFNOT";
        case LOP_ADD: return "ADD";
        case LOP_SUB: return "SUB";
        case LOP_MUL: return "MUL";
        case LOP_DIV: return "DIV";
        case LOP_ADDK: return "ADDK";
        case LOP_SUBK: return "SUBK";
        case LOP_MULK: return "MULK";
        case LOP_DIVK: return "DIVK";
        case LOP_MINUS: return "MINUS";
        case LOP_FASTCALL: return "FASTCALL";
        case LOP_FASTCALL1: return "FASTCALL1";
        case LOP_FASTCALL2: return "FASTCALL2";
        case LOP_FASTCALL2K: return "FASTCALL2K";
        default: return nullptr;
        }
    };

    const auto code = memory.read<std::uintptr_t>(proto + offsets::luau_vm::proto_code);
    const auto sizecode = memory.read<std::int32_t>(proto + offsets::luau_vm::proto_sizecode);
    const auto k = memory.read<std::uintptr_t>(proto + offsets::luau_vm::proto_k);
    const auto sizek = memory.read<std::int32_t>(proto + offsets::luau_vm::proto_sizek);

    if (code < 0x10000 || code >= 0x7ff000000000ULL || sizecode <= 0 || sizecode > 8192)
    {
        vlog() << "[code] " << tag << " proto=0x" << std::hex << proto << std::dec
                  << " unreadable code (code=0x" << std::hex << code << std::dec
                  << " sizecode=" << sizecode << ")\n";
        return;
    }

    constexpr std::int32_t word_cap = 1024;
    const auto words_n = sizecode < word_cap ? sizecode : word_cap;

    std::array<std::uint32_t, word_cap> words{};
    if (!memory.read_bytes(code, words.data(), static_cast<std::size_t>(words_n) * sizeof(std::uint32_t)))
    {
        vlog() << "[code] " << tag << " proto=0x" << std::hex << proto << std::dec
                  << " code bytes unreadable\n";
        return;
    }

    const auto kstring = [&](int index) -> std::string
    {
        if (index < 0 || index >= sizek || k < 0x10000)
            return {};

        const auto slot = k + static_cast<std::uintptr_t>(index) * offsets::luau_vm::tvalue_size;
        if (memory.read<std::int32_t>(slot + offsets::luau_vm::tvalue_tag) != kLuaTString)
            return {};

        const auto tstr = memory.read<std::uintptr_t>(slot);
        if (tstr < 0x10000)
            return {};

        const auto len = memory.read<std::uint32_t>(tstr + offsets::luau_vm::tstring_len);
        if (len == 0 || len > 64)
            return {};

        std::string text(len, '\0');
        if (!memory.read_bytes(tstr + offsets::luau_vm::tstring_data, text.data(), len))
            return {};

        return text;
    };

    vlog() << "[code] " << tag << " proto=0x" << std::hex << proto << std::dec
              << " sizecode=" << sizecode << " from=" << skip_before
              << " limit=" << max_lines << '\n';

    std::int32_t printed = 0;
    for (std::int32_t i = 0; i < words_n && printed < max_lines;)
    {
        const auto word = words[static_cast<std::size_t>(i)];
        const auto op = static_cast<int>(LUAU_INSN_OP(word));
        const auto width = Luau::getOpLength(static_cast<LuauOpcode>(op));

        if (i < skip_before)
        {
            i += width > 0 ? width : 1;
            continue;
        }

        ++printed;
        const auto a = static_cast<int>(LUAU_INSN_A(word));
        const auto c = static_cast<int>((word >> 24) & 0xff);
        const auto d = static_cast<std::int32_t>(word) >> 16;

        const auto* name = opname(op);
        vlog() << "[code]   " << i << " op=" << op << ' ' << (name ? name : "?")
                  << " A=" << a << " C=" << c << " D=" << d;

        if (op == LOP_GETTABLEKS || op == LOP_SETTABLEKS || op == LOP_NAMECALL)
        {
            const auto key = kstring(c);
            vlog() << " key=" << (key.empty() ? std::string("<k?") + std::to_string(c) + ">"
                                                 : std::string("\"") + key + "\"");
        }
        else if (op == LOP_GETIMPORT || op == LOP_LOADK)
        {
            const auto key = kstring(d);
            vlog() << " k[" << d << "]=" << (key.empty() ? "<non-string>" : "\"" + key + "\"");
        }
        else if (op == LOP_GETGLOBAL && i + 1 < words_n)
        {
            const auto aux = words[static_cast<std::size_t>(i) + 1];
            const auto key = kstring(static_cast<int>(aux & 0xffffff));
            vlog() << " aux=k[" << (aux & 0xffffff) << "]="
                      << (key.empty() ? "<non-string>" : "\"" + key + "\"");
        }

        vlog() << '\n';
        i += width > 0 ? width : 1;
    }
}

std::string luau_vm_t::read_proto_debugname(std::uintptr_t proto, std::uintptr_t global_state) const
{
    auto& memory = attachment.memory();

    const auto is_heap = [](std::uintptr_t value)
    {
        return value >= 0x10000 && value < 0x7ff000000000ULL;
    };

    const auto encoded = memory.read<std::uintptr_t>(proto + offsets::luau_vm::proto_debugname);
    const auto active = memory.read<std::uint8_t>(global_state + offsets::luau_vm::global_state_ptrencactive);

    auto tstring = active ? ~encoded : encoded;
    if (!is_heap(tstring))
        tstring = active ? encoded : ~encoded;
    if (!is_heap(tstring))
        return {};

    const auto len = memory.read<std::uint32_t>(tstring + offsets::luau_vm::tstring_len);
    if (len == 0 || len > 128)
        return {};

    std::string name(len, '\0');
    if (!memory.read_bytes(tstring + offsets::luau_vm::tstring_data, name.data(), len))
        return {};

    return name;
}

std::string luau_vm_t::read_proto_source(std::uintptr_t proto) const
{
    auto& memory = attachment.memory();

    const auto is_heap = [](std::uintptr_t value)
    {
        return value >= 0x10000 && value < 0x7ff000000000ULL;
    };

    const auto raw = memory.read<std::uintptr_t>(proto + offsets::luau_vm::proto_source);

    // PROTO_SOURCE_ENC: the slot is either the TString* or its bitwise inverse
    // depending on global_State.ptrencactive. Try both, take the one that
    // reads back as a plausible TString.
    for (const auto candidate : { raw, static_cast<std::uintptr_t>(~raw) })
    {
        if (!is_heap(candidate))
            continue;

        const auto len = memory.read<std::uint32_t>(candidate + offsets::luau_vm::tstring_len);
        if (len == 0 || len > 512)
            continue;

        std::string text(len, '\0');
        if (!memory.read_bytes(candidate + offsets::luau_vm::tstring_data, text.data(), len))
            continue;

        for (char& ch : text)
            if (ch < 0x20 || ch > 0x7e)
                ch = '.';

        return text;
    }

    return {};
}

std::size_t luau_vm_t::dump_proto_constants(const char* tag, std::uintptr_t closure, std::uintptr_t proto) const
{
    if (!verbose)
        return 0;

    auto& memory = attachment.memory();

    const auto is_heap = [](std::uintptr_t value)
    {
        return value >= 0x10000 && value < 0x7ff000000000ULL;
    };

    const auto closure_isc = memory.read<std::uint8_t>(closure + offsets::luau_vm::closure_isc);
    const auto closure_nups = memory.read<std::uint8_t>(closure + offsets::luau_vm::closure_nupvalues);

    // Proto flags are dumped raw at 0x3..0x7: the field order in the shipped
    // build is not the vendored one, and this print is what pins it.
    const auto b3 = memory.read<std::uint8_t>(proto + 0x3);
    const auto b4 = memory.read<std::uint8_t>(proto + 0x4);
    const auto b5 = memory.read<std::uint8_t>(proto + 0x5);
    const auto b6 = memory.read<std::uint8_t>(proto + 0x6);
    const auto b7 = memory.read<std::uint8_t>(proto + 0x7);

    const auto p_k = memory.read<std::uintptr_t>(proto + offsets::luau_vm::proto_k);
    const auto p_code = memory.read<std::uintptr_t>(proto + offsets::luau_vm::proto_code);
    const auto p_codeentry = memory.read<std::uintptr_t>(proto + offsets::luau_vm::proto_codeentry);
    const auto p_sizek = memory.read<std::int32_t>(proto + offsets::luau_vm::proto_sizek);
    const auto p_sizecode = memory.read<std::int32_t>(proto + offsets::luau_vm::proto_sizecode);

    vlog() << "[proto] " << tag
              << " closure=0x" << std::hex << closure << std::dec
              << " isc=" << static_cast<int>(closure_isc)
              << " cnups=" << static_cast<int>(closure_nups)
              << " proto=0x" << std::hex << proto << std::dec
              << " bytes[3..7]=" << static_cast<int>(b3) << ',' << static_cast<int>(b4)
              << ',' << static_cast<int>(b5) << ',' << static_cast<int>(b6)
              << ',' << static_cast<int>(b7)
              << " k=0x" << std::hex << p_k
              << " code=0x" << p_code
              << " codeentry=0x" << p_codeentry << std::dec
              << " sizek=" << p_sizek
              << " sizecode=" << p_sizecode << '\n';

    vlog() << "[proto]   upvals:";
    for (std::uintptr_t i = 0; i < 4 && i < closure_nups; ++i)
    {
        const auto slot = closure + offsets::luau_vm::closure_l_uprefs + i * offsets::luau_vm::tvalue_size;
        const auto tag_val = memory.read<std::int32_t>(slot + offsets::luau_vm::tvalue_tag);
        const auto raw = memory.read<std::uintptr_t>(slot);
        vlog() << " [" << i << "] tag=" << tag_val << " raw=0x" << std::hex << raw << std::dec;
    }
    vlog() << '\n';

    if (!is_heap(p_k) || p_sizek <= 0 || p_sizek > 4096)
    {
        vlog() << "[proto]   k pool unusable: k=" << (is_heap(p_k) ? "heap" : "not-heap")
                  << " sizek=" << p_sizek << " (proto_k=+0x" << std::hex
                  << offsets::luau_vm::proto_k << " proto_sizek=+0x"
                  << offsets::luau_vm::proto_sizek << std::dec << ")\n";
        return 0;
    }

    std::size_t strings_read = 0;
    const auto slots = p_sizek < 8 ? p_sizek : 8;

    for (std::int32_t i = 0; i < slots; ++i)
    {
        const auto slot = p_k + static_cast<std::uintptr_t>(i) * offsets::luau_vm::tvalue_size;
        const auto tag_val = memory.read<std::int32_t>(slot + offsets::luau_vm::tvalue_tag);
        const auto raw = memory.read<std::uintptr_t>(slot);

        vlog() << "[proto]   k[" << i << "] tag=" << tag_val
                  << " raw=0x" << std::hex << raw << std::dec;

        if (tag_val != kLuaTString)
        {
            vlog() << '\n';
            continue;
        }

        if (!is_heap(raw))
        {
            vlog() << " (string pointer not heap)\n";
            continue;
        }

        const auto len = memory.read<std::uint32_t>(raw + offsets::luau_vm::tstring_len);
        vlog() << " len=" << len;

        if (len == 0 || len > 128)
        {
            vlog() << " (len implausible)\n";
            continue;
        }

        std::string text(len, '\0');
        if (!memory.read_bytes(raw + offsets::luau_vm::tstring_data, text.data(), len))
        {
            vlog() << " (unreadable)\n";
            continue;
        }

        for (char& ch : text)
            if (ch < 0x20 || ch > 0x7e)
                ch = '.';

        vlog() << " \"" << text << "\"\n";
        ++strings_read;
    }

    return strings_read;
}

bool luau_vm_t::is_getsprd_proto(std::uintptr_t proto_addr, std::uintptr_t closure, std::int32_t up0_tt) const
{
    if (proto_addr < 0x10000 || closure < 0x10000)
        return false;

    auto& memory = attachment.memory();

    const auto is_heap = [](std::uintptr_t value)
    {
        return value >= 0x10000 && value < 0x7ff000000000ULL;
    };

    // Structural gate. getSPRD is a Luau closure (isc=0), nups=13, upvalue 0
    // is the gun-config userdata (tt=8), and the body is a real function.
    // No string discriminator: "Velocity" was never in its k pool, so any
    // k-based filter rejects the target. Shape and source separate it.
    const auto isc = memory.read<std::uint8_t>(closure + offsets::luau_vm::closure_isc);
    const auto closure_nups = memory.read<std::uint8_t>(closure + offsets::luau_vm::closure_nupvalues);
    const auto nups = memory.read<std::uint8_t>(proto_addr + offsets::luau_vm::proto_nups);

    if (up0_tt != kLuaTUserdata || isc != 0 || nups != kGetSprdNups)
        return false;

    const auto k_ptr = memory.read<std::uintptr_t>(proto_addr + offsets::luau_vm::proto_k);
    const auto code_ptr = memory.read<std::uintptr_t>(proto_addr + offsets::luau_vm::proto_code);
    const auto sizek = memory.read<std::int32_t>(proto_addr + offsets::luau_vm::proto_sizek);
    const auto sizecode = memory.read<std::int32_t>(proto_addr + offsets::luau_vm::proto_sizecode);
    if (!is_heap(k_ptr) || !is_heap(code_ptr) || sizek <= 0 || sizek > 4096)
        return false;

    constexpr std::int32_t min_words = 40;
    constexpr std::int32_t max_words = 800;
    if (sizecode < min_words || sizecode > max_words)
        return false;

    const auto up0 = memory.read<std::uintptr_t>(closure + offsets::luau_vm::closure_l_uprefs);
    if (!is_heap(up0))
        return false;

    const auto utag = memory.read<std::uint8_t>(up0 + offsets::luau_vm::udata_tag);
    const auto ulen = memory.read<std::int32_t>(up0 + offsets::luau_vm::udata_len);
    const auto source_raw = memory.read<std::uintptr_t>(proto_addr + offsets::luau_vm::proto_source);
    const auto source_text = read_proto_source(proto_addr);
    const bool source_match = source_text.find("Berreta.Gun") != std::string::npos;

    ++struct_probed;
    ++struct_hits;

    constexpr std::size_t filter_line_cap = 48;
    constexpr std::size_t dump_cap = 8;

    if (struct_hits <= filter_line_cap)
    {
        std::cout << "[filter] struct proto=0x" << std::hex << proto_addr
                  << " code=0x" << code_ptr
                  << " closure=0x" << closure
                  << " isc=" << static_cast<int>(isc)
                  << " nups=" << static_cast<int>(nups)
                  << " closure_nups=" << static_cast<int>(closure_nups)
                  << " up0=0x" << up0
                  << " up0_tt=" << up0_tt
                  << " utag=" << static_cast<int>(utag)
                  << " ulen=" << ulen
                  << " sizek=" << sizek
                  << " sizecode=" << sizecode
                  << " source_raw=0x" << source_raw << std::dec << '\n';

        std::cout << "[filter]   source raw=0x" << std::hex << source_raw
                  << " neg=0x" << (~source_raw) << std::dec
                  << " decoded=\"" << (source_text.empty() ? "<none>" : source_text) << "\""
                  << " match=" << (source_match ? "Berreta.Gun" : "-")
                  << '\n';
    }
    else if (struct_hits == filter_line_cap + 1)
    {
        vlog() << "[filter] further structural hits logged silently\n";
    }

    if (struct_hits <= dump_cap)
    {
        const auto tail_from = sizecode > 40 ? sizecode - 40 : 0;
        dump_proto_code("gsprd-head", proto_addr, 0, 40);
        dump_proto_code("gsprd-tail", proto_addr, tail_from, 40);
        dump_proto_constants("gsprd", closure, proto_addr);
    }

    return true;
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
    vlog() << "[scan] entered, global_states=" << global_states.size()
              << " cached_layout.valid=" << (cached_layout.valid ? "true" : "false")
              << " global=0x" << std::hex << cached_layout.lua_state_global
              << " mt=0x" << cached_layout.global_state_mainthread << std::dec << '\n';

    if (global_states.empty() || !cached_layout.valid)
        return 0;

    if (cached_layout.lua_state_global != offsets::luau_vm::lua_state_global)
    {
        vlog() << "[scan] bailing: cached_layout.lua_state_global mismatch\n";
        return 0;
    }

    constexpr std::int32_t min_closure_up0_size = static_cast<std::int32_t>(
        offsets::luau_vm::closure_l_uprefs + offsets::luau_vm::tvalue_tag + sizeof(std::int32_t)
    );

    std::size_t pages_walked = 0;
    std::size_t blocks_checked = 0;
    struct_probed = 0;
    struct_hits = 0;
    std::size_t fn_blocks = 0;
    std::size_t fn_isc0 = 0;
    std::size_t fn_isc1 = 0;
    std::size_t fn_nups13 = 0;
    std::size_t fn_up0_ud = 0;
    std::size_t fn_const_hit = 0;
    std::size_t nups13_seen = 0;
    std::size_t up0ud_seen = 0;
    std::size_t nups13_dumps = 0;
    std::size_t up0ud_dumps = 0;
    std::size_t dump_strings = 0;
    constexpr std::size_t proto_dump_cap = 20;
    std::size_t debugname_dumps = 0;
    std::size_t code_dumps = 0;
    std::unordered_set<std::uintptr_t> dumped_protos;
    std::map<int, std::size_t> nups_hist;
    std::map<int, std::size_t> up0_hist;
    std::unordered_set<std::uintptr_t> probed_protos;
    std::vector<std::uintptr_t> shape_candidates;
    std::vector<std::uint8_t> page_buf;

    // Opcode census over a proto body. Instruction widths come from
    // Luau::getOpLength so AUX words are never decoded as opcodes.
    const auto proto_shape = [&](std::uintptr_t proto, std::int32_t& muls, std::int32_t& adds,
                                 std::int32_t& subs, std::int32_t& divs, std::int32_t& calls,
                                 std::int32_t& rets) -> std::int32_t
    {
        constexpr std::int32_t word_cap = 512;

        const auto code = memory.read<std::uintptr_t>(proto + offsets::luau_vm::proto_code);
        const auto sizecode = memory.read<std::int32_t>(proto + offsets::luau_vm::proto_sizecode);
        if (code < 0x10000 || code >= 0x7ff000000000ULL || sizecode <= 0 || sizecode > 8192)
            return 0;

        const auto words_n = sizecode < word_cap ? sizecode : word_cap;

        std::array<std::uint32_t, word_cap> words{};
        if (!memory.read_bytes(code, words.data(), static_cast<std::size_t>(words_n) * sizeof(std::uint32_t)))
            return 0;

        for (std::int32_t i = 0; i < words_n;)
        {
            switch (static_cast<int>(LUAU_INSN_OP(words[static_cast<std::size_t>(i)])))
            {
            case LOP_MUL:
            case LOP_MULK: ++muls; break;
            case LOP_ADD:
            case LOP_ADDK: ++adds; break;
            case LOP_SUB:
            case LOP_SUBK: ++subs; break;
            case LOP_DIV:
            case LOP_DIVK: ++divs; break;
            case LOP_CALL: ++calls; break;
            case LOP_RETURN: ++rets; break;
            default: break;
            }

            i += Luau::getOpLength(static_cast<LuauOpcode>(LUAU_INSN_OP(words[static_cast<std::size_t>(i)])));
        }

        return words_n;
    };

    for (std::size_t gs_index = 0; gs_index < global_states.size(); ++gs_index)
    {
        const auto global_state = global_states[gs_index];

        const auto strt_hash = memory.read<std::uintptr_t>(global_state + 0x50);
        const auto strt_nuse = memory.read<std::int32_t>(global_state + 0x68);
        const auto cb_userdata = memory.read<std::uintptr_t>(global_state + 0x640);
        const auto cb_onallocate = memory.read<std::uintptr_t>(global_state + 0x648);
        const auto mainthread = memory.read<std::uintptr_t>(global_state + offsets::luau_vm::global_state_mainthread);
        const auto gs_allpages = memory.read<std::uintptr_t>(global_state + offsets::luau_vm::global_state_allpages);
        const auto gs_allgcopages = memory.read<std::uintptr_t>(global_state + offsets::luau_vm::global_state_allgcopages);
        const auto gs_sweepgcopage = memory.read<std::uintptr_t>(global_state + offsets::luau_vm::global_state_sweepgcopage);

        vlog() << "[gs] [" << gs_index << "] global=0x" << std::hex << global_state
                  << " +0x000=0x" << memory.read<std::uintptr_t>(global_state + 0x0)
                  << " +0x008=0x" << memory.read<std::uintptr_t>(global_state + 0x8)
                  << " +0x010=0x" << memory.read<std::uintptr_t>(global_state + 0x10)
                  << " +0x018=0x" << memory.read<std::uintptr_t>(global_state + 0x18) << std::dec << '\n';
        vlog() << "[gs] [" << gs_index << "] strt.hash=0x" << std::hex << strt_hash
                  << " cb.userdata=0x" << cb_userdata
                  << " cb.onallocate=0x" << cb_onallocate
                  << " mainthread=0x" << mainthread << std::dec
                  << " strt.nuse=" << strt_nuse << '\n';
        vlog() << "[gs] [" << gs_index << "] allpages=+0x" << std::hex
                  << offsets::luau_vm::global_state_allpages << "=0x" << gs_allpages
                  << " allgcopages=+0x" << offsets::luau_vm::global_state_allgcopages << "=0x" << gs_allgcopages
                  << " sweepgcopage=+0x" << offsets::luau_vm::global_state_sweepgcopage << "=0x" << gs_sweepgcopage
                  << std::dec << '\n';
        vlog() << "[gs] [" << gs_index << "] verdict: strt=" << (strt_hash ? "live" : "zero")
                  << " cb=" << ((cb_userdata || cb_onallocate) ? "live" : "zero")
                  << " gc_list=" << ((gs_allpages || gs_allgcopages) ? "live" : "zero") << '\n';

        struct page_head_t
        {
            std::uintptr_t address;
            std::uintptr_t field;
            const char* label;
        };

        const auto page_shaped = [&](std::uintptr_t candidate) -> bool
        {
            if (candidate < 0x10000 || candidate >= 0x7ff000000000ULL)
                return false;

            const auto ps = memory.read<std::int32_t>(candidate + offsets::luau_vm::page_size);
            const auto bs = memory.read<std::int32_t>(candidate + offsets::luau_vm::page_block_size);
            const auto bb = memory.read<std::int32_t>(candidate + offsets::luau_vm::page_busy_blocks);
            return ps >= 0x40 && ps <= 0x100000 && bs >= 0x10 && bs <= ps && bb >= 0 && bb <= ps / bs;
        };

        std::vector<page_head_t> heads{
            {gs_allgcopages, offsets::luau_vm::global_state_allgcopages, "allgcopages"},
            {gs_allpages, offsets::luau_vm::global_state_allpages, "allpages"},
            {gs_sweepgcopage, offsets::luau_vm::global_state_sweepgcopage, "sweepgcopage"},
        };

        std::size_t shape_scan_hits = 0;
        std::size_t shape_scan_near = 0;

        for (std::uintptr_t gso = 0x40; gso <= 0x600; gso += sizeof(std::uintptr_t))
        {
            const auto value = memory.read<std::uintptr_t>(global_state + gso);
            if (value < 0x10000 || value >= 0x7ff000000000ULL)
                continue;

            if (page_shaped(value))
            {
                ++shape_scan_hits;

                bool known = false;
                for (const auto& head : heads)
                    known = known || head.address == value;

                if (!known)
                    heads.push_back({value, gso, "shape-scan"});
                continue;
            }

            // Partial shape: a heap pointer carrying a plausible pageSize is
            // either a page under a different block layout or a stale head.
            const auto ps = memory.read<std::int32_t>(value + offsets::luau_vm::page_size);
            const auto bs = memory.read<std::int32_t>(value + offsets::luau_vm::page_block_size);
            const auto bb = memory.read<std::int32_t>(value + offsets::luau_vm::page_busy_blocks);
            if (ps < 0x40 || ps > 0x100000)
                continue;

            ++shape_scan_near;
            if (shape_scan_near <= 8)
            {
                vlog() << "[gs] [" << gs_index << "] near-miss +0x" << std::hex << gso
                          << "=0x" << value << std::dec
                          << " size=" << ps << " block_size=" << bs << " busy=" << bb << '\n';
            }
        }

        const auto report_head = [&](const char* label, std::uintptr_t field)
        {
            const auto value = memory.read<std::uintptr_t>(global_state + field);
            vlog() << "[gs] [" << gs_index << "] head " << label << " +0x" << std::hex << field
                      << "=0x" << value << std::dec
                      << " shaped=" << (page_shaped(value) ? "yes" : "no");

            if (value >= 0x10000 && value < 0x7ff000000000ULL)
            {
                vlog() << " size=" << memory.read<std::int32_t>(value + offsets::luau_vm::page_size)
                          << " block_size=" << memory.read<std::int32_t>(value + offsets::luau_vm::page_block_size)
                          << " busy=" << memory.read<std::int32_t>(value + offsets::luau_vm::page_busy_blocks);
            }

            vlog() << '\n';
        };

        report_head("sweepgcopage", offsets::luau_vm::global_state_sweepgcopage);
        report_head("allpages", offsets::luau_vm::global_state_allpages);
        report_head("allgcopages", offsets::luau_vm::global_state_allgcopages);

        vlog() << "[scan] global_state=0x" << std::hex << global_state << std::dec
                  << " page_heads=" << heads.size()
                  << " shape_scan_hits=" << shape_scan_hits
                  << " shape_scan_near=" << shape_scan_near << '\n';

        std::unordered_set<std::uintptr_t> visited_pages;
        std::size_t pages_this_state = 0;
        bool first_page_logged = false;

        const std::array<std::pair<std::uintptr_t, const char*>, 4> links{{
            {offsets::luau_vm::page_next, "listnext+0x18"},
            {0x8, "next+0x8"},
            {0x10, "listprev+0x10"},
            {0x0, "prev+0x0"},
        }};

        for (const auto& head : heads)
        {
            if (!page_shaped(head.address))
            {
                vlog() << "[scan] head " << head.label << " +0x" << std::hex << head.field
                          << "=0x" << head.address << std::dec << " not page-shaped, skipped\n";
                continue;
            }

            for (const auto& link : links)
            {
                auto page = head.address;
                std::size_t hops = 0;

                while (page_shaped(page) && hops < 4096)
                {
                    ++hops;
                    if (!visited_pages.insert(page).second)
                        break;

                    ++pages_walked;

                    const auto page_size = memory.read<std::int32_t>(page + offsets::luau_vm::page_size);
                    const auto block_size = memory.read<std::int32_t>(page + offsets::luau_vm::page_block_size);
                    const auto busy_blocks = memory.read<std::int32_t>(page + offsets::luau_vm::page_busy_blocks);

                    if (!first_page_logged)
                    {
                        vlog() << "[scan] head page 0x" << std::hex << page
                                  << " +0x0=0x" << memory.read<std::uintptr_t>(page + 0x0)
                                  << " +0x8=0x" << memory.read<std::uintptr_t>(page + 0x8)
                                  << " +0x10=0x" << memory.read<std::uintptr_t>(page + 0x10)
                                  << " +0x18=0x" << memory.read<std::uintptr_t>(page + 0x18)
                                  << std::dec << '\n';
                        first_page_logged = true;
                    }

                    if (pages_this_state < 20)
                    {
                        vlog() << "[scan] page[" << pages_this_state << "] src=" << head.label
                                  << " via=" << link.second
                                  << " addr=0x" << std::hex << page << std::dec
                                  << " size=" << page_size << " block_size=" << block_size
                                  << " busy=" << busy_blocks << '\n';
                    }
                    ++pages_this_state;

                    if (busy_blocks <= 0 || block_size < min_closure_up0_size ||
                        block_size > page_size || page_size > 0x10000)
                    {
                        page = memory.read<std::uintptr_t>(page + link.first);
                        continue;
                    }

                    page_buf.resize(static_cast<std::size_t>(page_size));
                    if (memory.read_bytes(page, page_buf.data(), page_buf.size()))
                    {
                        for (std::int32_t off = static_cast<std::int32_t>(offsets::luau_vm::page_data);
                             off + block_size <= page_size;
                             off += block_size)
                        {
                            ++blocks_checked;
                            const auto* block = page_buf.data() + off;
                            if (block[offsets::luau_vm::gc_tt] != kLuaTFunction)
                                continue;

                            ++fn_blocks;

                            const auto isc = block[offsets::luau_vm::closure_isc];
                            const auto nups = block[offsets::luau_vm::closure_nupvalues];

                            if (isc != 0)
                            {
                                ++fn_isc1;
                                continue;
                            }

                            ++fn_isc0;
                            ++nups_hist[static_cast<int>(nups)];
                            if (nups == kGetSprdNups)
                                ++fn_nups13;

                            std::int32_t up0_tt = -1;
                            if (nups > 0)
                            {
                                up0_tt = *reinterpret_cast<const std::int32_t*>(
                                    block + offsets::luau_vm::closure_l_uprefs + offsets::luau_vm::tvalue_tag
                                );
                                ++up0_hist[up0_tt];
                                if (up0_tt == kLuaTUserdata)
                                    ++fn_up0_ud;
                            }

                            const auto proto = *reinterpret_cast<const std::uintptr_t*>(
                                block + offsets::luau_vm::closure_l_p
                            );
                            if (proto < 0x10000 || proto >= 0x7ff000000000ULL)
                                continue;

                            const auto closure = page + static_cast<std::uintptr_t>(off);
                            const bool first_dump_of_proto = dumped_protos.insert(proto).second;

                            if (first_dump_of_proto && debugname_dumps < proto_dump_cap)
                            {
                                ++debugname_dumps;
                                dump_proto_debugname("isc0", proto, global_state);
                            }

                            if (nups == kGetSprdNups)
                            {
                                ++nups13_seen;
                                if (first_dump_of_proto && nups13_dumps < proto_dump_cap)
                                {
                                    ++nups13_dumps;
                                    dump_strings += dump_proto_constants("nups13", closure, proto);
                                }
                            }

                            if (up0_tt == kLuaTUserdata)
                            {
                                ++up0ud_seen;
                                if (first_dump_of_proto && up0ud_dumps < proto_dump_cap)
                                {
                                    ++up0ud_dumps;
                                    dump_strings += dump_proto_constants("up0_ud", closure, proto);
                                }
                            }

                            if (!probed_protos.insert(proto).second)
                                continue;
                            if (!is_getsprd_proto(proto, closure, up0_tt))
                                continue;

                            ++fn_const_hit;

                            std::int32_t muls = 0, adds = 0, subs = 0, divs = 0, calls = 0, rets = 0;
                            const auto words = proto_shape(proto, muls, adds, subs, divs, calls, rets);

                            if (fn_const_hit <= 64)
                            {
                                const auto src = read_proto_source(proto);
                                vlog() << "[shape] proto=0x" << std::hex << proto << std::dec
                                          << " words=" << words
                                          << " mul=" << muls << " add=" << adds << " sub=" << subs
                                          << " div=" << divs << " call=" << calls
                                          << " ret=" << rets
                                          << " nups=" << static_cast<int>(nups)
                                          << " src=\"" << (src.empty() ? "<none>" : src) << "\"\n";
                            }

                            if (code_dumps < proto_dump_cap)
                            {
                                ++code_dumps;
                                dump_proto_code("struct", proto);
                            }

                            if (muls + adds + subs + divs < 2 || rets == 0)
                                continue;

                            const auto cand_src = read_proto_source(proto);
                            std::cout << "[shape]   arithmetic candidate proto=0x"
                                      << std::hex << proto << std::dec
                                      << " src=\"" << (cand_src.empty() ? "<none>" : cand_src) << "\""
                                      << (cand_src.find("Berreta.Gun") != std::string::npos
                                              ? " MATCH" : "")
                                      << '\n';
                            shape_candidates.push_back(proto);
                        }
                    }

                    page = memory.read<std::uintptr_t>(page + link.first);
                }
            }
        }
    }

    if (shape_candidates.size() == 1)
    {
        const auto proto = shape_candidates.front();
        const auto src = read_proto_source(proto);
        std::cout << "[hook] single arithmetic candidate, hooking proto=0x" << std::hex << proto
                  << " src=\"" << (src.empty() ? "<none>" : src) << "\"" << std::dec << '\n';

        if (!hooked_protos.contains(proto) && hook_proto(proto))
        {
            std::cout << "[+] successfully hooked proto=0x" << std::hex << proto << std::dec << '\n';
            hooked_protos.insert(proto);
            ++newly_hooked;
        }
        else
        {
            std::cout << "[hook] hook_proto rejected proto=0x" << std::hex << proto << std::dec << '\n';
        }
    }
    else if (shape_candidates.size() > 1)
    {
        vlog() << "[hook] skipped: " << shape_candidates.size()
                  << " arithmetic candidates, refine the filter from the [shape]/[code] lines\n";
        for (const auto proto : shape_candidates)
        {
            const auto src = read_proto_source(proto);
            vlog() << "[hook]   candidate proto=0x" << std::hex << proto << std::dec
                      << " src=\"" << (src.empty() ? "<none>" : src) << "\""
                      << (src.find("Berreta.Gun") != std::string::npos ? " MATCH" : "")
                      << '\n';
        }
    }
    else
    {
        vlog() << "[hook] skipped: no arithmetic candidate in the structural set\n";
    }

    vlog() << "[scan] finished: newly_hooked=" << newly_hooked
              << " pages_walked=" << pages_walked
              << " blocks_checked=" << blocks_checked << '\n';

    vlog() << "[stats] functions=" << fn_blocks
              << " isc0=" << fn_isc0
              << " isc1=" << fn_isc1
              << " nups13=" << fn_nups13
              << " up0_tt8=" << fn_up0_ud
              << " const_hit=" << fn_const_hit << '\n';

    vlog() << "[proto] census nups13_seen=" << nups13_seen
              << " dumps=" << nups13_dumps
              << " up0_ud_seen=" << up0ud_seen
              << " up0_ud_dumps=" << up0ud_dumps
              << " debugname_dumps=" << debugname_dumps
              << " code_dumps=" << code_dumps
              << " string_slots_in_dumps=" << dump_strings << '\n';

    vlog() << "[proto] structural scan probed=" << struct_probed
              << " hits=" << struct_hits
              << " arithmetic_candidates=" << shape_candidates.size() << '\n';

    const auto top_counts = [](const std::map<int, std::size_t>& hist, std::size_t cap)
    {
        std::vector<std::pair<std::size_t, int>> ordered;
        ordered.reserve(hist.size());
        for (const auto& [key, count] : hist)
            ordered.emplace_back(count, key);

        std::sort(ordered.begin(), ordered.end(),
                  [](const auto& a, const auto& b) { return a.first > b.first; });

        if (ordered.size() > cap)
            ordered.resize(cap);

        return ordered;
    };

    vlog() << "[stats] nups histogram (isc=0):";
    for (const auto& [count, nups] : top_counts(nups_hist, 12))
        vlog() << ' ' << nups << ':' << count;
    vlog() << '\n';

    vlog() << "[stats] up0 tt histogram (isc=0, nups>0):";
    for (const auto& [count, tt] : top_counts(up0_hist, 12))
        vlog() << ' ' << tt << ':' << count;
    vlog() << '\n';

    return newly_hooked;
}

void luau_vm_t::update_hooked_aim(bool active, float x, float y, float z) const
{
    auto& memory = attachment.memory();

    // TEST PATH: while the switches are on, IPC is ignored entirely - active is
    // pinned to 1 and the dir is pinned to k_forced_aim_dir every tick.
    const std::int32_t active_val = (k_force_aim_active || active) ? 1 : 0;
    const std::array<float, 3> vec = k_force_aim_dir
                                         ? k_forced_aim_dir
                                         : std::array<float, 3>{ x, y, z };

    for (const auto& hook : hooks)
    {
        memory.write(hook.active_tvalue, active_val);
        memory.write_bytes(hook.dir_tvalue, vec.data(), sizeof(vec));

        vlog() << "[aim] write proto=0x" << std::hex << hook.proto_address
               << " active_tvalue=0x" << hook.active_tvalue
               << " dir_tvalue=0x" << hook.dir_tvalue << std::dec
               << " active=" << active_val
               << " dir=(" << vec[0] << ',' << vec[1] << ',' << vec[2] << ")\n";
    }
}

std::size_t luau_vm_t::hooked_count() const
{
    return hooks.size();
}

bool luau_vm_t::verify_hook_write() const
{
    auto& memory = attachment.memory();
    bool all_ok = true;

    for (const auto& hook : hooks)
    {
        const auto active_back = memory.read<std::int32_t>(hook.active_tvalue);
        std::array<float, 3> dir_back{};
        const bool dir_ok = memory.read_bytes(hook.dir_tvalue, dir_back.data(), sizeof(dir_back));

        const bool ok = dir_ok && active_back == 1;
        all_ok = all_ok && ok;

        std::cout << "[aim] readback proto=0x" << std::hex << hook.proto_address << std::dec
                  << " active=" << active_back
                  << " dir=(" << dir_back[0] << ',' << dir_back[1] << ',' << dir_back[2] << ")"
                  << " ok=" << (ok ? 1 : 0) << '\n';
    }

    return all_ok;
}
