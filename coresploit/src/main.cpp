#include "attachment/attach.h"
#include "execution/execute.h"
#include "memory/memory.h"
#include "update/offsets.h"
#include "vm/luau_vm.h"

#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <string>
#include <string_view>
#include <thread>

namespace
{
    std::atomic<bool> g_aim_running{ true };

    BOOL WINAPI on_console_ctrl(DWORD event_type)
    {
        if (event_type == CTRL_C_EVENT || event_type == CTRL_BREAK_EVENT)
        {
            g_aim_running.store(false);
            return TRUE;
        }
        return FALSE;
    }
    int fail(const std::string& message)
    {
        std::cerr << message << '\n';
        std::cin.get();
        return 1;
    }

    void dump_module_diagnostics(attachment_t& attachment, luau_vm_t& vm)
    {
        if (!attachment.refresh())
        {
            std::cout << "[diag] refresh failed before dump\n" << std::flush;
            return;
        }

        const auto dm = attachment.data_model();
        const auto player_list = dm.find({"CoreGui", "RobloxGui", "Modules", "PlayerList", "PlayerListManager"});
        const auto jest = dm.find({"CorePackages", "Packages", "_Index", "CollisionMatchers2D", "CollisionMatchers2D", "Jest"});
        auto& memory = attachment.memory();

        std::cout << std::hex
                  << "[diag] DataModel=0x" << dm.address()
                  << " PlayerListManager=0x" << player_list.address()
                  << " Jest=0x" << jest.address() << '\n' << std::flush;

        if (!player_list || !jest)
            return;

        auto dump_ptr_fields = [&](const char* label, std::uintptr_t mod_addr)
        {
            std::cout << "[diag] pointer targets for " << label << ":\n";
            const std::uintptr_t offs[] = {0x120, 0x140, 0x190, 0x1e0, 0x1e8, 0x238};
            for (const auto off : offs)
            {
                const auto ptr = memory.read<std::uintptr_t>(mod_addr + off);
                std::cout << "  +0x" << off << " -> 0x" << ptr << ":";
                if (ptr >= 0x10000 && ptr <= 0x7FFFFFFFFFFFULL)
                {
                    for (std::uintptr_t sub = 0; sub < 0x40; sub += 0x8)
                    {
                        const auto val = memory.read<std::uintptr_t>(ptr + sub);
                        std::cout << " [+" << sub << "]=0x" << val;
                    }
                }
                std::cout << '\n';
            }
        };

        dump_ptr_fields("Jest", jest.address());
        dump_ptr_fields("PlayerListManager", player_list.address());

        auto check_bc18 = [&](const char* label, std::uintptr_t mod_addr)
        {
            const auto container = memory.read<std::uintptr_t>(mod_addr + 0x120);
            const auto ptr18 = memory.read<std::uintptr_t>(container + 0x18);
            const auto sz28 = memory.read<std::size_t>(container + 0x28);
            const auto cap30 = memory.read<std::size_t>(container + 0x30);
            std::uint8_t head[16]{};
            const bool ok = (ptr18 >= 0x10000 && ptr18 <= 0x7FFFFFFFFFFFULL) && memory.read_bytes(ptr18, head, sizeof(head));
            std::cout << "[diag] " << label << " +0x120 container=0x" << container
                      << " [+0x18]=0x" << ptr18
                      << " [+0x28]=0x" << sz28
                      << " [+0x30]=0x" << cap30
                      << " read=" << (ok ? "ok" : "fail");
            if (ok)
            {
                std::cout << " head=";
                for (auto b : head)
                    std::cout << std::setw(2) << std::setfill('0') << static_cast<unsigned>(b);
                std::cout << std::setfill(' ');
            }
            std::cout << '\n';
        };

        check_bc18("Jest", jest.address());
        check_bc18("PlayerListManager", player_list.address());

        const auto gs = vm.find_global_states();
        std::cout << "[diag] find_global_states count=" << std::dec << gs.size()
                  << std::hex
                  << " lua_state_global=0x" << vm.detected_lua_state_global()
                  << " mainthread=0x" << vm.detected_global_state_mainthread() << '\n';
        for (std::size_t i = 0; i < gs.size(); ++i)
            std::cout << "  gs[" << i << "]=0x" << gs[i] << '\n';
        std::cout << std::dec << std::flush;
    }

    void run_aim_loop(luau_vm_t& vm)
    {
        SetConsoleCtrlHandler(on_console_ctrl, TRUE);

        ipc_values_t ipc{};
        bool ipc_ready = vm.resolve_ipc(ipc);
        if (ipc_ready)
        {
            std::cout << "[aim] ipc resolved active=0x" << std::hex << ipc.active_instance
                      << " x=0x" << ipc.aim_x_instance
                      << " y=0x" << ipc.aim_y_instance
                      << " z=0x" << ipc.aim_z_instance << std::dec
                      << " hooks=" << vm.hooked_count() << '\n' << std::flush;
        }
        else
        {
            std::cout << "[aim] ipc not found (CoreGui.__coresploit_ipc), retrying every 500ms\n"
                      << std::flush;
        }

        constexpr auto tick = std::chrono::milliseconds(8);
        constexpr auto retry_period = std::chrono::milliseconds(500);
        constexpr auto log_period = std::chrono::milliseconds(500);

        if (luau_vm_t::k_force_aim_active)
        {
            std::cout << "[aim] FORCED TEST armed hooks=" << vm.hooked_count()
                      << " (active pinned 1, dir pinned "
                      << luau_vm_t::k_forced_aim_dir[0] << ','
                      << luau_vm_t::k_forced_aim_dir[1] << ','
                      << luau_vm_t::k_forced_aim_dir[2] << ", IPC ignored)\n";
            for (const auto& hook : vm.hooked_list())
            {
                std::cout << "[aim]   hook proto=0x" << std::hex << hook.proto_address
                          << " active_tvalue=0x" << hook.active_tvalue
                          << " dir_tvalue=0x" << hook.dir_tvalue << std::dec << '\n';
            }
            if (vm.hooked_count() == 0)
                std::cout << "[aim]   no hooks installed - forced writes go nowhere\n";
            std::cout << std::flush;
        }

        auto last_log = std::chrono::steady_clock::now();
        auto last_retry = last_log;
        std::uint64_t writes = 0;
        std::uint64_t read_fails = 0;

        while (g_aim_running.load())
        {
            const auto now = std::chrono::steady_clock::now();

            if (!ipc_ready && now - last_retry >= retry_period)
            {
                last_retry = now;
                ipc_ready = vm.resolve_ipc(ipc);
                if (ipc_ready)
                    std::cout << "[aim] ipc resolved hooks=" << vm.hooked_count() << '\n' << std::flush;
            }

            bool active = false;
            float x = 0.0f;
            float y = 0.0f;
            float z = 0.0f;
            bool ok = false;

            if (ipc_ready)
            {
                ok = vm.read_ipc_aim(ipc, active, x, y, z);
                if (!ok)
                {
                    ++read_fails;
                    if (read_fails % 125 == 1)
                        std::cout << "[aim] read_ipc_aim failed (fails=" << read_fails
                                  << "), re-resolving\n" << std::flush;
                    ipc_ready = vm.resolve_ipc(ipc);
                    last_retry = now;
                }
            }

            if (luau_vm_t::k_force_aim_active)
            {
                // Forced test: write every tick whether or not the IPC resolves
                // and whether or not the script reports a target.
                vm.update_hooked_aim(1, 0.0f, 1.0f, 0.0f);
                ++writes;

                if (writes == 1)
                {
                    vm.verify_hook_write();
                    std::cout << std::flush;
                }
            }
            else if (ok)
            {
                vm.update_hooked_aim(active, x, y, z);
                ++writes;
            }

            if (now - last_log >= log_period)
            {
                last_log = now;

                if (luau_vm_t::k_force_aim_active)
                {
                    std::cout << "[aim] FORCED active=1 dir=(" << luau_vm_t::k_forced_aim_dir[0]
                              << ',' << luau_vm_t::k_forced_aim_dir[1]
                              << ',' << luau_vm_t::k_forced_aim_dir[2] << ")"
                              << " ipc_active=" << (active ? 1 : 0)
                              << " ipc_dir=(" << x << "," << y << "," << z << ")"
                              << " hooks=" << vm.hooked_count()
                              << " writes=" << writes
                              << " ipc=" << (ok ? "ok" : "fail")
                              << '\n' << std::flush;
                }
                else
                {
                    std::cout << "[aim] active=" << (active ? 1 : 0)
                              << " dir=(" << x << "," << y << "," << z << ")"
                              << " hooks=" << vm.hooked_count()
                              << " writes=" << writes
                              << " ipc=" << (ok ? "ok" : "fail")
                              << '\n' << std::flush;
                }
            }

            std::this_thread::sleep_for(tick);
        }

        SetConsoleCtrlHandler(on_console_ctrl, FALSE);
        std::cout << "[aim] loop stopped writes=" << writes << '\n' << std::flush;
    }
}

int main(int argc, char** argv)
{
    bool verbose = false;
    for (int i = 1; i < argc; ++i)
    {
        const std::string_view arg = argv[i];
        if (arg == "-v" || arg == "--verbose")
            verbose = true;
    }
    if (!verbose)
        verbose = std::getenv("CORESPLOIT_VERBOSE") != nullptr;

    memory_t memory;
    attachment_t attachment(memory);
    if (!attachment.attach("RobloxPlayerBeta.exe"))
        return fail("failed to attach: " + attachment.last_error());

    std::wstring path(32768, L'\0');
    path.resize(GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size())));
    const auto script = std::filesystem::path(path).parent_path() / "main.luau";

    std::ifstream file(script, std::ios::binary);
    if (!file)
        return fail("failed to open " + script.string());

    const std::string source{ std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>() };

    luau_vm_t vm(attachment);
    vm.set_verbose(verbose);

    if (verbose)
        dump_module_diagnostics(attachment, vm);

    executor_t executor(attachment);
    std::string error;
    if (!executor.execute(source, error))
        return fail("failed to execute script: " + error);

    std::cout << "[+] script executed successfully\n" << std::flush;

    const auto newly_hooked = vm.scan_and_hook_getsprd();
    std::cout << "[+] scan_and_hook_getsprd newly_hooked=" << std::dec << newly_hooked
              << " total_hooks=" << vm.hooked_count() << '\n' << std::flush;

    if (vm.hooked_count() == 0)
    {
        std::cout << "[aim] no hooks installed, aim loop would write nothing; "
                     "holding on stdin\n" << std::flush;
        std::cin.get();
        return 0;
    }

    run_aim_loop(vm);
    return 0;
}
