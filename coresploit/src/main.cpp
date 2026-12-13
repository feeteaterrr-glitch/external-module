#include "attachment/attach.h"
#include "execution/execute.h"
#include "memory/memory.h"
#include "update/offsets.h"
#include "vm/luau_vm.h"

#include <windows.h>

#include <chrono>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <iterator>
#include <string>
#include <thread>

namespace
{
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
}

int main()
{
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

    dump_module_diagnostics(attachment, vm);

    executor_t executor(attachment);
    std::string error;
    if (!executor.execute(source, error))
        return fail("failed to execute script: " + error);

    std::cout << "[+] script executed successfully\n" << std::flush;

    const auto newly_hooked = vm.scan_and_hook_getsprd();
    std::cout << "[+] scan_and_hook_getsprd newly_hooked=" << std::dec << newly_hooked
              << " total_hooks=" << vm.hooked_count() << '\n' << std::flush;

    std::cin.get();
    return 0;
}
