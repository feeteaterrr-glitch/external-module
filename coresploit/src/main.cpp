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

    void dump_module_diagnostics(attachment_t& attachment)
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

        auto check_bc = [&](const char* label, std::uintptr_t mod_addr)
        {
            std::cout << "[diag] bytecode candidates (u32 size at +0x20/+0x28) for " << label << ":\n";
            for (std::uintptr_t off = 0x80; off <= 0x380; off += 0x8)
            {
                const auto ptr = memory.read<std::uintptr_t>(mod_addr + off);
                if (ptr < 0x10000 || ptr > 0x7FFFFFFFFFFFULL)
                    continue;
                const auto bc_ptr = memory.read<std::uintptr_t>(ptr + offsets::bytecode::pointer);
                if (bc_ptr < 0x10000 || bc_ptr > 0x7FFFFFFFFFFFULL)
                    continue;
                const auto sz20 = memory.read<std::uint32_t>(ptr + 0x20);
                const auto sz28 = memory.read<std::uint32_t>(ptr + 0x28);
                std::uint8_t head[8]{};
                if (memory.read_bytes(bc_ptr, head, sizeof(head)))
                {
                    std::cout << "  +0x" << off << " -> container=0x" << ptr
                              << " bc_ptr=0x" << bc_ptr
                              << " sz20=0x" << sz20
                              << " sz28=0x" << sz28
                              << " head=";
                    for (auto b : head)
                        std::cout << std::setw(2) << std::setfill('0') << static_cast<unsigned>(b);
                    std::cout << std::setfill(' ') << '\n';
                }
            }
        };

        check_bc("Jest", jest.address());
        check_bc("PlayerListManager", player_list.address());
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

    dump_module_diagnostics(attachment);

    std::cout << "[diag] skipping executor.execute() so Roblox stays alive (press Enter to exit)\n" << std::flush;
    std::cin.get();
    return 0;

    return 0;
}
