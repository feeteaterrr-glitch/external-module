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

        auto check_bc = [&](const char* label, std::uintptr_t mod_addr)
        {
            std::cout << "[diag] bytecode candidates for " << label << " (+0x80..+0x300):\n";
            for (std::uintptr_t off = 0x80; off <= 0x300; off += 0x8)
            {
                const auto ptr = memory.read<std::uintptr_t>(mod_addr + off);
                if (ptr < 0x10000 || ptr > 0x7FFFFFFFFFFFULL)
                    continue;
                const auto bc_ptr = memory.read<std::uintptr_t>(ptr + offsets::bytecode::pointer);
                const auto bc_size = memory.read<std::size_t>(ptr + offsets::bytecode::size);
                if (bc_ptr >= 0x10000 && bc_ptr <= 0x7FFFFFFFFFFFULL && bc_size >= 16 && bc_size <= (16 * 1024 * 1024))
                {
                    std::uint8_t head[8]{};
                    if (memory.read_bytes(bc_ptr, head, sizeof(head)))
                    {
                        std::cout << "  +0x" << off << " -> container=0x" << ptr
                                  << " bc_ptr=0x" << bc_ptr
                                  << " bc_size=0x" << bc_size
                                  << " head=";
                        for (auto b : head)
                            std::cout << std::setw(2) << std::setfill('0') << static_cast<unsigned>(b);
                        std::cout << std::setfill(' ') << '\n';
                    }
                }
            }
        };

        check_bc("Jest", jest.address());
        check_bc("PlayerListManager", player_list.address());

        std::cout << "[diag] Jest vs PlayerListManager diffs (+0x100..+0x240):\n";
        for (std::uintptr_t off = 0x100; off <= 0x240; off += 0x8)
        {
            const auto jv = memory.read<std::uintptr_t>(jest.address() + off);
            const auto pv = memory.read<std::uintptr_t>(player_list.address() + off);
            if (jv != pv)
            {
                std::cout << "  +0x" << off << ": Jest=0x" << jv << " PL=0x" << pv << '\n';
            }
        }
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
