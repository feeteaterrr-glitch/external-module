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
            std::cout << "[diag] bytecode candidates for " << label << ":\n";
            for (std::uintptr_t off = 0x80; off <= 0x1c0; off += 0x8)
            {
                const auto ptr = memory.read<std::uintptr_t>(mod_addr + off);
                if (ptr < 0x10000)
                    continue;
                const auto bc_ptr = memory.read<std::uintptr_t>(ptr + offsets::bytecode::pointer);
                const auto bc_size = memory.read<std::size_t>(ptr + offsets::bytecode::size);
                if (bc_ptr > 0x10000 && bc_size >= 16 && bc_size <= (16 * 1024 * 1024))
                {
                    std::cout << "  +0x" << off << " -> container=0x" << ptr
                              << " bc_ptr=0x" << bc_ptr
                              << " bc_size=0x" << bc_size << '\n';
                }
            }
        };

        check_bc("Jest", jest.address());
        check_bc("PlayerListManager", player_list.address());

        std::cout << "[diag] current offsets (Jest vs PlayerListManager):\n"
                  << "  self(+0x8): Jest=0x" << memory.read<std::uintptr_t>(jest.address() + offsets::module_script::self)
                  << " PL=0x" << memory.read<std::uintptr_t>(player_list.address() + offsets::module_script::self) << '\n'
                  << "  ptr(+0x120): Jest=0x" << memory.read<std::uintptr_t>(jest.address() + offsets::module_script::pointer)
                  << " PL=0x" << memory.read<std::uintptr_t>(player_list.address() + offsets::module_script::pointer) << '\n'
                  << "  is_core(+0x130): Jest=0x" << static_cast<unsigned>(memory.read<std::uint8_t>(jest.address() + offsets::module_script::is_core_script))
                  << " PL=0x" << static_cast<unsigned>(memory.read<std::uint8_t>(player_list.address() + offsets::module_script::is_core_script)) << '\n'
                  << "  state(+0x138): Jest=0x" << memory.read<std::uintptr_t>(jest.address() + offsets::module_script::state)
                  << " PL=0x" << memory.read<std::uintptr_t>(player_list.address() + offsets::module_script::state) << '\n'
                  << std::dec << std::flush;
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

    executor_t executor(attachment);
    std::string error;
    if (!executor.execute(source, error))
        return fail(error);

    std::cout << "initialized\n" << std::flush;
    std::cout << "[diag] luau_vm hooking disabled for isolation\n" << std::flush;

    luau_vm_t vm(attachment);
    ipc_values_t ipc{};
    for (int attempt = 0; attempt < 40 && !vm.resolve_ipc(ipc); ++attempt)
        std::this_thread::sleep_for(std::chrono::milliseconds(50));

    if (!ipc.valid())
        std::cout << "warning: __coresploit_ipc not found yet; retrying in loop\n" << std::flush;
    else
        std::cout << "[diag] __coresploit_ipc resolved!\n" << std::flush;

    auto last_scan = std::chrono::steady_clock::now() - std::chrono::seconds(1);
    while (true)
    {
        if (GetAsyncKeyState(VK_END) & 1)
            break;

        const auto now = std::chrono::steady_clock::now();
        if (now - last_scan >= std::chrono::milliseconds(500))
        {
            last_scan = now;
            if (!ipc.valid() && vm.resolve_ipc(ipc))
                std::cout << "[diag] __coresploit_ipc resolved!\n" << std::flush;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    return 0;
}
