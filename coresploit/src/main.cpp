#include "attachment/attach.h"
#include "execution/execute.h"
#include "memory/memory.h"
#include "vm/luau_vm.h"

#include <windows.h>

#include <chrono>
#include <filesystem>
#include <fstream>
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

    executor_t executor(attachment);
    std::string error;
    if (!executor.execute(source, error))
        return fail(error);

    std::cout << "initialized\n";

    luau_vm_t vm(attachment);
    ipc_values_t ipc{};
    for (int attempt = 0; attempt < 40 && !vm.resolve_ipc(ipc); ++attempt)
        std::this_thread::sleep_for(std::chrono::milliseconds(50));

    if (!ipc.valid())
        std::cout << "warning: __coresploit_ipc not found yet; retrying in loop\n";

    auto last_scan = std::chrono::steady_clock::now() - std::chrono::seconds(1);
    while (true)
    {
        if (GetAsyncKeyState(VK_END) & 1)
            break;

        const auto now = std::chrono::steady_clock::now();
        if (now - last_scan >= std::chrono::milliseconds(500))
        {
            last_scan = now;
            if (!ipc.valid())
                vm.resolve_ipc(ipc);

            const auto newly_hooked = vm.scan_and_hook_getsprd();
            if (newly_hooked > 0)
                std::cout << "hooked " << newly_hooked << " getSPRD proto(s) (total " << vm.hooked_count() << ")\n";
        }

        if (ipc.valid() && vm.hooked_count() > 0)
        {
            bool active = false;
            float x = 0.f, y = 0.f, z = 0.f;
            if (vm.read_ipc_aim(ipc, active, x, y, z))
                vm.update_hooked_aim(active, x, y, z);
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }

    return 0;
}
