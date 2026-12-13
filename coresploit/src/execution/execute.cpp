#include "execution/execute.h"

#include "update/offsets.h"

#include <Luau/Compiler.h>

#define XXH_INLINE_ALL
#include <xxhash.h>
#include <zstd.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <stdexcept>
#include <thread>
#include <vector>

namespace
{
    std::vector<std::uint8_t> compile_source(const std::string& source)
    {
        static const char* const common_globals[] = {
            "Game", "Workspace", "game", "plugin", "script", "shared", "workspace", "_G", "_ENV", nullptr
        };

        Luau::CompileOptions options;
        options.debugLevel = 1;
        options.optimizationLevel = 1;
        options.mutableGlobals = common_globals;
        options.vectorLib = "Vector3";
        options.vectorCtor = "new";
        options.vectorType = "Vector3";

        auto bytecode = Luau::compile(source, options);
        if (bytecode.empty())
            throw std::runtime_error("compiler returned no bytecode");
        if (bytecode.front() == '\0')
            throw std::runtime_error(bytecode.substr(1));
        if (bytecode.size() > UINT32_MAX)
            throw std::runtime_error("bytecode is too large");

        const auto raw_size = static_cast<std::uint32_t>(bytecode.size());
        const auto maximum_size = ZSTD_compressBound(bytecode.size());
        std::vector<std::uint8_t> output(maximum_size + 8);

        std::memcpy(output.data(), "RSB1", 4);
        std::memcpy(output.data() + 4, &raw_size, sizeof(raw_size));

        const auto compressed_size = ZSTD_compress(
            output.data() + 8,
            maximum_size,
            bytecode.data(),
            bytecode.size(),
            ZSTD_maxCLevel()
        );
        if (ZSTD_isError(compressed_size))
            throw std::runtime_error(ZSTD_getErrorName(compressed_size));

        const auto total_size = compressed_size + 8;
        output.resize(total_size);

        const auto key = XXH32(output.data(), output.size(), 42);
        std::uint8_t key_bytes[4]{};
        std::memcpy(key_bytes, &key, sizeof(key));

        for (std::size_t index = 0; index < output.size(); ++index)
        {
            output[index] ^= static_cast<std::uint8_t>(key_bytes[index % 4] + static_cast<std::uint8_t>(index * 41));
        }

        return output;
    }

    std::string load_env(int resource_id, const char* name)
    {
        const auto module = GetModuleHandleA(nullptr);
        const auto resource = FindResourceA(module, MAKEINTRESOURCEA(resource_id), MAKEINTRESOURCEA(10));
        if (!resource)
            throw std::runtime_error(std::string("missing embedded script: ") + name);

        const auto loaded = LoadResource(module, resource);
        const auto size = SizeofResource(module, resource);
        const auto* data = static_cast<const char*>(loaded ? LockResource(loaded) : nullptr);
        if (!data || !size)
            throw std::runtime_error(std::string("invalid embedded script: ") + name);

        return std::string(data, size);
    }

    struct bytecode_guard_t final
    {
        memory_t& memory;
        std::uintptr_t container;
        std::uintptr_t old_buffer;
        std::size_t old_size;
        std::size_t old_capacity;
        std::uintptr_t new_buffer;
        bool active = true;

        ~bytecode_guard_t()
        {
            restore();
        }

        void restore()
        {
            if (!active)
                return;
            //@funnyfreak228_ was here.
            memory.write(container + offsets::bytecode::pointer, old_buffer);
            memory.write(container + offsets::bytecode::size, old_size);
            memory.write(container + offsets::bytecode::capacity, old_capacity);
            memory.free(new_buffer);
            active = false;
        }
    };

    struct window_search_t final
    {
        DWORD process_id;
        HWND window = nullptr;
    };

    BOOL CALLBACK enum_window(HWND window, LPARAM parameter)
    {
        auto& search = *reinterpret_cast<window_search_t*>(parameter);
        DWORD process_id = 0;
        GetWindowThreadProcessId(window, &process_id);
        if (process_id == search.process_id && IsWindowVisible(window))
        {
            search.window = window;
            return FALSE;
        }
        return TRUE;
    }

    HWND find_process_window(DWORD process_id)
    {
        window_search_t search{process_id};
        EnumWindows(enum_window, reinterpret_cast<LPARAM>(&search));
        return search.window;
    }

    bool force_foreground(HWND window)
    {
        if (!window)
            return false;

        const auto foreground = GetForegroundWindow();
        if (foreground == window)
            return true;

        const auto foreground_thread = foreground ? GetWindowThreadProcessId(foreground, nullptr) : 0;
        const auto current_thread = GetCurrentThreadId();

        if (foreground_thread)
        {
            AttachThreadInput(current_thread, foreground_thread, TRUE);
            BringWindowToTop(window);
            SetForegroundWindow(window);
            AttachThreadInput(current_thread, foreground_thread, FALSE);
        }
        else
        {
            BringWindowToTop(window);
            SetForegroundWindow(window);
        }

        return GetForegroundWindow() == window;
    }

    void press_escape()
    {
        INPUT inputs[2]{};
        inputs[0].type = INPUT_KEYBOARD;
        inputs[0].ki.wScan = 0x01;
        inputs[0].ki.dwFlags = KEYEVENTF_SCANCODE;
        inputs[1] = inputs[0];
        inputs[1].ki.dwFlags = KEYEVENTF_SCANCODE | KEYEVENTF_KEYUP;
        SendInput(2, inputs, sizeof(INPUT));
    }
}

executor_t::executor_t(attachment_t& attachment)
    : attachment(attachment)
{
}

bool executor_t::execute(const std::string& source, std::string& error)
{
    error.clear();

    std::string src;
    try
    {
        std::string environment;
        if (!environment_initialized)
            environment = load_env(env_rc, "src/env/init.luau");

        src.reserve(environment.size() + source.size() + 128);
        if (!environment_initialized)
        {
            src += "do\n";
            src += environment;
            src += "\nend\n";
        }
        // man this was hard to figure out
        src += "local function __coresploit_main(...)\n";
        src += source;
        src += "\nend\n__coresploit_main(...)\n";
        src += "return { HideTemp = function() end, GetIsModal = function() return false end }\n";
    }
    catch (const std::exception& exception)
    {
        error = exception.what();
        return false;
    }

    if (!attachment.refresh())
    {
        error = attachment.last_error();
        if (error.empty())
            error = "data model is unavailable";
        return false;
    }

    const auto game = attachment.data_model();
    const auto player_list = game.find({
        "CoreGui", "RobloxGui", "Modules", "PlayerList", "PlayerListManager"
    });
    const auto jest = game.find({
        "CorePackages", "Packages", "_Index", "CollisionMatchers2D", "CollisionMatchers2D", "Jest"
    });
    if (!player_list || !jest)
    {
        error = "required module scripts were not found";
        return false;
    }

    auto& memory = attachment.memory();
    const auto window = find_process_window(memory.get_process_id());
    if (!window)
    {
        error = "roblox window was not found";
        return false;
    }

    std::vector<std::uint8_t> bytecode;
    try
    {
        bytecode = compile_source(src);
    }
    catch (const std::exception& exception)
    {
        error = exception.what();
        return false;
    }

    const auto container = memory.read<std::uintptr_t>(jest.address() + offsets::module_script::pointer);
    if (!container)
    {
        error = "bytecode container was not found";
        return false;
    }

    const auto old_buffer = memory.read<std::uintptr_t>(container + offsets::bytecode::pointer);
    const auto old_size = memory.read<std::size_t>(container + offsets::bytecode::size);
    const auto old_capacity = memory.read<std::size_t>(container + offsets::bytecode::capacity);
    const auto new_buffer = memory.allocate(bytecode.size());
    if (!new_buffer)
    {
        error = "failed to allocate remote bytecode";
        return false;
    }

    bytecode_guard_t guard{memory, container, old_buffer, old_size, old_capacity, new_buffer};
    if (!memory.write_bytes(new_buffer, bytecode.data(), bytecode.size()))
    {
        error = "failed to write remote bytecode";
        return false;
    }

    std::vector<std::uint8_t> verification(bytecode.size());
    if (!memory.read_bytes(new_buffer, verification.data(), verification.size()) || verification != bytecode)
    {
        error = "failed to verify remote bytecode";
        return false;
    }

    if (!memory.write(container + offsets::bytecode::pointer, new_buffer) ||
        !memory.write(container + offsets::bytecode::size, bytecode.size()) ||
        !memory.write(container + offsets::bytecode::capacity, bytecode.size() + 1) ||
        !memory.write(jest.address() + offsets::module_script::state, 0) ||
        !memory.write(jest.address() + offsets::module_script::is_core_script, true) ||
        !memory.write(player_list.address() + offsets::module_script::self, jest.address()))
    {
        error = "failed to prepare module execution";
        return false;
    }

    const auto old_foreground = GetForegroundWindow();
    force_foreground(window);
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    press_escape();
    std::this_thread::sleep_for(std::chrono::milliseconds(50));

    guard.restore();
    memory.write(player_list.address() + offsets::module_script::self, player_list.address());
    press_escape();

    if (old_foreground && old_foreground != window)
        force_foreground(old_foreground);

    environment_initialized = true;
    return true;
}
