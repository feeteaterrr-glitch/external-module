#include "memory/memory.h"

#include <TlHelp32.h>

#include <cstring>

memory_t::~memory_t()
{
    detach();
}

std::uint32_t memory_t::find_process_id(const std::string& process_name) const
{
    const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
        return 0;

    std::uint32_t result = 0;
    PROCESSENTRY32 process_entry{};
    process_entry.dwSize = sizeof(process_entry);

    if (Process32First(snapshot, &process_entry))
    {
        do
        {
            if (_stricmp(process_name.c_str(), process_entry.szExeFile) == 0)
            {
                result = process_entry.th32ProcessID;
                break;
            }
        } while (Process32Next(snapshot, &process_entry));
    }

    CloseHandle(snapshot);
    return result;
}

std::uintptr_t memory_t::find_module_address(const std::string& module_name)
{
    base_address = 0;
    if (!process_handle)
        return 0;

    const HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, process_id);
    if (snapshot == INVALID_HANDLE_VALUE)
        return 0;

    MODULEENTRY32 module_entry{};
    module_entry.dwSize = sizeof(module_entry);

    if (Module32First(snapshot, &module_entry))
    {
        do
        {
            if (_stricmp(module_name.c_str(), module_entry.szModule) == 0)
            {
                base_address = reinterpret_cast<std::uintptr_t>(module_entry.modBaseAddr);
                break;
            }
        } while (Module32Next(snapshot, &module_entry));
    }

    CloseHandle(snapshot);
    return base_address;
}

bool memory_t::attach_to_process(const std::string& process_name)
{
    detach();

    process_id = find_process_id(process_name);
    if (!process_id)
        return false;

    constexpr DWORD access = PROCESS_QUERY_INFORMATION | PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_VM_WRITE;
    process_handle = OpenProcess(access, FALSE, process_id);
    if (!process_handle)
    {
        process_id = 0;
        return false;
    }

    return true;
}

void memory_t::detach()
{
    if (process_handle)
        CloseHandle(process_handle);

    process_handle = nullptr;
    process_id = 0;
    base_address = 0;
}

bool memory_t::read_bytes(std::uintptr_t address, void* buffer, std::size_t size) const
{
    if (!process_handle || !address || !buffer || !size)
        return false;

    SIZE_T bytes_read = 0;
    const auto status = memory_read_virtual_memory(
        process_handle,
        reinterpret_cast<PVOID>(address),
        buffer,
        size,
        &bytes_read
    );

    return status >= 0 && bytes_read == size;
}

bool memory_t::write_bytes(std::uintptr_t address, const void* buffer, std::size_t size) const
{
    if (!process_handle || !address || !buffer || !size)
        return false;

    SIZE_T bytes_written = 0;
    const auto status = memory_write_virtual_memory(
        process_handle,
        reinterpret_cast<PVOID>(address),
        const_cast<void*>(buffer),
        size,
        &bytes_written
    );

    return status >= 0 && bytes_written == size;
}

std::string memory_t::read_string(std::uintptr_t address) const
{
    constexpr std::size_t maximum_length = 4096;
    const auto length = read<std::size_t>(address + 0x10);
    if (!length || length > maximum_length)
        return {};

    const auto string_address = length >= 16 ? read<std::uintptr_t>(address) : address;
    std::vector<char> buffer(length);
    if (!read_bytes(string_address, buffer.data(), buffer.size()))
        return {};

    return std::string(buffer.data(), buffer.size());
}

std::uintptr_t memory_t::allocate(std::size_t size) const
{
    if (!process_handle || !size)
        return 0;

    return reinterpret_cast<std::uintptr_t>(VirtualAllocEx(
        process_handle,
        nullptr,
        size,
        MEM_COMMIT | MEM_RESERVE,
        PAGE_READWRITE
    ));
}

bool memory_t::free(std::uintptr_t address) const
{
    if (!process_handle || !address)
        return false;

    return VirtualFreeEx(process_handle, reinterpret_cast<PVOID>(address), 0, MEM_RELEASE) != 0;
}

std::uint32_t memory_t::get_process_id() const
{
    return process_id;
}

std::uintptr_t memory_t::get_module_address() const
{
    return base_address;
}

HANDLE memory_t::get_process_handle() const
{
    return process_handle;
}
