#pragma once

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

extern "C" std::int32_t memory_read_virtual_memory(
    HANDLE process_handle,
    PVOID base_address,
    PVOID buffer,
    SIZE_T number_of_bytes,
    PSIZE_T number_of_bytes_read
);

extern "C" std::int32_t memory_write_virtual_memory(
    HANDLE process_handle,
    PVOID base_address,
    PVOID buffer,
    SIZE_T number_of_bytes,
    PSIZE_T number_of_bytes_written
);

class memory_t final
{
public:
    memory_t() = default;
    ~memory_t();

    memory_t(const memory_t&) = delete;
    memory_t& operator=(const memory_t&) = delete;

    std::uint32_t find_process_id(const std::string& process_name) const;
    std::uintptr_t find_module_address(const std::string& module_name);

    bool attach_to_process(const std::string& process_name);
    void detach();

    bool read_bytes(std::uintptr_t address, void* buffer, std::size_t size) const;
    bool write_bytes(std::uintptr_t address, const void* buffer, std::size_t size) const;
    std::string read_string(std::uintptr_t address) const;

    template <typename T>
    T read(std::uintptr_t address) const;

    template <typename T>
    bool write(std::uintptr_t address, const T& value) const;

    std::uintptr_t allocate(std::size_t size) const;
    bool free(std::uintptr_t address) const;

    std::uint32_t get_process_id() const;
    std::uintptr_t get_module_address() const;
    HANDLE get_process_handle() const;

private:
    std::uint32_t process_id = 0;
    std::uintptr_t base_address = 0;
    HANDLE process_handle = nullptr;
};

template <typename T>
T memory_t::read(std::uintptr_t address) const
{
    T value{};
    read_bytes(address, &value, sizeof(value));
    return value;
}

template <typename T>
bool memory_t::write(std::uintptr_t address, const T& value) const
{
    return write_bytes(address, &value, sizeof(value));
}
