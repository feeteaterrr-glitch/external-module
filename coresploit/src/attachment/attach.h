#pragma once

#include "memory/memory.h"

#include <cstdint>
#include <initializer_list>
#include <string>
#include <vector>

class instance_t final
{
public:
    instance_t(memory_t& memory, std::uintptr_t address = 0);

    std::uintptr_t address() const;
    explicit operator bool() const;

    std::string name() const;
    std::vector<instance_t> children() const;
    bool has_children() const;
    instance_t find_first_child(const std::string& child_name) const;
    instance_t find(std::initializer_list<const char*> path) const;

private:
    memory_t* memory;
    std::uintptr_t instance_address;
};

class attachment_t final
{
public:
    explicit attachment_t(memory_t& memory);

    bool attach(const std::string& process_name);
    bool refresh();

    instance_t data_model() const;
    memory_t& memory() const;
    const std::string& last_error() const;

private:
    bool fail(const std::string& message);

    memory_t& memory_reference;
    std::uintptr_t data_model_address = 0;
    std::string last_error_message;
};
