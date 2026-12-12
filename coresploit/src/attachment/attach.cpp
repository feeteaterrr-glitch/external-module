#include "attachment/attach.h"

#include "update/offsets.h"

#include <chrono>
#include <thread>

instance_t::instance_t(memory_t& memory, std::uintptr_t address)
    : memory(&memory), instance_address(address)
{
}

std::uintptr_t instance_t::address() const
{
    return instance_address;
}

instance_t::operator bool() const
{
    return instance_address != 0;
}

std::string instance_t::name() const
{
    if (!*this)
        return {};

    const auto container = memory->read<std::uintptr_t>(instance_address + offsets::instance::name);
    if (!container)
        return {};

    return memory->read_string(container + offsets::instance::name_string);
}

std::vector<instance_t> instance_t::children() const
{
    std::vector<instance_t> result;
    if (!*this)
        return result;

    const auto container = memory->read<std::uintptr_t>(instance_address + offsets::instance::children);
    if (!container)
        return result;

    const auto begin = memory->read<std::uintptr_t>(container);
    const auto end = memory->read<std::uintptr_t>(container + offsets::instance::children_end);
    if (!begin || !end || end <= begin)
        return result;

    const auto count = (end - begin) / offsets::instance::children_stride;
    constexpr std::size_t maximum_children = 0x4000;
    if (count > maximum_children)
        return result;

    result.reserve(count);
    for (std::size_t index = 0; index < count; ++index)
    {
        const auto child = memory->read<std::uintptr_t>(begin + index * offsets::instance::children_stride);
        if (child)
            result.emplace_back(*memory, child);
    }

    return result;
}

bool instance_t::has_children() const
{
    return !children().empty();
}

instance_t instance_t::find_first_child(const std::string& child_name) const
{
    for (const auto& child : children())
    {
        if (child.name() == child_name)
            return child;
    }

    return instance_t(*memory);
}

instance_t instance_t::find(std::initializer_list<const char*> path) const
{
    auto current = *this;
    for (const auto* part : path)
    {
        if (!current)
            return current;
        current = current.find_first_child(part);
    }

    return current;
}

attachment_t::attachment_t(memory_t& memory)
    : memory_reference(memory)
{
}

bool attachment_t::fail(const std::string& message)
{
    last_error_message = message;
    return false;
}

bool attachment_t::attach(const std::string& process_name)
{
    data_model_address = 0;
    last_error_message.clear();

    if constexpr (offsets::instance::name == 0)
        return fail("offsets::instance::name is zero; update offsets.h");

    if (!memory_reference.attach_to_process(process_name))
        return fail("roblox was not found");

    if (!memory_reference.find_module_address(process_name))
        return fail("failed to locate the roblox module base");

    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(30);
    while (std::chrono::steady_clock::now() < deadline)
    {
        if (refresh())
        {
            const auto players = data_model().find_first_child("Players");
            if (!players)
                fail("Players service was not found; join a game");
            else if (!players.has_children())
                fail("local player is not ready; join a game");
            else
                return true;
        }

        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }

    if (last_error_message.empty())
        fail("timed out while waiting for roblox");
    return false;
}

bool attachment_t::refresh()
{
    data_model_address = 0;

    const auto base = memory_reference.get_module_address();
    if (!base)
        return fail("module base is unavailable");

    const auto fake = memory_reference.read<std::uintptr_t>(base + offsets::data_model::pointer);
    if (!fake)
        return fail("fake DataModel pointer is null; check data_model::pointer");

    const auto real = memory_reference.read<std::uintptr_t>(fake + offsets::data_model::real);
    if (!real)
        return fail("real DataModel pointer is null; check data_model::real");

    instance_t candidate(memory_reference, real);
    const auto name = candidate.name();
    if (name.empty())
        return fail("failed to read the DataModel name; check instance name offsets");
    if (name == "LuaApp")
        return fail("in roblox home; join a game");

    data_model_address = real;
    last_error_message.clear();
    return true;
}

instance_t attachment_t::data_model() const
{
    return instance_t(memory_reference, data_model_address);
}

memory_t& attachment_t::memory() const
{
    return memory_reference;
}

const std::string& attachment_t::last_error() const
{
    return last_error_message;
}
