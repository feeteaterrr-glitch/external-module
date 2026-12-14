#pragma once

#include "attachment/attach.h"

#include <array>
#include <cstdint>
#include <iosfwd>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

struct hooked_proto_t final
{
    std::uintptr_t proto_address = 0;
    std::uintptr_t active_tvalue = 0;
    std::uintptr_t dir_tvalue = 0;
};

struct ipc_values_t final
{
    std::uintptr_t active_instance = 0;
    std::uintptr_t aim_x_instance = 0;
    std::uintptr_t aim_y_instance = 0;
    std::uintptr_t aim_z_instance = 0;

    bool valid() const
    {
        return active_instance && aim_x_instance && aim_y_instance && aim_z_instance;
    }
};

class luau_vm_t final
{
public:
    explicit luau_vm_t(attachment_t& attachment);

    bool resolve_ipc(ipc_values_t& out_ipc) const;
    bool read_ipc_aim(const ipc_values_t& ipc, bool& out_active, float& out_x, float& out_y, float& out_z) const;

    std::size_t scan_and_hook_getsprd();
    void update_hooked_aim(bool active, float x, float y, float z) const;

    // TEST SWITCH: when true, update_hooked_aim ignores the IPC vector and
    // always writes k_forced_aim_dir, so a hit isolates "stub executes" from
    // "IPC dir is wrong". Set back to false once the split is decided.
    static constexpr bool k_force_aim_dir = true;
    static constexpr std::array<float, 3> k_forced_aim_dir{ 0.0f, 1.0f, 0.0f };

    // TEST SWITCH: when true, active is forced to 1 every tick so no live
    // target in the script's FOV is needed to drive the stub.
    static constexpr bool k_force_aim_active = true;

    std::size_t hooked_count() const;
    const std::vector<hooked_proto_t>& hooked_list() const { return hooks; }
    bool verify_hook_write() const;

    std::vector<std::uintptr_t> find_global_states();
    std::vector<std::pair<std::uintptr_t, std::uintptr_t>> scan_script_context(std::uintptr_t script_context) const;
    void set_reject_logging(bool enabled) { log_rejects = enabled; }
    void set_job_route(bool enabled) { job_route_enabled = enabled; }
    void set_verbose(bool enabled) { verbose = enabled; }
    std::uintptr_t detected_lua_state_global() const { return cached_layout.lua_state_global; }
    std::uintptr_t detected_global_state_mainthread() const { return cached_layout.global_state_mainthread; }

private:
    struct vm_layout_t
    {
        std::uintptr_t lua_state_global = 0;
        std::uintptr_t global_state_mainthread = 0;
        bool valid = false;
    };

    bool validate_lua_state(std::uintptr_t lua_state, std::uintptr_t& out_global_state, vm_layout_t& out_layout) const;
    std::size_t scan_heap_for_global_states(std::vector<std::uintptr_t>& out, std::unordered_set<std::uintptr_t>& seen);
    std::size_t dump_proto_constants(const char* tag, std::uintptr_t closure, std::uintptr_t proto) const;
    void dump_proto_debugname(const char* tag, std::uintptr_t proto, std::uintptr_t global_state) const;
    void dump_proto_code(const char* tag, std::uintptr_t proto,
                         std::int32_t skip_before = 0, std::int32_t max_lines = 64) const;
    std::string read_proto_debugname(std::uintptr_t proto, std::uintptr_t global_state) const;
    std::string read_proto_source(std::uintptr_t proto) const;
    bool is_getsprd_proto(std::uintptr_t proto_addr, std::uintptr_t closure, std::int32_t up0_tt) const;
    bool hook_proto(std::uintptr_t proto_addr);

    std::ostream& vlog() const;

    attachment_t& attachment;
    vm_layout_t cached_layout{};
    bool log_rejects = false;
    bool job_route_enabled = false;
    bool verbose = false;
    mutable std::size_t rejected_fakes = 0;
    mutable std::size_t struct_probed = 0;
    mutable std::size_t struct_hits = 0;
    std::unordered_set<std::uintptr_t> hooked_protos;
    std::vector<hooked_proto_t> hooks;
};
