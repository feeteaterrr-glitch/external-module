# Session Handoff — `e:\coresploit`

## Goal
Implement external silent aim for Roblox **Criminality** in `coresploit` (external C++20 process, no injected DLL).

## Key Findings Confirmed
- **Target function (`getSPRD`)**: Confirmed via `probe_getsprd.luau` on an equipped gun (`Beretta`):
  - `getSPRD` is defined in each gun tool's `Gun` `ModuleScript` (e.g. `Players.<user>.Backpack.Beretta.Gun`, `linedefined = 2226`, `nups = 13`, `upvalue(1)` = `userdata`).
  - `ReplicatedStorage.NewModules.Shared.Extensions.LoadGun` returns a `function`, and `NewModules.Client.Services.Gun` returns `userdata`; `getSPRD` is not exported on a `ReplicatedStorage` module table.
- **Offsets (`NEW OFFSETS/` vs `coresploit/src/update/offsets.h`)**:
  - `NEW OFFSETS/offsets.h` and `NEW OFFSETS/luau_structs.cpp` are for `version-70bb79661b974de9`.
  - `NEW OFFSETS/offsets.h` updated `FakeDataModel::Pointer` (`0x9b1ef88`), `ByteCode::Pointer` (`0x10`), `ByteCode::Size` (`0x28`), `Instance::ChildrenStride` (`0x10`), and `TaskScheduler::Pointer` (`0x9aae938`).
  - **Gap**: `NEW OFFSETS/offsets.h` does **not** include `ModuleScript::pointer` (`0x120`), `ModuleScript::is_core_script` (`0x130`), `ModuleScript::state` (`0x138`), or `ModuleScript::self` (`0x8`) — those remained from the older `offsets.h` (`0x8f87688`).
  - **Discrepancy**: `NEW OFFSETS/luau_structs.cpp` (`lua_State::global = 0x18`, `global_State::mainthread = 0xA8`, `allgcopages = 0x24B8`) differs from `NEW OFFSETS/offsets.h` (`lua_State::global = 0x70`, `global_State::mainthread = 0x3e8`).

## Files Modified / Created
- `coresploit/src/update/offsets.h` — synced `FakeDataModel`, `ByteCode`, `Instance::ChildrenStride`, `TaskScheduler`, and `luau_vm` offsets.
- `coresploit/src/attachment/attach.cpp` — updated `instance_t::children()` to stride by `offsets::instance::children_stride` (`0x10`).
- `coresploit/src/env/init.luau` — added `cloneref`, `clonefunction`, `newcclosure`, and `CoreGui.__coresploit_ipc` (`Active`, `AimX`, `AimY`, `AimZ`) + `getgenv().__coresploit_set_aim`.
- `coresploit/src/vm/luau_vm.h` & `coresploit/src/vm/luau_vm.cpp` — external `TaskScheduler` -> `WaitingHybridScriptsJob` -> `global_State` -> `allgcopages` walker with two-way `lua_State`/`global_State` validation and `getSPRD` `Proto` prologue patch (`LOP_LOADK`, `LOP_JUMPIFNOT`, `LOP_LOADK`, `LOP_RETURN`).
- `coresploit/src/main.cpp` & `coresploit/coresploit.vcxproj` — integrated `luau_vm_t` 500ms scan / 5ms IPC update loop (`VK_END` exit) and added `luau_vm.{h,cpp}` to the VS project.
- `main.luau` — Criminality target selection (`getTarget`, `workspace:Raycast` visibility check, FOV/angle/headshot filtering) pushing unit aim vector to `__coresploit_set_aim`.
- `.github/workflows/build.yml` — GitHub Actions workflow (`windows-latest`, MSBuild `Release | x64` with `v143` fallback if `v145` absent, uploads `coresploit.exe` + `main.luau`).
- `probe_getsprd.luau` — diagnostic script used earlier to locate `getSPRD`.
- `plan.md` — approved implementation plan.

## Current State & Blocker
- Build succeeded via GitHub Actions (`coresploit.exe` + `main.luau`).
- Running `coresploit.exe` against live `RobloxPlayerBeta.exe` crashed Roblox immediately with console output:
  ```
  initialized
  warning: __coresploit_ipc not found yet; retrying in loop
  ```
- **Why**:
  1. `__coresploit_ipc not found` indicates `init.luau` / `main.luau` did not execute inside CoreScript context (likely `module_script::pointer` `0x120`, `is_core_script` `0x130`, `state` `0x138`, or `self` `0x8` in `offsets.h` are stale for `version-70bb79661b974de9`, or `compile_source` bytecode format/container write corrupted `Jest`/`PlayerListManager`).
  2. Immediate crash right after `initialized` is either that `ModuleScript` write in `execute.cpp` or `luau_vm.cpp::scan_and_hook_getsprd()` reading/patching `Proto` before offsets are verified.

## Immediate Next Steps
1. **Isolate the crash**: Run a minimal test build (or temporarily disable `luau_vm` scan/hook in `main.cpp`) with a trivial `main.luau` (`print("alive")`) to confirm whether `execute.cpp` alone crashes or succeeds.
2. **Verify `ModuleScript` offsets** for `version-70bb79661b974de9`: confirm `ModuleScript::pointer` (bytecode container), `is_core_script`, `state`, and `self` against `Jest` / `PlayerListManager` in memory.
3. **Verify `luau_vm` offsets**: once `execute.cpp` runs `init.luau` and `CoreGui.__coresploit_ipc` resolves, log `find_global_states()` + `is_getsprd_proto()` matches before enabling `hook_proto()`.
4. **Optional**: add a self-contained `CoreGui` UI + FOV circle to `main.luau` once execution and hooking are stable.
