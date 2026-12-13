# Session Handoff — `e:\coresploit`

## Goal
Implement external silent aim for Roblox **Criminality** (`version-70bb79661b974de9`) in `coresploit` (external C++20 process, no injected DLL).

## Crash Isolation & Key Findings Confirmed
1. **Crash isolated to `execute.cpp` (`ModuleScript` / `ByteCode` offsets)**:
   - Disabling `luau_vm` hooking in `main.cpp` still crashed Roblox immediately on `executor.execute()`, while skipping `executor.execute()` kept Roblox alive with zero crashes.
2. **`ModuleScript` offsets observed on `version-70bb79661b974de9`**:
   - `module_script::self` = `0x8` **confirmed** (`Jest + 0x8 == Jest`, `PlayerListManager + 0x8 == PlayerListManager`).
   - `module_script::pointer` = `0x120` **confirmed** as the bytecode container, **but `offsets::bytecode::pointer` (`0x10`) is wrong**:
     - `Jest + 0x120 -> container`: `[+0x10]=0x0`, `[+0x18]=0x1f7030c0ce0` (heap ptr), `[+0x28]=0x5cf` (size), `[+0x30]=0x5cf` (capacity).
     - `PlayerListManager + 0x120 -> container`: `[+0x10]=0x0`, `[+0x18]=0x1f71cb01e40` (heap ptr), `[+0x28]=0xc3` (size), `[+0x30]=0xcf` (capacity).
     - That layout is an MSVC `std::string` starting at `container + 0x18` (so `bytecode::pointer` is `0x18`, `bytecode::size` is `0x28`).
   - `module_script::is_core_script` (`0x130`) and `module_script::state` (`0x138`) are **stale**: both `Jest` and `PlayerListManager` had `0xd1` at `+0x130` and `0xffffffff00000003` at `+0x138`.
   - Diffs between `Jest` (unrequired) and `PlayerListManager` (required CoreScript) in `+0x100..+0x240`:
     - `+0x100`, `+0x168`, `+0x170`, `+0x178`, `+0x230`, `+0x240`: non-zero on `Jest`, `0x0` on `PlayerListManager`.
     - `+0x128`: `0xe80720072386f901` on `Jest`, `0x1` on `PlayerListManager` (low byte `0x01` in both).
     - `+0x210`: `0xec00080801000000` on `Jest`, `0x10801000000` on `PlayerListManager` (byte `+0x215` differs: `0x08` vs `0x01`).

## Files Modified in This Session
- `coresploit/src/vm/luau_vm.h` — exposed `find_global_states()`, `detected_lua_state_global()`, and `detected_global_state_mainthread()` for read-only diagnostics.
- `coresploit/src/vm/luau_vm.cpp` — added `cached_layout.valid` + primary-layout guard in `scan_and_hook_getsprd()`, and raised minimum `block_size` check to `min_closure_up0_size` (`0x30`) to prevent out-of-bounds reads on small GC blocks.
- `coresploit/src/main.cpp` — currently in **read-only diagnostic mode** (skips `executor.execute()`): dumps `Jest` / `PlayerListManager` `+0x120` container (`+0x18` / `+0x28` / `+0x30`) and runs `find_global_states()` read-only.

## Immediate Next Steps
1. **Run the current read-only diagnostic build** of `coresploit.exe` against `RobloxPlayerBeta.exe` to:
   - Confirm `container + 0x18` reads valid bytecode bytes for `Jest` and `PlayerListManager`.
   - Confirm which `luau_vm` layout (`0x18/0xa8` vs `0x70/0x3e8`) `find_global_states()` detects.
2. **Pinpoint `ModuleScript::is_core_script` and `ModuleScript::state`** (compare `Jest` and `PlayerListManager` against a non-core `ModuleScript` in `ReplicatedStorage` if needed), then update `offsets::bytecode::pointer` (`0x18`), `module_script::is_core_script`, and `module_script::state` in `coresploit/src/update/offsets.h`.
3. **Re-enable `executor.execute()`** in `main.cpp` (with `luau_vm` hooking still disabled) to verify `init.luau` creates `CoreGui.__coresploit_ipc` without crashing.
4. **Verify `luau_vm` `Proto` scan & hook** once `execute()` and IPC are working.
