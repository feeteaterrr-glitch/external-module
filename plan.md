# coresploit — External Luau VM Environment & Criminality Targeting Plan

## 1. Sync & Verify Offsets (`offsets.h`)
- Update `coresploit/src/update/offsets.h` from `NEW OFFSETS/offsets.h` (`version-70bb79661b974de9`):
  - `FakeDataModel::Pointer` (`0x9b1ef88`), `FakeDataModel::RealDataModel` (`0x1f8`)
  - `Instance::Name`, `Instance::Children`, `Instance::ChildrenEnd`
  - `ModuleScript` & `ByteCode` (`ByteCode::Pointer = 0x10`, `ByteCode::Size = 0x28`, `ModuleScript` state/core/bytecode container offsets)
  - `ScriptContext` / `TaskScheduler` / `lua_State` / `global_State` / `Closure` / `Proto` / `TString` offsets
- Reconcile the `lua_State` / `global_State` layout difference between `NEW OFFSETS/offsets.h` and `NEW OFFSETS/luau_structs.cpp` against the live `RobloxPlayerBeta.exe` process before using them:
  - Validate `lua_State::global`, `lua_State::ci`, `global_State::mainthread`, `global_State::allgcopages`, `Proto::debugname`, and any pointer-encoding transforms (`PROTO_DEBUGNAME_ENC`, `TSTRING_HASH_ENC`, etc.).
- Verify `coresploit` attaches cleanly and executes a test `main.luau` via `execute.cpp`.

## 2. External C++ ↔ Luau Environment Bridge
- Add an external host loop in `coresploit/src/main.cpp` (or a dedicated bridge module) after `executor.execute(...)` that polls a lightweight IPC instance under `CoreGui` (e.g. request/response `StringValue` or attributes) so `init.luau` can communicate with C++.
- Expand `coresploit/src/env/init.luau` with the environment primitives needed by Criminality scripts:
  - Pure Luau helpers: `cloneref`, `clonefunction`, `newcclosure`, `getgenv` / `identifyexecutor` (already present).
  - Bridge-backed helpers (handled by the C++ host loop):
    - `game:HttpGet(url)` (optional if UI/libraries are loaded locally instead of remote)
    - `loadstring(source)` (C++ compiles Luau via existing `compile_source` and executes via scratch `ModuleScript` swap)
- Keep `main.luau` self-contained where possible so it does not depend on external HTTP fetches at runtime.

## 3. External Luau VM Walker & Closure Hook (`getgc` / `getSPRD`)
- Add a C++ Luau VM reader/patcher (`src/luau/` or `src/vm/`) using the verified `luau_structs.cpp` / `offsets.h` definitions:
  - Locate the target game `ScriptContext` / `lua_State` (distinct from the CoreScript `lua_State`).
  - Walk `global_State::allgcopages` -> `lua_Page` blocks to enumerate active `Closure` objects (`tt == LUA_TFUNCTION`).
  - Read `Closure->l.p` (`Proto`) and decode `Proto::debugname` / `linedefined` / `source` to match `getSPRD` (line `2226`, `nups = 13`, `Tool.Gun` `ModuleScript`).
  - Read `Closure::l.uprefs[0]` (`upvalue 1`) and resolve its metatable `__index.BulletSettings.Velocity` when present.
- Expose or drive the hook cleanly:
  - Either expose `getgc`, `debug.getinfo`, `debug.getupvalue`, `getrawmetatable`, and `hookfunction` to `init.luau` via the C++ bridge, **or** perform the `getSPRD` `Closure`/`Proto` hook directly from C++ using a compiled replacement `Proto` + shared target `Vector3Value` / `CFrameValue` updated by `getTarget(origin)` in Luau.
  - Ensure `debug.info` / `upvalue` invariants remain consistent and no extra globals are leaked into the game VM.

## 4. Criminality Targeting (`main.luau`)
- Implement `getTarget(origin)` in CoreScript Luau (`main.luau`) following the logic in `example of working script/script.luau`:
  - Filter `Players:GetPlayers()` (skip `LocalPlayer`, `ForceField`, `Downed` attribute, `Humanoid.Health <= 0` or `PlatformStand`).
  - Select `Head` vs `HumanoidRootPart` by headshot chance, check `Camera.CFrame.LookVector` angle (`maxAngleCos`) and `WorldToViewportPoint` distance from cursor/center within FOV.
  - Run `workspace:Raycast` visibility check excluding `CurrentCamera`, `Workspace.Filter`, `Workspace.Debris`, `CollectionService:GetTagged("FromDoorsFolder")`, and `LocalPlayer.Character`.
  - Apply optional velocity prediction (`AssemblyLinearVelocity * ((distance / bulletVelocity) * leadScale)`) and jitter when `getSPRD` is invoked.
- Watch `LocalPlayer.Character` / `ChildAdded` for `Tool` instances containing `Gun` so newly equipped weapons are hooked automatically.

## 5. Build & End-to-End Verification
- Build `coresploit.sln` (x64 Release/Debug) with MSBuild / Visual Studio and resolve any compiler or linker issues.
- Test attachment, `init.luau` initialization, `getSPRD` discovery on an equipped Criminality gun, and live targeting behavior in-game.
