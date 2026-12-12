if not game:IsLoaded() then
    game.Loaded:Wait()
end

local RS = game:GetService("ReplicatedStorage")
local Players = game:GetService("Players")
local plr = Players.LocalPlayer

print("=== [1] Checking ReplicatedStorage.NewModules ===")
local newModules = RS:FindFirstChild("NewModules")
if newModules then
    local ext = newModules:FindFirstChild("Shared")
        and newModules.Shared:FindFirstChild("Extensions")
    local loadGun = ext and ext:FindFirstChild("LoadGun")
    if loadGun and loadGun:IsA("ModuleScript") then
        local ok, res = pcall(require, loadGun)
        print("LoadGun require:", ok, typeof(res))
        if ok and type(res) == "table" then
            for k, v in pairs(res) do
                print("  LoadGun[" .. tostring(k) .. "] =", typeof(v))
            end
        end
    else
        print("LoadGun ModuleScript not found under NewModules.Shared.Extensions")
    end

    print("--- Scanning ModuleScripts under NewModules for getSPRD / Gun ---")
    for _, inst in ipairs(newModules:GetDescendants()) do
        if inst:IsA("ModuleScript") then
            local n = inst.Name:lower()
            if n:find("gun") or n:find("sprd") or n:find("spread") or n:find("bullet") or n:find("weapon") then
                local ok, res = pcall(require, inst)
                print("Module:", inst:GetFullName(), "| require:", ok, typeof(res))
                if ok and type(res) == "table" then
                    for k, v in pairs(res) do
                        if tostring(k):lower():find("sprd") or tostring(k):lower():find("fire") or tostring(k):lower():find("bullet") or tostring(k):lower():find("load") then
                            print("    key:", tostring(k), "=", typeof(v))
                        end
                    end
                end
            end
        end
    end
else
    print("ReplicatedStorage.NewModules not found")
end

print("=== [2] Checking equipped Tool (Gun) descendants ===")
local char = plr.Character
if char then
    local tool = char:FindFirstChildOfClass("Tool")
    if tool then
        print("Equipped Tool:", tool:GetFullName())
        for _, d in ipairs(tool:GetDescendants()) do
            if d:IsA("LuaSourceContainer") then
                print("  Script:", d.ClassName, d:GetFullName())
            end
        end
    else
        print("No Tool equipped in Character (equip a gun and re-run if needed)")
    end
else
    print("No Character")
end

print("=== [3] Scanning getgc() for getSPRD ===")
if not getgc then
    warn("getgc not available in this executor")
    return
end

local found = 0
for _, v in next, getgc() do
    if type(v) == "function" then
        local info = debug.getinfo(v)
        if info and info.name == "getSPRD" then
            found += 1
            local envOk, env = pcall(getfenv, v)
            local scr = (envOk and type(env) == "table") and env.script or nil
            print(string.format(
                "[getSPRD #%d] source=%s | line=%s | nups=%s | script=%s",
                found,
                tostring(info.short_src or info.source),
                tostring(info.linedefined),
                tostring(info.nups),
                scr and (scr.ClassName .. ":" .. scr:GetFullName()) or "nil"
            ))

            local upOk, up1 = pcall(debug.getupvalue, v, 1)
            print("  upvalue(1):", upOk, typeof(up1))
            if upOk and type(up1) == "table" then
                local mt = getrawmetatable and getrawmetatable(up1) or getmetatable(up1)
                if type(mt) == "table" and type(rawget(mt, "__index")) == "table" then
                    local idx = rawget(mt, "__index")
                    print("  upvalue(1).__index keys:")
                    for k, val in pairs(idx) do
                        print("    ", tostring(k), "=", typeof(val))
                    end
                end
            end
        end
    end
end

if found == 0 then
    print("No getSPRD functions found in GC (make sure a gun is equipped/fired first)")
end
print("=== Probe complete ===")
