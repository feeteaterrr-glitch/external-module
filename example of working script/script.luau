if not game:IsLoaded() then game.Loaded:Wait(); end;

local cloneref = cloneref or function(i: Instance) return i; end;
local clonefunction = clonefunction or function(f: (...any) -> ...any) return f; end;
local newcclosure = newcclosure or clonefunction;
local executor = identifyexecutor and identifyexecutor() or "Your executor";
local SG = loadstring(game:HttpGet("https://sneekysscripts.uk/Scripts/NOTIFICATION_LIBRARY/main.luau"))();
local unpack = loadstring(game:HttpGet("https://sneekysscripts.uk/Scripts/UNPACK_LIBRARY/main.luau"))();

if not (hookfunction and getgc and debug.getupvalue and getrawmetatable and require) then
    local err = executor .. " is missing " .. (not hookfunction and "hookfunction " or "") .. (not getgc and "getgc " or "") .. (not getrawmetatable and "getrawmetatable " or "") .. (not debug.getupvalue and "debug.getupvalue " or "") .. (not require and "require" or "");
    SG["error"](err);
    return error(err);
end;

local RS: ReplicatedStorage = cloneref(game:GetService("ReplicatedStorage"));
local Players: Players = cloneref(game:GetService("Players"));
local UIS: UserInputService = cloneref(game:GetService("UserInputService"));
local CS: CollectionService = cloneref(game:GetService("CollectionService"));

local plr = Players.LocalPlayer;
local cam = workspace.CurrentCamera;

local isMobile = UIS.TouchEnabled and not UIS.KeyboardEnabled and not UIS.MouseEnabled;

--[[local s, lg = pcall(require, RS.NewModules.Shared.Extensions.LoadGun);
if not s then
    return SG["warn"](executor .. " returned an error while trying to require RS.NewModules.Shared.Extensions.LoadGun:\n" .. lg);
end;]]

local filter, debris, fdf = workspace:FindFirstChild("Filter"), workspace:FindFirstChild("Debris"), CS:GetTagged("FromDoorsFolder");
if not (filter and debris and fdf and #fdf > 0) then
    local err = "Script needs updating";
    SG["error"](err);
    return;
end;

local rp = RaycastParams.new();
rp.FilterType = Enum.RaycastFilterType.Exclude;
rp.IgnoreWater = true;
local t = {cam, filter, debris, unpack(fdf)};
local idx = #t+1;

local lastChar: Model?;
local isVisible = function(part: BasePart, origin: Vector3): (boolean, Instance?, Vector3?)
    local char = plr.Character;
    if not (char and part) then return false, nil, nil; end;

    if char ~= lastChar then
        lastChar = char;
        t[idx] = char;
        rp.FilterDescendantsInstances = t;
    end;

    local dir = part.Position - origin;
    local r: RaycastResult = workspace:Raycast(origin, dir, rp);
    if not r then return true, nil, nil; end;

    if r.Instance:IsDescendantOf(part.Parent) then
        return true, r.Instance, r.Position;
    end;

    return false, r.Instance, r.Position;
end;

local rng = function(min: number, max: number): number
    return min + math.random() * (max - min);
end;

local lastTargetTime = 0;
local lastTargetOrigin = Vector3.zero;
local lastTargetPart: BasePart? = nil;
local lastTargetPos: Vector3? = nil;

local getTarget = function(origin: Vector3)
    if not getgenv().sneeky_silent_aim then return nil; end;

    local now = os.clock();
    if (now - lastTargetTime) < 0.016 and (origin - lastTargetOrigin).Magnitude < 4 then
        if not lastTargetPart or lastTargetPart.Parent then
            return lastTargetPart, lastTargetPos;
        end;
    end;
    local fov = getgenv().sneeky_fov_size or 120;
    local headshotChance = getgenv().sneeky_headshot_chance or 22;
    local maxAngleCos = math.cos(math.rad(getgenv().sneeky_max_angle or 18));
    local wallcheck = getgenv().sneeky_wallcheck;
    local cPart, cPos, cDistance = nil, nil, fov;

    local camCFrame = cam.CFrame;
    local camPos = camCFrame.Position;
    local camLook = camCFrame.LookVector;
    local aimCenter = isMobile and (cam.ViewportSize * 0.5) or UIS:GetMouseLocation();
    local aimX, aimY = aimCenter.X, aimCenter.Y;

    for _, player: Player in next, Players:GetPlayers() do
        if player == plr then continue; end;

        local char = player.Character;
        if not char or char:FindFirstChildOfClass("ForceField") or char:GetAttribute("Downed") then continue; end;
        local hum = char:FindFirstChildOfClass("Humanoid");
        if hum and (hum.Health <= 0 or hum.PlatformStand) then continue; end;

        local head = char:FindFirstChild("Head");
        local root = char:FindFirstChild("HumanoidRootPart") or char.PrimaryPart;
        local tPart: BasePart?;
        if head and root then
            tPart = (math.random(1, 100) <= headshotChance) and head or root;
        else
            tPart = head or root;
        end;
        if not tPart then continue; end;

        local partPos = tPart.Position;
        if camLook:Dot((partPos - camPos).Unit) < maxAngleCos then continue; end;

        local pos, onScreen = cam:WorldToViewportPoint(partPos);
        if not onScreen then continue; end;

        local dx, dy = pos.X - aimX, pos.Y - aimY;
        local distance = math.sqrt(dx * dx + dy * dy);
        if distance >= cDistance then continue; end;

        local tPos;
        if wallcheck then
            local v, _, ntPos = isVisible(tPart, origin);
            if not v and root and tPart ~= root then
                v, _, ntPos = isVisible(root, origin);
                if v then
                    tPart = root;
                end;
            end;
            if not v then continue; end;
            tPos = ntPos;
        end;

        cPart, cPos = tPart, tPos;
        cDistance = distance;
    end;

    lastTargetTime = now;
    lastTargetOrigin = origin;
    lastTargetPart = cPart;
    lastTargetPos = cPos;

    return cPart, cPos;
end;

local uiChunk = loadstring(game:HttpGet("https://sneekysscripts.uk/Scripts/UIs/silent_aim.luau"));
if uiChunk then
    local noop = function() end;
    local dummyMeta = {
        __index = function() return noop; end,
    };
    local fakeDrawing = {
        new = function()
            return setmetatable({
                Visible = false,
                Radius = 0,
                Thickness = 1,
                Transparency = 1,
                Color = Color3.new(1, 1, 1),
                Position = Vector2.zero,
                From = Vector2.zero,
                To = Vector2.zero,
                NumSides = 0,
                Filled = false,
                Text = "",
                Size = 14,
                Center = false,
                Outline = false,
                Remove = noop,
                Destroy = noop,
            }, dummyMeta);
        end,
        Fonts = Drawing and Drawing.Fonts or { UI = 0, System = 1, Plex = 2, Monospace = 3 },
    };

    local genv = getgenv and getgenv() or nil;
    local oldGenvDrawing = genv and genv.Drawing or nil;
    if genv then
        genv.Drawing = fakeDrawing;
    end;
    if setfenv then
        local env = setmetatable({ Drawing = fakeDrawing }, { __index = getfenv(0) });
        pcall(setfenv, uiChunk, env);
    end;

    local ok, err = pcall(function()
        uiChunk()(getgenv().sneeky_fov_size or 120, getTarget, true);
    end);
    if genv then
        genv.Drawing = oldGenvDrawing;
    end;
    if not ok then
        error(err);
    end;
end;

local fcache = {};
local hook = function()
    for _, v in next, getgc() do
        if type(v) == "function" then
            local info = debug.getinfo(v);
            if info.name == "getSPRD" --[[and info.currentline == 2226]] and not fcache[v] then
                local s3, config = pcall(debug.getupvalue, v, 1);
                if s3 and config then
                    fcache[v] = true;
                    local ok, speed = pcall(function()
                        return rawget(rawget(rawget(getrawmetatable(config), "__index"), "BulletSettings"), "Velocity");
                    end);
                    speed = (ok and type(speed) == "number" and speed > 0) and speed or nil;

                    local rep = newcclosure(function(origin, __, ...)
                        local hitChance = getgenv().sneeky_hitchance or 70;
                        if math.random(1, 100) <= hitChance then
                            local c, pos = getTarget(origin);
                            if c then
                                local aimPoint = pos or c.Position;
                                local jitter = Vector3.new(rng(-0.18, 0.18), rng(-0.18, 0.18), rng(-0.18, 0.18));
                                aimPoint = aimPoint + jitter;
                                if speed then
                                    local leadScale = rng(0.88, 0.98);
                                    aimPoint = aimPoint + c.AssemblyLinearVelocity * (((origin - aimPoint).Magnitude / speed) * leadScale);
                                end;
                                return (aimPoint - origin).Unit;
                            end;
                        end;
                        return (__ - origin).Unit;
                    end);
                    fcache[rep] = true;
                    local old = hookfunction(v, rep);
                    if old then
                        fcache[old] = true;
                    end;
                end;
            end;
        end;
    end;
end;

local c: RBXScriptConnection?;
local cache: {[Tool]: boolean} = {};
local setup = function(char)
    if c then c:Disconnect(); c = nil; end;
    table.clear(cache);
    c = char.ChildAdded:Connect(function(child)
        if child.ClassName == "Tool" and child:FindFirstChild("Gun") and not cache[child] then
            cache[child] = true;
            task.delay(1, hook);
        end;
    end);

    local gun = char:FindFirstChildOfClass("Tool");
    if gun and gun:FindFirstChild("Gun") and not cache[gun] then
        cache[gun] = true;
        task.delay(1, hook);
    end;
end;

if plr.Character then
    task.spawn(setup, plr.Character);
end;

plr.CharacterAdded:Connect(setup);

SG["success"]("Silent aim successfully executed!\nIf you have any issues press F9 or type /console in chat and then send me a screenshot of the console.");
