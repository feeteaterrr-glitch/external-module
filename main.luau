-- e:\coresploit\main.luau
if not game:IsLoaded() then
    game.Loaded:Wait()
end

local Players = game:GetService("Players")
local RunService = game:GetService("RunService")
local UserInputService = game:GetService("UserInputService")
local CollectionService = game:GetService("CollectionService")

local plr = Players.LocalPlayer
local cam = workspace.CurrentCamera
local isMobile = UserInputService.TouchEnabled and not UserInputService.KeyboardEnabled and not UserInputService.MouseEnabled

local genv = getgenv()
if genv.sneeky_silent_aim == nil then genv.sneeky_silent_aim = true end
if genv.sneeky_fov_size == nil then genv.sneeky_fov_size = 120 end
if genv.sneeky_headshot_chance == nil then genv.sneeky_headshot_chance = 22 end
if genv.sneeky_max_angle == nil then genv.sneeky_max_angle = 18 end
if genv.sneeky_wallcheck == nil then genv.sneeky_wallcheck = true end
if genv.sneeky_hitchance == nil then genv.sneeky_hitchance = 70 end

local filter = workspace:FindFirstChild("Filter")
local debris = workspace:FindFirstChild("Debris")
local fdf = CollectionService:GetTagged("FromDoorsFolder")

local rp = RaycastParams.new()
rp.FilterType = Enum.RaycastFilterType.Exclude
rp.IgnoreWater = true

local excludeList = { cam }
if filter then table.insert(excludeList, filter) end
if debris then table.insert(excludeList, debris) end
for _, obj in ipairs(fdf) do
    table.insert(excludeList, obj)
end
local charIdx = #excludeList + 1
local lastChar = nil

local function isVisible(part, origin)
    local char = plr.Character
    if not (char and part) then return false, nil end

    if char ~= lastChar then
        lastChar = char
        excludeList[charIdx] = char
        rp.FilterDescendantsInstances = excludeList
    end

    local dir = part.Position - origin
    local result = workspace:Raycast(origin, dir, rp)
    if not result then
        return true, part.Position
    end
    if result.Instance:IsDescendantOf(part.Parent) then
        return true, result.Position
    end
    return false, nil
end

local function getOrigin(char)
    local tool = char and char:FindFirstChildOfClass("Tool")
    if tool and tool:FindFirstChild("Gun") then
        local muzzle = tool:FindFirstChild("Muzzle", true) or tool:FindFirstChild("FirePart", true) or tool:FindFirstChild("Handle")
        if muzzle and muzzle:IsA("BasePart") then
            return muzzle.Position, true
        end
    end
    local head = char and char:FindFirstChild("Head")
    if head and head:IsA("BasePart") then
        return head.Position, tool ~= nil and tool:FindFirstChild("Gun") ~= nil
    end
    return cam.CFrame.Position, false
end

local function rng(min, max)
    return min + math.random() * (max - min)
end

local function getTarget(origin)
    local fov = genv.sneeky_fov_size or 120
    local headshotChance = genv.sneeky_headshot_chance or 22
    local maxAngleCos = math.cos(math.rad(genv.sneeky_max_angle or 18))
    local wallcheck = genv.sneeky_wallcheck

    local camCFrame = cam.CFrame
    local camPos = camCFrame.Position
    local camLook = camCFrame.LookVector
    local aimCenter = isMobile and (cam.ViewportSize * 0.5) or UserInputService:GetMouseLocation()
    local aimX, aimY = aimCenter.X, aimCenter.Y

    local bestPart, bestPos, bestDist = nil, nil, fov
    for _, player in ipairs(Players:GetPlayers()) do
        if player == plr then continue end

        local char = player.Character
        if not char or char:FindFirstChildOfClass("ForceField") or char:GetAttribute("Downed") then
            continue
        end

        local hum = char:FindFirstChildOfClass("Humanoid")
        if hum and (hum.Health <= 0 or hum.PlatformStand) then
            continue
        end

        local head = char:FindFirstChild("Head")
        local root = char:FindFirstChild("HumanoidRootPart") or char.PrimaryPart
        local tPart = nil
        if head and root then
            tPart = (math.random(1, 100) <= headshotChance) and head or root
        else
            tPart = head or root
        end
        if not tPart then continue end

        local partPos = tPart.Position
        if camLook:Dot((partPos - camPos).Unit) < maxAngleCos then
            continue
        end

        local screenPos, onScreen = cam:WorldToViewportPoint(partPos)
        if not onScreen then continue end

        local dx, dy = screenPos.X - aimX, screenPos.Y - aimY
        local dist = math.sqrt(dx * dx + dy * dy)
        if dist >= bestDist then continue end

        local hitPos = partPos
        if wallcheck then
            local vis, visPos = isVisible(tPart, origin)
            if not vis and root and tPart ~= root then
                vis, visPos = isVisible(root, origin)
                if vis then
                    tPart = root
                end
            end
            if not vis then continue end
            hitPos = visPos or tPart.Position
        end

        bestPart = tPart
        bestPos = hitPos
        bestDist = dist
    end

    return bestPart, bestPos
end

RunService.RenderStepped:Connect(function()
    if not genv.sneeky_silent_aim or not genv.__coresploit_set_aim then
        if genv.__coresploit_set_aim then
            genv.__coresploit_set_aim(false, nil)
        end
        return
    end

    local char = plr.Character
    local origin, hasGun = getOrigin(char)
    if not hasGun then
        genv.__coresploit_set_aim(false, nil)
        return
    end

    local hitChance = genv.sneeky_hitchance or 70
    if math.random(1, 100) > hitChance then
        genv.__coresploit_set_aim(false, nil)
        return
    end

    local targetPart, targetPos = getTarget(origin)
    if not targetPart then
        genv.__coresploit_set_aim(false, nil)
        return
    end

    local aimPoint = (targetPos or targetPart.Position) + Vector3.new(rng(-0.18, 0.18), rng(-0.18, 0.18), rng(-0.18, 0.18))
    local dir = (aimPoint - origin).Unit
    genv.__coresploit_set_aim(true, dir)
end)
