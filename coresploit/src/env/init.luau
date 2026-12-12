local core_environment = {}
local script_env = getfenv(0)
local global = {}

function global.getgenv()
	return core_environment
end

function global.identifyexecutor()
	return "coresploit", "v3"
end

function global.cloneref(instance)
	return instance
end

function global.clonefunction(fn)
	return fn
end

function global.newcclosure(fn)
	return fn
end

local function ensure_ipc()
	local core_gui = game:GetService("CoreGui")
	local folder = core_gui:FindFirstChild("__coresploit_ipc")
	if not folder then
		folder = Instance.new("Folder")
		folder.Name = "__coresploit_ipc"
		folder.Parent = core_gui
	end

	local function ensure_value(class_name, name)
		local obj = folder:FindFirstChild(name)
		if not obj then
			obj = Instance.new(class_name)
			obj.Name = name
			obj.Parent = folder
		end
		return obj
	end

	local active = ensure_value("IntValue", "Active")
	local aim_x = ensure_value("NumberValue", "AimX")
	local aim_y = ensure_value("NumberValue", "AimY")
	local aim_z = ensure_value("NumberValue", "AimZ")
	return active, aim_x, aim_y, aim_z
end

local ipc_active, ipc_x, ipc_y, ipc_z = ensure_ipc()

function core_environment.__coresploit_set_aim(is_active, dir)
	if is_active and dir then
		ipc_x.Value = dir.X
		ipc_y.Value = dir.Y
		ipc_z.Value = dir.Z
		ipc_active.Value = 1
	else
		ipc_active.Value = 0
	end
end

core_environment._G = core_environment
rawset(script_env, "_G", core_environment)

for name, fn in global do
	core_environment[name] = fn
	rawset(script_env, name, fn)
end
