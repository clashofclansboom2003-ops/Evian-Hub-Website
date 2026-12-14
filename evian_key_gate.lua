--[[
  EVIAN HUB — Seamless Key Gate Module
  Paste this at the very top of your EvianHub script, and place your
  main EvianHub code inside `local function StartEvianHub() ... end`.
  Never store private tokens or database secrets inside this Lua file.
]]

local API_BASE = "https://evian-hub.onrender.com"
local VALIDATE_URL = API_BASE .. "/api/v1/keys/validate"
local GET_KEY_URL = API_BASE .. "/dashboard"
local SAVED_KEY_FILE = "evian_hub_key.txt"

local HttpService = game:GetService("HttpService")
local Players = game:GetService("Players")
local CoreGui = game:GetService("CoreGui")

local httpRequest = (syn and syn.request) or (http and http.request) or http_request or request

local function safeReadKey()
	if isfile and readfile and isfile(SAVED_KEY_FILE) then
		local ok, data = pcall(readfile, SAVED_KEY_FILE)
		if ok and type(data) == "string" and #data >= 8 then
			return data:gsub("%s+", "")
		end
	end
	return nil
end

local function safeWriteKey(key)
	if writefile then
		pcall(writefile, SAVED_KEY_FILE, key)
	end
end

local function validateKeyWithServer(key)
	if not httpRequest then
		return false, "Executor does not support HTTP requests."
	end
	local player = Players.LocalPlayer
	local sessionId = player and tostring(player.UserId) or "guest"
	local ok, res = pcall(httpRequest, {
		Url = VALIDATE_URL,
		Method = "POST",
		Headers = { ["Content-Type"] = "application/json" },
		Body = HttpService:JSONEncode({
			key = key,
			client_session_id = sessionId,
		}),
	})
	if not ok or not res or not res.Body then
		return false, "Unable to reach Evian Hub server."
	end
	local decodedOk, data = pcall(HttpService.JSONDecode, HttpService, res.Body)
	if not decodedOk or type(data) ~= "table" then
		return false, "Invalid server response."
	end
	return data.valid == true, data.message or data.code or "Validation failed."
end

local function runWithKeyGate(onUnlocked)
	-- 1. Try saved key automatically
	local saved = safeReadKey()
	if saved then
		local valid = validateKeyWithServer(saved)
		if valid then
			onUnlocked()
			return
		end
	end

	-- 2. Titanium Silver Key Prompt UI
	local guiParent = (gethui and gethui()) or CoreGui
	local existing = guiParent:FindFirstChild("EvianHubKeyGate")
	if existing then existing:Destroy() end

	local sg = Instance.new("ScreenGui")
	sg.Name = "EvianHubKeyGate"
	sg.ResetOnSpawn = false
	sg.Parent = guiParent

	local frame = Instance.new("Frame")
	frame.Size = UDim2.fromOffset(380, 230)
	frame.Position = UDim2.new(0.5, -190, 0.5, -115)
	frame.BackgroundColor3 = Color3.fromRGB(28, 30, 33)
	frame.BorderSizePixel = 0
	frame.Parent = sg
	Instance.new("UICorner", frame).CornerRadius = UDim.new(0, 12)

	local stroke = Instance.new("UIStroke", frame)
	stroke.Color = Color3.fromRGB(182, 189, 200)
	stroke.Transparency = 0.75

	local title = Instance.new("TextLabel", frame)
	title.Size = UDim2.new(1, -32, 0, 34)
	title.Position = UDim2.fromOffset(16, 14)
	title.BackgroundTransparency = 1
	title.Text = "EVIAN HUB — Key Verification"
	title.TextColor3 = Color3.fromRGB(255, 255, 255)
	title.Font = Enum.Font.GothamBold
	title.TextSize = 16
	title.TextXAlignment = Enum.TextXAlignment.Left

	local statusLbl = Instance.new("TextLabel", frame)
	statusLbl.Size = UDim2.new(1, -32, 0, 24)
	statusLbl.Position = UDim2.fromOffset(16, 48)
	statusLbl.BackgroundTransparency = 1
	statusLbl.Text = "Paste your key from the Evian Hub dashboard."
	statusLbl.TextColor3 = Color3.fromRGB(182, 189, 200)
	statusLbl.Font = Enum.Font.Gotham
	statusLbl.TextSize = 13
	statusLbl.TextXAlignment = Enum.TextXAlignment.Left

	local box = Instance.new("TextBox", frame)
	box.Size = UDim2.new(1, -32, 0, 40)
	box.Position = UDim2.fromOffset(16, 82)
	box.BackgroundColor3 = Color3.fromRGB(17, 18, 20)
	box.TextColor3 = Color3.fromRGB(255, 255, 255)
	box.PlaceholderText = "EVIAN-XXXX-XXXX-XXXX-XXXX"
	box.PlaceholderColor3 = Color3.fromRGB(130, 138, 150)
	box.Text = ""
	box.Font = Enum.Font.Code
	box.TextSize = 14
	box.ClearTextOnFocus = false
	Instance.new("UICorner", box).CornerRadius = UDim.new(0, 8)

	local getKeyBtn = Instance.new("TextButton", frame)
	getKeyBtn.Size = UDim2.new(0.48, -16, 0, 40)
	getKeyBtn.Position = UDim2.fromOffset(16, 140)
	getKeyBtn.BackgroundColor3 = Color3.fromRGB(38, 41, 46)
	getKeyBtn.Text = "Get Key"
	getKeyBtn.TextColor3 = Color3.fromRGB(229, 233, 239)
	getKeyBtn.Font = Enum.Font.GothamSemibold
	getKeyBtn.TextSize = 14
	Instance.new("UICorner", getKeyBtn).CornerRadius = UDim.new(0, 8)

	local verifyBtn = Instance.new("TextButton", frame)
	verifyBtn.Size = UDim2.new(0.48, -16, 0, 40)
	verifyBtn.Position = UDim2.new(0.52, 0, 0, 140)
	verifyBtn.BackgroundColor3 = Color3.fromRGB(229, 233, 239)
	verifyBtn.Text = "Verify Key"
	verifyBtn.TextColor3 = Color3.fromRGB(17, 18, 20)
	verifyBtn.Font = Enum.Font.GothamBold
	verifyBtn.TextSize = 14
	Instance.new("UICorner", verifyBtn).CornerRadius = UDim.new(0, 8)

	getKeyBtn.MouseButton1Click:Connect(function()
		if setclipboard then
			setclipboard(GET_KEY_URL)
			statusLbl.Text = "Dashboard link copied! Open it to get your key."
		else
			statusLbl.Text = "Visit: " .. GET_KEY_URL
		end
	end)

	verifyBtn.MouseButton1Click:Connect(function()
		local key = (box.Text or ""):gsub("%s+", "")
		if #key < 8 then
			statusLbl.Text = "Please enter a valid key."
			return
		end
		statusLbl.Text = "Verifying key..."
		local ok, msg = validateKeyWithServer(key)
		if ok then
			safeWriteKey(key)
			sg:Destroy()
			onUnlocked()
		else
			statusLbl.Text = msg
		end
	end)
end

-- Example usage:
-- runWithKeyGate(function()
--     -- Your existing EvianHub script starts here
-- end)
