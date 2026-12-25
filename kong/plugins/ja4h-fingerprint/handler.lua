local encode = require "kong.plugins.ja4h-fingerprint.fingerprint"
local kong, ngx = _G.kong, _G.ngx
local plugin = { PRIORITY = 1000, VERSION = "0.3.0" }

local function normalize(name)
  return (name:lower():gsub("_", "-"))
end

-- Kong replaces configuration objects on reload.
local cache = setmetatable({}, { __mode = "k" })
local function settings(conf)
  if cache[conf] then
    return cache[conf]
  end
  local ignored = {}
  for _, name in ipairs(conf.ignore_headers or {}) do
    ignored[normalize(name)] = true
  end
  local output = normalize(conf.header_name)
  ignored[output], ignored[output .. "-raw"], ignored[output .. "-quality"] = true, true, true
  local custom = conf.http_version_custom_header
  if type(custom) == "string" then
    custom = normalize(custom)
    ignored[custom] = true
  end
  local result = { ignored = ignored, custom = custom }
  cache[conf] = result
  return result
end

local versions = {
  ["1.0"] = "10", ["1.1"] = "11", ["2"] = "20", ["2.0"] = "20",
  ["3"] = "30", ["3.0"] = "30",
}
local detected = { [1] = "10", [1.1] = "11", [2] = "20", [3] = "30" }

local function collect(conf)
  local options = settings(conf)
  local names, cookies = {}, {}
  local data = { method = kong.request.get_method(), ordered_header_names = names }
  local version = kong.request.get_http_version()
  local trim, hops = conf.trim_xff_header_count or 0, 0
  local override

  local function add(name, value)
    local key = normalize(name)
    if key == options.custom and not override then
      override = value
    end
    if key == "cookie" then
      if value ~= "" then
        cookies[#cookies + 1] = value
      end
      return
    elseif key == "referer" then
      data.referer = data.referer or value
      return
    elseif key == "accept-language" then
      data.accept_language = data.accept_language or value
    elseif key == "x-forwarded-for" and trim > 0 then
      for hop in value:gmatch("[^,]+") do
        if hop:find("%S") then
          hops = hops + 1
        end
      end
    end
    if not options.ignored[key] then
      names[#names + 1] = name
    end
  end

  local quality = "ordered"
  local raw
  if version and version < 2 and ngx.req.raw_header then
    local ok, value = pcall(ngx.req.raw_header, true)
    if ok and type(value) == "string" and value ~= "" then
      raw = value
    end
  end
  if raw then
    for line in raw:gmatch("[^\r\n]+") do
      local name, value = line:match("^([^:]+):%s*(.*)$")
      if name then
        add(name, value)
      end
    end
  else
    if conf.fallback_mode ~= "deterministic" then
      return nil, "unavailable"
    end
    local headers, err = kong.request.get_headers(1000)
    if err or not headers then
      return nil, "incomplete"
    end
    quality = "approximate"
    for name, value in pairs(headers) do
      if type(value) == "table" then
        for _, item in ipairs(value) do
          add(name, item)
        end
      else
        add(name, value)
      end
    end
    table.sort(names)
  end

  if trim > 0 and hops <= trim then
    local kept = {}
    for _, name in ipairs(names) do
      if normalize(name) ~= "x-forwarded-for" then
        kept[#kept + 1] = name
      end
    end
    data.ordered_header_names = kept
  end
  data.cookie_header = table.concat(cookies, "; ")
  local code
  if override then
    local token = override:upper():match("^%s*(.-)%s*$")
    code = versions[(token:gsub("^HTTP/", ""))]
  end
  return data, quality, code or detected[version] or "10"
end

function plugin.access(_, conf)
  local ctx = kong.ctx.plugin
  if not ctx.quality then
    local data, quality, version = collect(conf)
    ctx.quality = quality
    if data then
      ctx.ja4h_fingerprint, ctx.ja4h_fingerprint_raw = encode(data, version,
        conf.include_raw or conf.response_debug_headers)
    end
  end

  local upstream = kong.service.request
  local name = conf.header_name
  local fingerprint, raw = ctx.ja4h_fingerprint, ctx.ja4h_fingerprint_raw
  upstream.set_header(name .. "-Quality", ctx.quality)
  if fingerprint then
    upstream.set_header(name, fingerprint)
  else
    upstream.clear_header(name)
  end
  if conf.include_raw and raw then
    upstream.set_header(name .. "-Raw", raw)
  else
    upstream.clear_header(name .. "-Raw")
  end

  -- Explicit debug opt-in exposes complete cookie values, including HttpOnly.
  if conf.response_debug_headers and fingerprint then
    kong.response.set_header(name, fingerprint)
    kong.response.set_header(name .. "-Raw", raw)
  end
end

return plugin
