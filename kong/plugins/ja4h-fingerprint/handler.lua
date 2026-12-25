local fingerprint_for = require "kong.plugins.ja4h-fingerprint.fingerprint"
local kong = kong
local string = string
local table = table
local ngx = ngx

local plugin = {
  PRIORITY = 1000,
  VERSION = "0.3.0",
}

local HEADER_LINE_PATTERN = "([^\r\n]+)"
local HEADER_NAME_PATTERN = "^([^:]+):%s*(.*)$"

local function is_header_string(value)
  return type(value) == "string" and value ~= ""
end

local function get_raw_request_headers()
  if ngx and ngx.req and ngx.req.raw_header then
    local ok, raw_headers = pcall(ngx.req.raw_header, true)
    if ok and is_header_string(raw_headers) then
      return raw_headers
    end
  end
end

local function normalize_header_name(header_name)
  return string.lower(header_name):gsub("_", "-")
end

local function first_header_value(value)
  if is_header_string(value) then
    return value
  end

  if type(value) == "table" then
    for i = 1, #value do
      if is_header_string(value[i]) then
        return value[i]
      end
    end
  end
end

local function merge_header_values(value, separator)
  if is_header_string(value) then
    return value
  end

  if type(value) ~= "table" then
    return nil
  end

  local merged = {}
  for i = 1, #value do
    if is_header_string(value[i]) then
      merged[#merged + 1] = value[i]
    end
  end

  if #merged == 0 then
    return nil
  end

  return table.concat(merged, separator)
end

-- Trim X-Forwarded-For header by removing specified number of IPs from the right side
local function trim_xff_header(xff_value, trim_count)
  if not is_header_string(xff_value) or trim_count <= 0 then
    return xff_value
  end

  -- Split by comma, handling both "," and ", " separators
  local ips = {}
  for ip in string.gmatch(xff_value, "([^,]+)") do
    -- Trim whitespace from each IP
    local trimmed_ip = string.match(ip, "^%s*(.-)%s*$")
    if trimmed_ip and trimmed_ip ~= "" then
      ips[#ips + 1] = trimmed_ip
    end
  end

  -- Remove specified number of IPs from the right side
  local total_ips = #ips
  local keep_count = total_ips - trim_count

  if keep_count <= 0 then
    -- If we're trimming more IPs than available, return empty string
    return nil
  end

  -- Reconstruct the header with remaining IPs
  local trimmed_ips = {}
  for i = 1, keep_count do
    trimmed_ips[i] = ips[i]
  end

  return table.concat(trimmed_ips, ",")
end

-- Create a lookup table for ignored headers for performance
local function create_ignored_headers_lookup(ignore_headers)
  if not ignore_headers or #ignore_headers == 0 then
    return {}
  end

  local lookup = {}
  for _, header in ipairs(ignore_headers) do
    if type(header) == "string" then
      local trimmed_header = string.match(header, "^%s*(.-)%s*$")
      if trimmed_header ~= "" then
        lookup[normalize_header_name(trimmed_header)] = true
      end
    end
  end
  return lookup
end

local function collect_request_data_from_raw(conf, ignored_headers_lookup)
  local request_data = {
    method = kong.request.get_method(),
    http_version = kong.request.get_http_version(),
    cookie_header = nil,
    referer = nil,
    accept_language = nil,
    http_version_custom_header = nil,
    ordered_header_names = {},
    header_count = 0,
  }

  local raw_headers = get_raw_request_headers()
  if not is_header_string(raw_headers) then
    return
  end

  local custom_http_version_header
  if conf and is_header_string(conf.http_version_custom_header) then
    custom_http_version_header = normalize_header_name(conf.http_version_custom_header)
  end

  local xff_occurrences = {}

  for line in string.gmatch(raw_headers, HEADER_LINE_PATTERN) do
    local header_name, header_value = string.match(line, HEADER_NAME_PATTERN)
    if header_name then
      local normalized_name = normalize_header_name(header_name)

      if normalized_name == "cookie" then
        if request_data.cookie_header then
          request_data.cookie_header = request_data.cookie_header .. "; " .. header_value
        else
          request_data.cookie_header = header_value
        end

      elseif normalized_name == "referer" then
        if request_data.referer == nil then
          request_data.referer = header_value
        end

      elseif normalized_name == "accept-language" then
        if request_data.accept_language == nil then
          request_data.accept_language = header_value
        end

      elseif normalized_name == "x-forwarded-for" then
        xff_occurrences[#xff_occurrences + 1] = header_value
      end

      if custom_http_version_header and
         normalized_name == custom_http_version_header and
         request_data.http_version_custom_header == nil then
        request_data.http_version_custom_header = header_value
      end

      if normalized_name ~= "cookie" and
         normalized_name ~= "referer" and
         not ignored_headers_lookup[normalized_name] then
        request_data.header_count = request_data.header_count + 1
        table.insert(request_data.ordered_header_names, header_name)
      end
    end
  end

  if #xff_occurrences > 0 then
    request_data.x_forwarded_for = table.concat(xff_occurrences, ", ")
    if conf.trim_xff_header_count and conf.trim_xff_header_count > 0 then
      request_data.x_forwarded_for = trim_xff_header(
        request_data.x_forwarded_for,
        conf.trim_xff_header_count
      )
    end
  end

  if request_data.x_forwarded_for == nil and #xff_occurrences > 0 then
    local filtered_header_names = {}
    local removed = 0
    for i = 1, #request_data.ordered_header_names do
      local name = request_data.ordered_header_names[i]
      if normalize_header_name(name) == "x-forwarded-for" then
        removed = removed + 1
      else
        filtered_header_names[#filtered_header_names + 1] = name
      end
    end
    request_data.ordered_header_names = filtered_header_names
    request_data.header_count = request_data.header_count - removed
  end

  return request_data
end

local function collect_request_data_from_headers(conf, ignored_headers_lookup)
  local headers = kong.request.get_headers()
  local request_data = {
    method = kong.request.get_method(),
    http_version = kong.request.get_http_version(),
    cookie_header = merge_header_values(headers["cookie"], "; "),
    referer = headers["referer"],
    accept_language = first_header_value(headers["accept-language"]),
    ordered_header_names = {},
    header_count = 0,
  }

  if conf and is_header_string(conf.http_version_custom_header) then
    local custom_header_value = headers[normalize_header_name(conf.http_version_custom_header)]
    request_data.http_version_custom_header = first_header_value(custom_header_value)
  end

  local xff_header = merge_header_values(headers["x-forwarded-for"], ", ")
  if xff_header then
    request_data.x_forwarded_for = xff_header
    if conf.trim_xff_header_count and conf.trim_xff_header_count > 0 then
      request_data.x_forwarded_for = trim_xff_header(
        request_data.x_forwarded_for,
        conf.trim_xff_header_count
      )
    end
  end

  request_data.referer = first_header_value(request_data.referer)

  for name, _ in pairs(headers) do
    local normalized_name = normalize_header_name(name)
    if normalized_name ~= "cookie" and
       normalized_name ~= "referer" and
       not ignored_headers_lookup[normalized_name] then
      if normalized_name ~= "x-forwarded-for" or request_data.x_forwarded_for ~= nil then
        request_data.header_count = request_data.header_count + 1
        table.insert(request_data.ordered_header_names, normalized_name)
      end
    end
  end

  return request_data
end

-- Collect all request data once
local function collect_request_data(conf)
  local ignored_headers_lookup = create_ignored_headers_lookup(conf.ignore_headers)

  local request_data = collect_request_data_from_raw(conf, ignored_headers_lookup)
  if request_data then
    return request_data, ignored_headers_lookup
  end

  return collect_request_data_from_headers(conf, ignored_headers_lookup), ignored_headers_lookup
end

-- Get HTTP version code
local function http_version(request_data)
  local version

  -- Use custom header value if available, otherwise use Kong's detection
  if request_data.http_version_custom_header then
    local version_str = string.upper(request_data.http_version_custom_header)
    if string.find(version_str, "HTTP/3") or string.find(version_str, "^3%.0") then
      version = 3.0
    elseif string.find(version_str, "HTTP/2") or string.find(version_str, "^2%.0") then
      version = 2.0
    elseif string.find(version_str, "HTTP/1%.1") or string.find(version_str, "^1%.1") then
      version = 1.1
    elseif string.find(version_str, "HTTP/1%.0") or string.find(version_str, "^1%.0") then
      version = 1.0
    else
      version = 1.0 -- default to HTTP/1.0 for unrecognized formats
    end
  else
    version = request_data.http_version
  end

  if version == 3.0 then
    return '30'
  elseif version == 2.0 then
    return '20'
  elseif version == 1.1 then
    return '11'
  else
    return '10'
  end
end

-- Plugin access phase
function plugin:access(conf)
  -- Check if fingerprint is already calculated by this plugin in current request
  if kong.ctx.plugin.ja4h_fingerprint then
    -- Reuse existing fingerprint
    kong.service.request.set_header(conf.header_name, kong.ctx.plugin.ja4h_fingerprint)

    if conf.include_raw and kong.ctx.plugin.ja4h_fingerprint_raw then
      kong.service.request.set_header(conf.header_name .. "-Raw", kong.ctx.plugin.ja4h_fingerprint_raw)
    end
    return
  end

  -- Calculate fingerprint for first time
  local data = collect_request_data(conf)
  local fingerprint, fingerprint_raw = fingerprint_for(data, http_version(data),
    conf.include_raw or conf.response_debug_headers)

  -- Always store in context for reuse by other plugins/modules
  kong.ctx.plugin.ja4h_fingerprint = fingerprint
  kong.ctx.plugin.ja4h_fingerprint_raw = fingerprint_raw

  -- Set the main fingerprint header
  kong.service.request.set_header(conf.header_name, fingerprint)

  -- Optionally set the raw fingerprint header
  if conf.include_raw then
    kong.service.request.set_header(conf.header_name .. "-Raw", fingerprint_raw)
  end

  -- Set response debug headers
  if conf.response_debug_headers then
    kong.response.set_header(conf.header_name, fingerprint)
    kong.response.set_header(conf.header_name .. "-Raw", fingerprint_raw)
  end
end

return plugin
