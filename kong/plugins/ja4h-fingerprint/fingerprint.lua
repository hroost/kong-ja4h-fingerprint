local sha256 = require "resty.sha256"
local str = require "resty.string"

-- No yielding between reset and final. Each worker owns its digest.
local digest = assert(sha256:new(), "SHA256 initialization failed")
local function hash(value)
  if value == "" then
    return "000000000000"
  end
  assert(digest:reset() and digest:update(value), "SHA256 update failed")
  return str.to_hex(assert(digest:final(), "SHA256 final failed")):sub(1, 12)
end

local function language(value)
  local primary = (value or ""):match("^[^,;]*")
  return (primary:lower():gsub("[^a-z0-9]", "") .. "0000"):sub(1, 4)
end

local function cookies(header)
  local names, pairs_list = {}, {}
  for part in (header or ""):gmatch("[^;]+") do
    local pair = part:match("^%s*(.-)%s*$")
    if pair ~= "" then
      names[#names + 1] = pair:match("^[^=]*")
      pairs_list[#pairs_list + 1] = pair
    end
  end
  table.sort(names)
  table.sort(pairs_list)
  return table.concat(names, ","), table.concat(pairs_list, ",")
end

return function(data, version, raw)
  local headers = table.concat(data.ordered_header_names, ",")
  local names, values = cookies(data.cookie_header)
  local prefix = string.format("%s%s%s%s%02d%s",
    data.method:sub(1, 2):lower(), version,
    data.cookie_header and data.cookie_header ~= "" and "c" or "n",
    data.referer and data.referer ~= "" and "r" or "n",
    math.min(#data.ordered_header_names, 99), language(data.accept_language))
  local result = table.concat({ prefix, hash(headers), hash(names), hash(values) }, "_")
  if raw then
    return result, table.concat({ prefix, headers, names, values }, "_")
  end
  return result
end
