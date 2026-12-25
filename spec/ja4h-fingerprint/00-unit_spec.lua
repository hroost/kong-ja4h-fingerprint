local PLUGIN_NAME = "ja4h-fingerprint"

_G.test_service_headers = {}
_G.test_response_headers = {}
_G.test_headers = {}
_G.test_method = "GET"
_G.test_http_version = 1.1
_G.test_raw_headers = ""

_G.kong = {
  ctx = {
    plugin = {},
  },
  request = {
    get_method = function()
      return _G.test_method
    end,
    get_headers = function()
      return _G.test_headers, _G.test_error
    end,
    get_http_version = function()
      return _G.test_http_version
    end,
  },
  service = {
    request = {
      clear_header = function(name) _G.test_service_headers[name] = nil end,
      set_header = function(name, value)
        _G.test_service_headers[name] = value
      end,
    },
  },
  response = {
    set_header = function(name, value)
      _G.test_response_headers[name] = value
    end,
  },
}

_G.ngx = {
  req = {
    raw_header = function()
      return _G.test_raw_headers
    end,
  },
}

local function load_handler()
  local handler_path = "kong.plugins." .. PLUGIN_NAME .. ".handler"
  package.loaded[handler_path] = nil
  return require(handler_path)
end

local function reset_state()
  _G.test_service_headers = {}
  _G.test_response_headers = {}
  _G.test_error = nil
  _G.test_headers = {}
  _G.test_method = "GET"
  _G.test_http_version = 1.1
  _G.test_raw_headers = ""
  _G.kong.ctx.plugin = {}
end

local function base_config(overrides)
  local config = {
    header_name = "X-JA4H-Fingerprint",
    include_raw = false,
    response_debug_headers = false,
    ignore_headers = nil,
    trim_xff_header_count = 0,
    http_version_custom_header = nil,
  }

  if overrides then
    for key, value in pairs(overrides) do
      config[key] = value
    end
  end

  return config
end

describe(PLUGIN_NAME .. ": unit tests", function()
  local handler

  lazy_setup(function()
    handler = load_handler()
  end)

  before_each(function()
    reset_state()
  end)

  it("matches the complete mixed-case HTTP/1.1 fixture", function()
    _G.test_raw_headers = "Host: example.com\r\nUser-Agent: Test\r\n" ..
      "Accept-Language: da,en;q=0.8\r\nCookie: SID=Demo\r\n"
    handler:access(base_config({ include_raw = true }))
    assert.equals("ge11cn03da00_ea59799162d6_1ff3d5d384d8_d1896c81fadb",
      _G.test_service_headers["X-JA4H-Fingerprint"])
    assert.equals("ge11cn03da00_Host,User-Agent,Accept-Language_SID_SID=Demo",
      _G.test_service_headers["X-JA4H-Fingerprint-Raw"])
  end)

  it("caps only the count and retains every header in the hash input", function()
    for _, n in ipairs({ 0, 1, 9, 10, 99, 100 }) do
      reset_state()
      _G.test_raw_headers = ("X: v\r\n"):rep(n) .. "Cookie: sid=z==; SID=A\r\n"
      handler:access(base_config({ include_raw = true }))
      assert.equals(("ge11cn%02d0000_"):format(math.min(n, 99)) ..
        ("X,"):rep(n):sub(1, -2) .. "_SID,sid_SID=A,sid=z==",
        _G.test_service_headers["X-JA4H-Fingerprint-Raw"])
    end
  end)

  it("includes Cookie-Policy and pads a short primary language on the right", function()
    _G.test_raw_headers = "Cookie-Policy: test\r\nAccept-Language: en;q=0.8\r\n"
    handler:access(base_config({ include_raw = true }))
    assert.equals("ge11nn02en00_Cookie-Policy,Accept-Language__",
      _G.test_service_headers["X-JA4H-Fingerprint-Raw"])
  end)

  it("clears untrusted output when ordered headers are unavailable", function()
    _G.test_http_version = 2
    _G.test_service_headers["X-JA4H-Fingerprint"] = "client"
    _G.test_service_headers["X-JA4H-Fingerprint-Raw"] = "client"
    handler:access(base_config())
    assert.same({ ["X-JA4H-Fingerprint-Quality"] = "unavailable" }, _G.test_service_headers)
  end)

  it("marks sorted fallback and counts duplicate fields", function()
    _G.test_headers = { z = "1", a = { "2", "3" }, cookie = { "A=1", "b=2" } }
    handler:access(base_config({ fallback_mode = "deterministic", include_raw = true }))
    assert.equals("approximate", _G.test_service_headers["X-JA4H-Fingerprint-Quality"])
    assert.equals("ge11cn030000_a,a,z_A,b_A=1,b=2", _G.test_service_headers["X-JA4H-Fingerprint-Raw"])
  end)

  it("skips truncated fallback data", function()
    _G.test_error = "truncated"
    handler:access(base_config({ fallback_mode = "deterministic" }))
    assert.same({ ["X-JA4H-Fingerprint-Quality"] = "incomplete" }, _G.test_service_headers)
  end)

  it("rejects partial protocol matches and excludes proxy metadata", function()
    _G.test_raw_headers = "X-Version: HTTP/20\r\nHost: test\r\n"
    handler:access(base_config({ http_version_custom_header = "X-Version", include_raw = true }))
    assert.equals("ge11nn010000_Host__", _G.test_service_headers["X-JA4H-Fingerprint-Raw"])
  end)

  it("discards supplied raw metadata and avoids retaining raw values by default", function()
    _G.test_raw_headers = "Cookie: SID=Demo\r\nX-JA4H-Fingerprint-Raw: client\r\n"
    _G.test_service_headers["X-JA4H-Fingerprint-Raw"] = "client"
    handler:access(base_config())
    assert.is_nil(_G.test_service_headers["X-JA4H-Fingerprint-Raw"])
    assert.is_nil(_G.kong.ctx.plugin.ja4h_fingerprint_raw)
    assert.matches("^ge11cn000000_", _G.test_service_headers["X-JA4H-Fingerprint"])
  end)

  it("keeps repeated names in their original positions", function()
    _G.test_raw_headers = "Z: one\r\nA: two\r\nZ: three\r\n"
    handler:access(base_config({ include_raw = true }))
    assert.equals("ge11nn030000_Z,A,Z__", _G.test_service_headers["X-JA4H-Fingerprint-Raw"])
  end)

  it("handles empty cookie and referer fields", function()
    _G.test_raw_headers = "Cookie:\r\nReferer:\r\n"
    handler:access(base_config())
    assert.equals("ge11nn000000_000000000000_000000000000_000000000000",
      _G.test_service_headers["X-JA4H-Fingerprint"])
  end)

  it("generates a fingerprint for regular string headers", function()
    _G.test_headers = {
      ["accept-language"] = "en-US,en;q=0.9",
      ["cookie"] = "foo=bar; baz=qux",
      ["referer"] = "https://example.test",
      ["user-agent"] = "curl/8.0",
    }
    _G.test_raw_headers = "Accept-Language: en-US,en;q=0.9\r\nCookie: foo=bar; baz=qux\r\n" ..
      "Referer: https://example.test\r\nUser-Agent: curl/8.0\r\n"

    handler:access(base_config())

    assert.is_string(_G.test_service_headers["X-JA4H-Fingerprint"])
    assert.is_truthy(_G.kong.ctx.plugin.ja4h_fingerprint)
  end)

  it("merges repeated Cookie headers instead of crashing", function()
    _G.test_headers = {
      ["cookie"] = { "foo=bar", "baz=qux" },
      ["user-agent"] = "curl/8.0",
    }
    _G.test_raw_headers = "Cookie: foo=bar\r\nCookie: baz=qux\r\nUser-Agent: curl/8.0\r\n"

    handler:access(base_config({ include_raw = true }))

    assert.is_string(_G.test_service_headers["X-JA4H-Fingerprint"])
    assert.matches("^ge11cn", _G.test_service_headers["X-JA4H-Fingerprint"])
    assert.is_string(_G.test_service_headers["X-JA4H-Fingerprint-Raw"])
    assert.matches("_baz,foo_baz=qux,foo=bar$", _G.test_service_headers["X-JA4H-Fingerprint-Raw"])
  end)

  it("uses the first Accept-Language header when repeated", function()
    _G.test_headers = {
      ["accept-language"] = { "en-US", "nl-NL" },
      ["user-agent"] = "curl/8.0",
    }
    _G.test_raw_headers = "Accept-Language: en-US\r\nAccept-Language: nl-NL\r\nUser-Agent: curl/8.0\r\n"

    handler:access(base_config())

    assert.is_string(_G.test_service_headers["X-JA4H-Fingerprint"])
    assert.matches("3enus_", _G.test_service_headers["X-JA4H-Fingerprint"], 1, true)
  end)

  it("uses the first custom HTTP version header when repeated", function()
    _G.test_headers = {
      ["x-http-version"] = { "HTTP/2", "HTTP/1.1" },
      ["user-agent"] = "curl/8.0",
    }
    _G.test_http_version = 1.1
    _G.test_raw_headers = "X-HTTP-Version: HTTP/2\r\nX-HTTP-Version: HTTP/1.1\r\nUser-Agent: curl/8.0\r\n"

    handler:access(base_config({ http_version_custom_header = "X-HTTP-Version" }))

    assert.matches("^ge20", _G.test_service_headers["X-JA4H-Fingerprint"])
  end)

  it("keeps both XFF lines when one hop remains", function()
    _G.test_headers = {
      ["x-forwarded-for"] = { "1.1.1.1", "2.2.2.2" },
      ["user-agent"] = "curl/8.0",
    }
    _G.test_raw_headers = "X-Forwarded-For: 1.1.1.1\r\nX-Forwarded-For: 2.2.2.2\r\nUser-Agent: curl/8.0\r\n"

    handler:access(base_config({ trim_xff_header_count = 1, include_raw = true }))
    assert.equals("ge11nn030000_X-Forwarded-For,X-Forwarded-For,User-Agent__",
      _G.test_service_headers["X-JA4H-Fingerprint-Raw"])
  end)

  it("trims single-string X-Forwarded-For headers when configured", function()
    _G.test_headers = {
      ["x-forwarded-for"] = "1.1.1.1, 2.2.2.2, 3.3.3.3",
      ["user-agent"] = "curl/8.0",
    }
    _G.test_raw_headers = "X-Forwarded-For: 1.1.1.1, 2.2.2.2, 3.3.3.3\r\nUser-Agent: curl/8.0\r\n"

    handler:access(base_config({ include_raw = true, trim_xff_header_count = 1 }))

    assert.matches("X-Forwarded-For,User-Agent", _G.test_service_headers["X-JA4H-Fingerprint-Raw"], 1, true)
  end)

  it("uses raw request header order for JA4H_b", function()
    _G.test_headers = {
      ["x-test-b"] = "two",
      ["x-test-a"] = "one",
    }
    _G.test_raw_headers = "X-Test-A: one\r\nX-Test-B: two\r\n"

    handler:access(base_config({ include_raw = true }))

    assert.matches("_X-Test-A,X-Test-B_", _G.test_service_headers["X-JA4H-Fingerprint-Raw"], 1, true)
  end)

  it("adds downstream response debug headers when enabled", function()
    _G.test_headers = {
      ["user-agent"] = "curl/8.0",
    }
    _G.test_raw_headers = "User-Agent: curl/8.0\r\n"

    handler:access(base_config({
      include_raw = false,
      response_debug_headers = true,
    }))

    assert.is_string(_G.test_response_headers["X-JA4H-Fingerprint"])
    assert.is_string(_G.test_response_headers["X-JA4H-Fingerprint-Raw"])
  end)

  it("falls back to kong.request.get_headers when raw headers are unavailable", function()
    _G.test_headers = {
      ["accept-language"] = "en-US,en;q=0.9",
      ["cookie"] = "foo=bar",
      ["user-agent"] = "curl/8.0",
    }
    _G.test_raw_headers = ""

    local original_raw_header = _G.ngx.req.raw_header
    _G.ngx.req.raw_header = function()
      error("raw_header unavailable")
    end

    handler:access(base_config({ include_raw = true, fallback_mode = "deterministic" }))

    _G.ngx.req.raw_header = original_raw_header

    assert.is_string(_G.test_service_headers["X-JA4H-Fingerprint"])
    assert.is_string(_G.test_service_headers["X-JA4H-Fingerprint-Raw"])
  end)

  it("excludes ignored headers from header count and JA4H_b", function()
    _G.test_headers = {
      ["x-ignore-me"] = "one",
      ["x-keep-me"] = "two",
      ["user-agent"] = "curl/8.0",
    }
    _G.test_raw_headers = "X-Ignore-Me: one\r\nX-Keep-Me: two\r\nUser-Agent: curl/8.0\r\n"

    handler:access(base_config({
      include_raw = true,
      ignore_headers = { "x-ignore-me" },
    }))

    assert.matches("20000_", _G.test_service_headers["X-JA4H-Fingerprint"], 1, true)
    assert.matches("_X-Keep-Me,User-Agent_", _G.test_service_headers["X-JA4H-Fingerprint-Raw"], 1, true)
    assert.not_matches("_X-Ignore-Me,X-Keep-Me,User-Agent_", _G.test_service_headers["X-JA4H-Fingerprint-Raw"], 1, true)
  end)

  it("removes X-Forwarded-For from JA4H when trimming drops all hops", function()
    _G.test_headers = {
      ["x-forwarded-for"] = "1.1.1.1",
      ["user-agent"] = "curl/8.0",
    }
    _G.test_raw_headers = "X-Forwarded-For: 1.1.1.1\r\nUser-Agent: curl/8.0\r\n"

    handler:access(base_config({
      include_raw = true,
      trim_xff_header_count = 1,
    }))

    assert.matches("10000_", _G.test_service_headers["X-JA4H-Fingerprint"], 1, true)
    assert.matches("_User-Agent_", _G.test_service_headers["X-JA4H-Fingerprint-Raw"], 1, true)
    assert.not_matches("_X-Forwarded-For,User-Agent_", _G.test_service_headers["X-JA4H-Fingerprint-Raw"], 1, true)
  end)

  it("reuses fingerprint from kong.ctx.plugin on repeated access", function()
    _G.test_headers = {
      ["user-agent"] = "curl/8.0",
    }
    _G.test_raw_headers = "User-Agent: curl/8.0\r\n"

    handler:access(base_config({ include_raw = true }))

    local first_fingerprint = _G.test_service_headers["X-JA4H-Fingerprint"]
    local first_raw = _G.test_service_headers["X-JA4H-Fingerprint-Raw"]

    _G.test_service_headers = {}
    _G.test_headers = {
      ["user-agent"] = "different-agent",
      ["x-extra"] = "extra",
    }
    _G.test_raw_headers = "User-Agent: different-agent\r\nX-Extra: extra\r\n"

    handler:access(base_config({ include_raw = true }))

    assert.equals(first_fingerprint, _G.test_service_headers["X-JA4H-Fingerprint"])
    assert.equals(first_raw, _G.test_service_headers["X-JA4H-Fingerprint-Raw"])
  end)
end)
