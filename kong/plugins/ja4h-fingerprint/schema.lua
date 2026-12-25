local typedefs = require "kong.db.schema.typedefs"

local PLUGIN_NAME = "ja4h-fingerprint"

local schema = {
  name = PLUGIN_NAME,
  fields = {
    { consumer = typedefs.no_consumer },
    { protocols = typedefs.protocols_http },
    { config = {
        type = "record",
        fields = {
          { header_name = typedefs.header_name {
              type = "string",
              default = "X-JA4H-Fingerprint",
              description = "Header name to store the JA4H fingerprint"
          }},
          { http_version_custom_header = typedefs.header_name {
              type = "string",
              description = "Only use with a trusted proxy that overwrites this HTTP version header"
          }},
          { ignore_headers = {
              type = "array",
              elements = typedefs.header_name,
              description = "List of headers to ignore"
          }},
          { trim_xff_header_count = {
              type = "integer",
              default = 0,
              gt = -1,
              description = "Number of X-Forwarded-For IPs to trim " ..
                            "(from the right side). In case of reverse-proxy " ..
                            "in front of the Kong"
          }},
          { fallback_mode = {
              type = "string",
              default = "strict",
              one_of = { "strict", "deterministic" },
              description = "Skip unordered requests or approximate with sorted names"
          }},
          { include_raw = {
              type = "boolean",
              default = false,
              description = "WARNING - forwards complete cookies, including session secrets, in <header_name>-Raw"
          }},
          { response_debug_headers = {
            type = "boolean",
            default = false,
            description = "WARNING - exposes HttpOnly cookies to scripts and caches even when include_raw is false"
          }},
        },
      },
    },
  },
}

return schema
