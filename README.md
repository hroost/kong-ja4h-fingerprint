# JA4H HTTP Client Fingerprint Plugin

Kong plugin that computes a JA4H fingerprint from the incoming HTTP request and forwards it to the upstream service in a configurable header.

> [!WARNING]
> Both raw output options expose complete cookie values, including session tokens and HttpOnly cookies. `include_raw` sends them upstream. `response_debug_headers` sends them back to the client **even when `include_raw` is false**. Same-origin scripts can read the response header, and caches, traces and logs can retain it. Both options default to false. Use only in isolated debugging with synthetic credentials, disable caching and redact raw headers from logs.

## What It Produces

The plugin generates a JA4H fingerprint in the form:

`JA4H_a_JA4H_b_JA4H_c_JA4H_d`

Where:
- `JA4H_a` is built from method, HTTP version, cookie presence, referer presence, header count, and the first four normalized characters (right-padded with zeros) of the primary `Accept-Language`
- `JA4H_b` is the truncated SHA256 hash of original request header names in request order, preserving case
- `JA4H_c` is the truncated SHA256 hash of sorted case-sensitive cookie names
- `JA4H_d` is the truncated SHA256 hash of sorted cookie name/value pairs

## Important Nuances

Fingerprint values change from 0.3.0. Counts use two digits, language uses the primary tag, and original header and cookie spelling is preserved. Raw output uses `JA4H_a_headerNames_cookieNames_cookiePairs`. Rebuild stored baselines before relying on matches.

- `JA4H_b` is derived from `ngx.req.raw_header(true)` when available, not from iterating `kong.request.get_headers()` with `pairs()`. This is intentional: Lua table iteration does not preserve request header order, while JA4H expects header names in the order they appeared on the wire.
- The plugin parses raw request headers in a single ordered pass when OpenResty exposes them. This is the preferred path in Kong/OpenResty.
- Repeated `Cookie:` headers are merged and then parsed together.
- Repeated singleton-style headers such as `Accept-Language`, `Referer`, and the configured custom HTTP-version header use first-occurrence semantics in both the raw-header path and the fallback `get_headers()` path.
- `ignore_headers` entries are normalized case-insensitively, and `_` / `-` differences are treated as equivalent.
### Collection quality

The upstream `<header_name>-Quality` header identifies how Kong obtained the fingerprint.
Kong overwrites this field and clears client-provided fingerprint and raw fields when output is disabled or skipped.

| Quality | Meaning |
| --- | --- |
| `ordered` | Raw HTTP/1.x header lines were available to Kong. |
| `unavailable` | Strict mode skipped fingerprinting because ordering was unavailable, including native HTTP/2. |
| `approximate` | Deterministic fallback sorted the PDK names and counted the repeated values it received. Original ordering and case cannot be recovered. |
| `incomplete` | The PDK reported an error or truncation at the bounded 1,000-header fallback limit. No fingerprint was sent. |

Requests continue upstream in all four cases. Keep approximate and ordered baselines separate.
A reverse proxy may rewrite headers before Kong receives them. A version override cannot restore the original client header order.
Use fingerprints as a classification signal alongside other controls. Cookie values may change between requests.

## Configuration

Supported plugin config fields are defined in [schema.lua](kong/plugins/ja4h-fingerprint/schema.lua):

- `header_name`: upstream header used to store the JA4H fingerprint
- `http_version_custom_header`: only configure behind a trusted proxy that overwrites this field and blocks direct client access. Accepts 1.0, 1.1, 2, 2.0, 3 or 3.0 with optional HTTP/ prefix. Invalid values use the detected version. The metadata field and all three output names are excluded from the count and hash
- `ignore_headers`: headers excluded from the JA4H header-count and header-name hash
- `trim_xff_header_count`: exclude all XFF fields if the configured count covers every nonempty hop. Otherwise retain all occurrences. IP values are never hashed or rewritten
- `fallback_mode`: `strict` (default) or `deterministic` when ordering is unavailable
- `include_raw`: also sends the raw JA4H components in `<header_name>-Raw`
- `response_debug_headers`: echoes fingerprint headers back in the downstream response

## Google Cloud global external Application Load Balancer

The [KongPlugin Helm template](examples/gcp-glb-kongplugin.yaml) assumes an HTTP/1.1
backend connection from the load balancer to Kong. Set `project` to the Kubernetes
namespace and attach the plugin to the Ingress or Service in that namespace with
`konghq.com/plugins: ja4h-fingerprint`. Adjust the ingress class if needed.

Configure the [backend service custom request header](https://cloud.google.com/load-balancing/docs/https/custom-headers)
`X-Client-Protocol:{client_protocol}`. Have the load balancer overwrite client-provided
metadata and restrict direct access to Kong. The plugin reads this field before
excluding it from the count and hash. An HTTP/3 client can therefore produce
`ge30` for a GET even though Kong receives HTTP/1.1.

The example excludes infrastructure metadata from the fingerprint. Review the list
against the headers your proxy adds. Google [appends two addresses to X-Forwarded-For](https://cloud.google.com/load-balancing/docs/https#x-forwarded-for_header).
With the standard two-hop suffix, Kong omits the field from the fingerprint when
only those addresses are present. If an earlier hop remains, Kong counts the field.
This setting leaves the forwarded addresses untouched.

Read `X-Client-JA4H-FP` and `X-Client-JA4H-FP-Quality` upstream. An `ordered` result
describes the headers Kong received. The load balancer can change casing, combine
fields or remove headers, so compare fingerprints collected through the same path.
The example uses the strict default and leaves both raw output options disabled.

## Running In Kong

The repository contains a LuaRocks package file: [kong-plugin-ja4h-fingerprint-0.3.0-1.rockspec](kong-plugin-ja4h-fingerprint-0.3.0-1.rockspec).

A typical local flow is:

```bash
luarocks make kong-plugin-ja4h-fingerprint-0.3.0-1.rockspec
export KONG_PLUGINS=bundled,ja4h-fingerprint
kong start
```

Then enable the plugin as usual, for example:

```bash
curl -X POST http://127.0.0.1:8001/plugins \
  --data "name=ja4h-fingerprint" \
  --data "config.header_name=X-JA4H-Fingerprint"
```

If you are packaging Kong in a custom image, install the rock during image build and make sure `ja4h-fingerprint` is included in `KONG_PLUGINS`.

## Running In OpenResty

The fingerprinting logic depends on OpenResty request APIs, especially `ngx.req.raw_header(true)`, so the core logic is compatible with OpenResty-style Lua execution.

That said, this repository is packaged as a Kong plugin, not as a standalone OpenResty module with its own `init.lua`, nginx config snippets, or direct `content_by_lua` integration examples. So:

- the parsing logic is runnable in Kong because Kong is built on OpenResty
- it is likely reusable in plain OpenResty with light adaptation
- plain OpenResty usage is not a primary supported entrypoint in this repo today

## Tests

Run from the repository root with Docker, a Pongo checkout supporting Kong 3.9.5 and HTTP/2-capable curl.

```bash
export KONG_VERSION="$(cat spec/kong-version)"
pongo lint
pongo run
bash spec/integration.sh
pongo down
```

[Unit tests](spec/ja4h-fingerprint/00-unit_spec.lua) use OpenResty's SHA256 implementation inside Pongo.
[Integration checks](spec/integration.sh) run a disposable DB-less Kong with a loopback echo upstream.
See the [test guide](spec/README.md) for coverage and version selection.

## License

The source code in this repository is provided under the MIT license. See [LICENSE](LICENSE).

This does not waive or replace the licensing terms that apply to the JA4H / JA4+ algorithm itself. Use of software that implements JA4H may still be subject to FoxIO License 1.1 and any related commercial or OEM licensing requirements from FoxIO.

See also:
- [NOTICE](NOTICE)
- [FoxIO-LLC/ja4 licensing](https://github.com/FoxIO-LLC/ja4?tab=readme-ov-file#licensing)
- [JA4+ FoxIO License](https://github.com/FoxIO-LLC/ja4/blob/main/LICENSE)
