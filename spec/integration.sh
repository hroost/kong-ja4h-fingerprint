#!/usr/bin/env bash
# Run from the repository root with Docker and HTTP/2-capable curl.
set -euo pipefail
KONG_VERSION=${KONG_VERSION:-$(cat spec/kong-version)}
tmp=$(mktemp -d)
container=ja4h-test-$$
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
chmod 755 "$tmp"
cat > "$tmp/kong.yml" <<'YAML'
_format_version: "3.0"
services:
- name: echo
  url: http://127.0.0.1:9999
  routes:
  - name: standard
    paths: [/standard]
    plugins:
    - name: ja4h-fingerprint
  - name: debug
    paths: [/debug]
    plugins:
    - name: ja4h-fingerprint
      config:
        response_debug_headers: true
  - name: proxy
    paths: [/proxy]
    plugins:
    - name: ja4h-fingerprint
      config:
        http_version_custom_header: X-Protocol
        ignore_headers: [X-Proxy]
        trim_xff_header_count: 1
  - name: approx
    paths: [/approx]
    plugins:
    - name: ja4h-fingerprint
      config:
        fallback_mode: deterministic
        include_raw: true
YAML
cat > "$tmp/echo.conf" <<'NGINX'
server {
  listen 127.0.0.1:9999;
  location / {
    return 200 "$http_x_ja4h_fingerprint_quality|$http_x_ja4h_fingerprint|$http_x_ja4h_fingerprint_raw";
  }
}
NGINX
chmod 644 "$tmp"/*
docker run -d --name "$container" -p 127.0.0.1::8443 -v "$tmp:/review:ro" \
  -v "$PWD/kong/plugins/ja4h-fingerprint:/usr/local/share/lua/5.1/kong/plugins/ja4h-fingerprint:ro" \
  -e KONG_DATABASE=off -e KONG_PLUGINS=bundled,ja4h-fingerprint \
  -e KONG_DECLARATIVE_CONFIG=/review/kong.yml -e KONG_NGINX_HTTP_INCLUDE=/review/echo.conf \
  -e KONG_NGINX_WORKER_PROCESSES=1 "${KONG_IMAGE:-kong:${KONG_VERSION}-ubuntu}" >/dev/null
url=https://$(docker port "$container" 8443/tcp)
for _ in {1..30}; do
  if curl -ksf "$url/standard" >/dev/null; then break; fi
  sleep 1
done
trap 'docker logs "$container" 2>&1 | tail -15' ERR
request() {
  curl -kfsS --max-time 10 -D "$tmp/headers" -H 'Host: example.com' -H 'User-Agent: Test' \
    -H 'Accept:' -H 'Accept-Language: da,en;q=0.8' -H 'Cookie: SID=Demo' "$@"
}
expect() {
  if [[ "$1" != "$2" ]]; then
    echo "Expected $1, received $2" >&2
    return 1
  fi
}
golden=ge11cn03da00_ea59799162d6_1ff3d5d384d8_d1896c81fadb
reserved=(-H 'X-JA4H-Fingerprint: client' -H 'X-JA4H-Fingerprint-Raw: client' -H 'X-JA4H-Fingerprint-Quality: client')
expect "ordered|$golden|" "$(request --http1.1 "$url/standard" "${reserved[@]}")"
if grep -qi '^X-JA4H' "$tmp/headers"; then exit 1; fi
expect "ordered|$golden|" "$(request --http1.1 "$url/debug")"
grep -Fiq 'X-JA4H-Fingerprint-Raw: ge11cn03da00_Host,User-Agent,Accept-Language_SID_SID=Demo' "$tmp/headers"
proxy=(-H 'X-Proxy: test' -H 'X-Forwarded-For: 192.0.2.1')
expect "ordered|${golden/ge11/ge30}|" "$(request --http1.1 "$url/proxy" "${proxy[@]}" -H 'X-Protocol: HTTP/3')"
expect "ordered|$golden|" "$(request --http1.1 "$url/proxy" "${proxy[@]}" -H 'X-Protocol: HTTP/30')"
expect 'unavailable||' "$(request --http2 "$url/standard" "${reserved[@]}")"
grep -q '^HTTP/2 200' "$tmp/headers"
body=$(request --http2 "$url/approx" -H 'X-Example: one' -H 'X-Example: two')
expect 'approximate|ge20cn05da00_71414d4206a4_1ff3d5d384d8_d1896c81fadb|ge20cn05da00_accept-language,host,user-agent,x-example,x-example_SID_SID=Demo' "$body"
for field in 'trim_xff_header_count: -1' 'header_name: bad name' 'fallback_mode: unknown'; do
  printf '_format_version: "3.0"\nplugins:\n- name: ja4h-fingerprint\n  config:\n    %s\n' "$field" > "$tmp/invalid.yml"
  chmod 644 "$tmp/invalid.yml"
  if docker exec "$container" kong config parse /review/invalid.yml >"$tmp/error" 2>&1; then
    echo "Accepted invalid $field" >&2
    exit 1
  fi
  grep -q "${field%%:*}" "$tmp/error" || { cat "$tmp/error"; exit 1; }
done
echo 'Kong integration checks passed'
