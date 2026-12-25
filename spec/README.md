# Verification

From the repository root run `pongo lint` and `pongo run` with Docker running.
The unit suite mocks the request APIs and uses real OpenResty hashing. Its known-answer
fixture hashes the exact strings `Host,User-Agent,Accept-Language`, `SID`, and `SID=Demo`
without trailing newlines, retaining the first 12 lowercase SHA256 hex digits.

Run `bash spec/integration.sh` separately with Docker and a curl build supporting HTTP/2.
It binds a random loopback port and uses synthetic cookies. It checks ordered and
approximate fingerprints, strict skipping, response debugging, reserved upstream
headers, proxy overrides, XFF handling and rejection of invalid configurations.
Set `KONG_IMAGE` to test another Kong image with the same Lua installation path.
The default is `kong:3.9.1-ubuntu`. The script removes its container and temporary files.
Run `pongo down` to clean up Pongo.
