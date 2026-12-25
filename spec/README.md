# Verification

From the repository root, run `export KONG_VERSION="$(cat spec/kong-version)"`
before `pongo lint` and `pongo run` with Docker running. Use a Pongo checkout
that lists 3.9.5 in `assets/kong_CE_versions.ver`. Pongo 2.26.0 rejects this version.
The unit suite mocks the request APIs and uses real OpenResty hashing. Its known-answer
fixture hashes the exact strings `Host,User-Agent,Accept-Language`, `SID`, and `SID=Demo`
without trailing newlines, retaining the first 12 lowercase SHA256 hex digits.

Run `bash spec/integration.sh` separately with Docker and a curl build supporting HTTP/2.
It binds a random loopback port and uses synthetic cookies. It checks ordered and
approximate fingerprints, strict skipping, response debugging, reserved upstream
headers, proxy overrides, XFF handling and rejection of invalid configurations.
The script uses the same [version pin](kong-version) to select `kong:3.9.5-ubuntu`.
Set `KONG_VERSION` to override both suites or `KONG_IMAGE` to override the Docker image. The script removes its container and temporary files.
Run `pongo down` to clean up Pongo.

The GLB cases load the final `config:` block from the [Helm example](../examples/gcp-glb-kongplugin.yaml)
into a DB-less route. Keep that block last and free of Helm expressions. Synthetic
HTTP/1.1 backend requests cover all ignored metadata, the four client protocol values,
custom output names and XFF with and without a pre-existing hop. These checks exercise
Kong locally and do not provision a Google load balancer or Kubernetes cluster.
