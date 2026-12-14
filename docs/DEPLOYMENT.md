# Deployment

Deploying the proxy and tuning it. Part of the pqcrypta-proxy documentation; the [README](../README.md) is where to start.

## Deployment

### Fleet deploy

`scripts/deploy.sh BINARY NODE...` installs a release binary on each node in
turn (`local`, or an ssh destination). On each it copies the binary beside the
live one and runs it with `--validate` as the service account against that
node's configuration, which loads it and runs the startup security checks as a
real start would. It keeps the live binary as `.prev-<UTC time>`, installs and
restarts, and waits for the node to be active and running this binary's
version, putting the previous binary back if it is not; the first node that
fails stops the run. It builds nothing: build once, on a build host, and give
it the binary. A measurement build (`[measurement build: …]` in `--version`) is
refused.

```bash
cargo build --release --bin pqcrypta-proxy   # on the build host
scripts/deploy.sh target/release/pqcrypta-proxy local node2 node3
scripts/deploy.sh --gate target/release/pqcrypta-proxy local   # then the post-deploy WAF gate
```

### Systemd (Linux)

```bash
# Copy service file
sudo cp packaging/systemd/pqcrypta-proxy.service /etc/systemd/system/

# Enable and start
sudo systemctl enable pqcrypta-proxy
sudo systemctl start pqcrypta-proxy

# View logs
journalctl -u pqcrypta-proxy -f
```

**Restarts without refusing connections.** The proxy takes its listening sockets
from the service manager when it passes them (systemd socket activation). Write
the socket unit from the configuration, the same addresses the listeners bind,
and enable it; the service needs no change, since systemd hands a service the
sockets of the unit with its name:

```bash
sudo pqcrypta-proxy --config /etc/pqcrypta/proxy-config.toml \
  --socket-unit /etc/systemd/system/pqcrypta-proxy.socket
sudo systemctl daemon-reload
sudo systemctl enable --now pqcrypta-proxy.socket
sudo systemctl restart pqcrypta-proxy   # takes the sockets from here on
```

The sockets then outlive the process: while one drains and the next starts,
the kernel completes TCP handshakes into the listen backlog and queues
datagrams, and the next process serves them. Write the unit again when the
listeners change (ports, `bind_address`, the conformance range): a passed
socket no listener takes is reported at startup, and a listener with no passed
socket binds its own as before. QUIC connections still end at a restart (their
state lives in the process); clients open new ones on the same socket.

The connections that queued during a restart reach the new process together,
so the connection-rate limit (`rate_limiting.connection_rate_limit`) waits ten
seconds after the process starts before it counts: one client's queued
connections say nothing about it, and the limit bans on its first offence. The
request-rate limits and the per-address connection limits apply throughout.

### macOS (launchd)

```bash
# Copy plist
cp packaging/macos/com.pqcrypta.proxy.plist ~/Library/LaunchAgents/

# Load service
launchctl load ~/Library/LaunchAgents/com.pqcrypta.proxy.plist
```

### Windows Service

```powershell
# Using NSSM (Non-Sucking Service Manager)
nssm install pqcrypta-proxy "C:\Program Files\pqcrypta-proxy\pqcrypta-proxy.exe"
nssm set pqcrypta-proxy AppParameters "--config C:\ProgramData\pqcrypta\config.toml"
nssm start pqcrypta-proxy
```

## Performance Tuning

### Kernel Parameters (Linux)

```bash
# /etc/sysctl.d/99-pqcrypta.conf
net.core.rmem_max = 26214400
net.core.wmem_max = 26214400
net.core.rmem_default = 1048576
net.core.wmem_default = 1048576
net.ipv4.udp_mem = 65536 131072 262144
```

### Build Optimizations

```bash
# Build with native CPU optimizations
RUSTFLAGS="-C target-cpu=native" cargo build --release
```

### Benchmarking

The throughput comparison against HAProxy, the instructions-per-request A/B
used for optimisation work, and the handshake benchmarks live in
`benchmarks/` as scripts, not `cargo bench` targets; `benchmarks/README.md`
describes the rig and the traps it guards against.
