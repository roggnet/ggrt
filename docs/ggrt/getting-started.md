---
title: Getting Started
weight: 1
---

ggrt has two daemons, a shell and a library:

- **ggrtd** - the router. Runs the rib and every protocol with a `service` block in `ggrt.conf`, in one process.
- **ggbgpd** - BGP and the rib alone, if BGP is all you run. Same `ggrt.conf`, same ggsh. Reads `ggrt.conf`, listens for peers and gRPC, streams to BMP collectors.
- **ggsh** - gg shell. Interactive and scripting client; speaks gRPC to the daemon, which owns and rewrites `ggrt.conf`.
- **ggrt** - Rust library. Runs BGP and the rib inside your own program.

## Run It

```bash
curl -L https://github.com/roggnet/ggrt/releases/latest/download/ggrt-x86_64-linux.tar.gz | tar xz --strip-components=1
cat > ggrt.conf <<'EOF'
service bgp {
  asn 65000
  router-id 1.1.1.1
  listen-addr 0.0.0.0:17900
}
EOF
./ggbgpd --config ggrt.conf &
./ggsh show bgp summary
```

Next, [add a peer](../bgp/configuration.md#peer-block) and [install routes in the kernel](../krib/configuration.md).
