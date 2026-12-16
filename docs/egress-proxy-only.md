# Egress proxy-only

An app whose manifest asks for it runs in a container that only its proxy process can connect out of. The runtime enforces this, not the app, and attests what it installed.

## The manifest

```json
"network": { "egress": "proxy-only", "proxy_uid": 9400 }
```

- `egress` is `proxy-only` or absent. Anything else refuses the deploy.
- `proxy_uid` is the uid of the app's proxy process. It is required with `proxy-only`, and 0 is refused.
- The control plane refuses the deploy on an enclave whose runtime does not enforce the block (before tdx-v0.2.180), so the block is never silently ignored.
- The runtime refuses the load when it cannot enforce the block: an invalid block, no app port, a health check whose port cannot be read, or a host running with the user-namespace remap.

## What the runtime installs

After the container's task is created and before it starts, the runtime writes these rules into the container's network namespace, reads them back, and starts the task only if the read-back is exactly what it wrote. IPv4 (`<app port>` is the app's port; a second line follows for the health check's port when the manifest names a different one, ports in ascending order):

```
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT DROP [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -s 10.88.0.1/32 -i eth0 -p tcp -m tcp --dport <app port> -j ACCEPT
-A OUTPUT -o lo -j ACCEPT
-A OUTPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A OUTPUT -m owner --uid-owner <proxy_uid> -j ACCEPT
COMMIT
```

IPv6 is the same without the `-s 10.88.0.1/32` line(s). Only the bridge gateway (the platform's own proxy and health checks) can open a connection to the app. Only the proxy uid can open a connection out, DNS included.

## What is attested

- The config Merkle root (OID 5.1) has the leaf `container.network` = `egress=proxy-only` NUL `proxy_uid=<uid>`, present only when the block is set.
- OID 5.3 (Workload Network Egress) is the UTF-8 string `proxy-only sha256:<hex>`, set only by the runtime from what it read back. An app cannot declare it: containers may only declare 5.4.* extensions.

## Recomputing the 5.3 hash

From the manifest (`proxy_uid`, the app port and the health check port):

1. Write the IPv4 and IPv6 rule sets exactly as above, one rule per line, each line ending in `\n`, ports in ascending order.
2. The hex is SHA-256 over: the IPv4 text, one byte `0x00`, the IPv6 text.

That is the normalised read-back: the runtime drops iptables-save's comment lines (they carry a timestamp) and sets every chain counter to `[0:0]`. The text is iptables-save's own canonical form for iptables 1.8.10 (nf_tables), the version in the runtime image. A different iptables in a later image could print the same rules differently; the reference implementation is `Egress.Rules` and `EgressFact` in `internal/network/egress.go`, and the release notes say when that version changes.

Example: `proxy_uid` 9400, app port 10026, no separate health check port. The IPv4 text is the block above with those values, and the IPv6 text is the same without the `-s 10.88.0.1/32` line. The 5.3 value is:

```
proxy-only sha256:fd0a24c1bfd9272d83001a1c5ddfb3e0fcedc6c8c53b31960918ab5eea3b7c94
```

The runtime's tests pin this value (`TestEgressFactDocExample`), so the code and this note cannot drift apart unnoticed.
