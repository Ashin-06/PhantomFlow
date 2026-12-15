# Active response

PhantomFlow never blocks by itself. The pipeline and the analysts queue actions. A `tier3`
(or `admin`) analyst approves, rejects or undoes them in the **Response queue** tab or with
the API. Enforcement is off until you set a provider.

| Action | Queue | Enforce |
|---|---|---|
| `block_ip` | yes | yes, with the `nftables` provider (Linux) |
| `sinkhole_domain`, `isolate_host` | yes | no provider yet: approving returns 501 and changes nothing |

## Turn it on

1. Run the API on the Linux host whose traffic you want to filter (a gateway, or one server),
   with `nft` installed and the `CAP_NET_ADMIN` capability. With systemd:

   ```ini
   [Service]
   User=phantomflow
   AmbientCapabilities=CAP_NET_ADMIN
   ```
2. Set in `.env`:

   ```sh
   RESPONSE_PROVIDER=nftables
   RESPONSE_ALLOWLIST=10.0.0.53,10.0.5.0/24   # DNS, database, Redis, the analysts' addresses
   RESPONSE_BLOCK_TTL_S=86400
   ```
3. Restart the API.

## What a block does

- The address goes into a set in PhantomFlow's own table, `inet phantomflow`. Packets from and
  to it are dropped in the input, forward and output hooks. No other table is changed. Look at it
  with `nft list table inet phantomflow`.
- The kernel removes the entry after `RESPONSE_BLOCK_TTL_S`, even if PhantomFlow is down.
- The action is marked `executed` only after the entry was read back from the firewall. Otherwise
  it is `failed`, with the reason.
- For scans, brute force, lateral movement and ransomware the queued target is the source address.
  For the other alerts it is the destination.

## What is refused

- Anything that is not one plain IPv4 or IPv6 address. Ranges are not accepted.
- Loopback, link-local, multicast, reserved and unspecified addresses, also as IPv4-mapped IPv6.
- Addresses of the host itself and the gateways in its routing tables.
- Addresses in `RESPONSE_ALLOWLIST`. If the list has a typo, nothing can be blocked until it is fixed.

## Audit log

Each action is a row in `response_audit`: who approved it and when, when it was executed, when it
expires, who undid it, and any error. The name is the `sub` claim of the analyst's token. The
approval is saved before the firewall is called. A row that is still `pending` but has an approver
means the API stopped in between; use revoke to clear it.

| Call | Role | Result |
|---|---|---|
| `POST /api/response/{alert_id}` | analyst | queues an action; waits up to 24 hours for approval |
| `GET /api/response/queue` | analyst | the latest 100 actions |
| `PATCH /api/response/queue/{audit_id}/approve` | tier3 | applies it |
| `PATCH /api/response/queue/{audit_id}/revoke` | tier3 | rejects a pending action, or removes a block |

## Limits

- Blocks apply only on the host that runs the API. Run one API host per firewall.
- Blocks are kept in the kernel. A reboot or `nft flush ruleset` removes them early, and the audit
  log does not notice.
- Gateways used only by policy routing are not detected. Add them to the allowlist.
- There are no adapters for ipset, Cloudflare, AWS WAF, Suricata or Zeek. A new one is a class with
  the three methods of `EnforcementProvider` in `pipeline/active_response.py`, added to `PROVIDERS`.
