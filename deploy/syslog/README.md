# Aegis Syslog Sidecar (`deploy/syslog`)

Optional, standalone pure-Go UDP syslog sidecar built from Aegis's own code (zero third-party apps).
It listens for standard Linux netfilter / OpenWrt (`fw4`) / `iptables` / `nftables` firewall drop
lines over UDP, records each external drop in Aegis via `POST /api/v1/events` (`kind: firewall.drop`)
so it shows up live in the Web Console **Events** page and **Activity timeline**, and auto-bans
repeat scanners via `POST /api/v1/decisions`.

## Usage with `deploy/tunnel`

Add `compose.syslog.yml` alongside `compose.yml`:

```bash
docker compose -f deploy/tunnel/compose.yml -f deploy/tunnel/compose.build.yml \
  -f deploy/tunnel/compose.syslog.yml up -d --build
```

Point your router or firewall's remote UDP syslog setting at `${AEGIS_LAN_BIND}:${AEGIS_SYSLOG_PORT:-5514}`
(default port `5514/udp`, LAN-only).

## Settings (environment variables)

- `SYSLOG_LISTEN`: UDP bind address inside the container (default `0.0.0.0:5514`).
- `SYSLOG_ALLOWED_SENDERS`: optional comma-separated IPs/CIDRs allowed to send packets (empty = any sender reaching the LAN-bound port).
- `SYSLOG_NEVER_BAN`: optional comma-separated IPs/CIDRs never auto-banned (private/LAN/loopback IPs are always skipped).
- `SYSLOG_BAN_THRESHOLD`: drops from one external IP inside `SYSLOG_WINDOW` before auto-banning (default `5`; `0` disables auto-bans and logs events only).
- `SYSLOG_WINDOW`: sliding window for `SYSLOG_BAN_THRESHOLD` (default `5m`).
- `SYSLOG_BAN_TTL`: auto-ban duration in Aegis (default `24h`).
  These are automatic bans: your safelists outrank them and they never replace a ban you made.
  Lines logged by other programs (for example `sshd[812]:` or `nginx:`) are ignored; only the
  kernel's and `ulogd`'s drop lines count (lines with no program name count only when the firewall
  fields or a `[prefix]` come right after the header). A ban Aegis does not accept is retried.
- `SYSLOG_IPV6_PREFIX_BITS`: IPv6 sources are counted and banned as a range of this size (default
  `56`). It must equal Aegis's `identity.ipv6_prefix_bits`.
- `SYSLOG_MAX_EVENTS_PER_MIN`: most `firewall.drop` events recorded per minute (default `0`, no cap).
  Drops over the cap still count toward `SYSLOG_BAN_THRESHOLD`, and a drop that triggers a ban is
  always recorded. Set it when router drops would push web events out of event history: history
  keeps at most `events.history.max_events` events, and at 20 drops a minute router drops alone
  reach 100000 in about 3.5 days.
- `SYSLOG_SOURCE_HOST`: label placed in the event's `host` field (default `router`).
- `SYSLOG_SOURCE_ROUTE`: label placed in the event's `route` field (default `router-wan`).

## Limit who can send

UDP syslog has no authentication, and the source address is easy to fake. Anything that can reach
the port can write fake drop lines and get any public address banned. Do both of these:

1. Set `SYSLOG_ALLOWED_SENDERS` to your router's address, for example `192.168.1.1`.
2. Allow only the router to reach the UDP port with a firewall on the Aegis host. Docker's published
   ports bypass UFW, so the rule belongs in the `DOCKER-USER` chain:

   ```bash
   iptables -I DOCKER-USER -p udp -m conntrack --ctorigdstport 5514 --ctdir ORIGINAL \
     ! -s 192.168.1.1 -j DROP
   ```

**Docker may hide the real sender.** Depending on how the port is published, the sidecar can see the
Docker bridge gateway (for example `10.213.77.1`) instead of your router. If drops stop arriving
after you set `SYSLOG_ALLOWED_SENDERS`, the log shows the address it actually sees:
`packet rejected: sender not in SYSLOG_ALLOWED_SENDERS` (at most one warning a minute). If that is
the gateway, allowing it allows every sender, so rely on the host firewall rule instead.
