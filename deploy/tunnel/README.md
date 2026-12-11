# Aegis behind a Cloudflare Tunnel

Runs Aegis in front of one or more sites with no open inbound ports. Cloudflare sends each public
hostname through a tunnel to Aegis, and Aegis routes it by `Host` to that site's origin: a container,
a server on your network, or a hosted platform (Cloudflare Pages/Workers, Render, Fly). The console,
Prometheus and the optional Grafana listen only on the address you choose (`AEGIS_LAN_BIND`).

```
visitor ─► Cloudflare ─► tunnel ─► cloudflared ─► aegis:8080 ─► origin for that Host
```

## Set up

1. **Tunnel.** In Cloudflare Zero Trust, create a tunnel (Networks → Tunnels → Cloudflared) and copy
   its token. For every hostname Aegis should front, add a public hostname with service
   `http://aegis:8080`. Cloudflare creates the proxied DNS record.
2. **Checkout.** Clone this repository on the server at the release you want to run. Compose pulls the
   release images `ghcr.io/doppelops/aegis` and `aegis-ui`; set `AEGIS_VERSION` in `.env` to the same
   release (without the leading `v`).
3. **Settings.** `cp deploy/tunnel/env.example deploy/tunnel/.env` and set `TUNNEL_TOKEN`,
   `AEGIS_LAN_BIND`, and a console password (`AEGIS_UI_PASSWORD`) or, on a trusted LAN only,
   `AEGIS_UI_ALLOW_ANONYMOUS=true`. If you open the console by LAN address, list that address in
   `AEGIS_UI_ALLOWED_HOSTS`.
4. **Config.** Copy `aegis.example.yaml` to the config folder (`deploy/tunnel/config/aegis.yaml`, or
   the folder `AEGIS_CONFIG_DIR` names) and give each site a route. Routes are matched in order; keep
   the `*` catch-all last.
5. **Start.** `docker compose -f deploy/tunnel/compose.yml up -d`

The example `aegis.yaml` uses settings added after v0.3.1 (route `enforcement`, `challenge.self_test`).
An older release refuses unknown settings, so until a release includes them, build from the checkout:
`docker compose -f deploy/tunnel/compose.yml -f deploy/tunnel/compose.build.yml up -d --build`.

Signing keys and the console's admin token are generated into the `aegis-data` volume on first start.

To save settings from the console, the config folder must be writable by the container user:
`sudo chown -R 65532:65532 deploy/tunnel/config` (or your `AEGIS_CONFIG_DIR`). Without that, the
console shows settings but a save fails with "config file unavailable or read-only". Editing
`aegis.yaml` by hand works either way.

## Cloudflare (optional, read-only)

Aegis never changes your Cloudflare account. It can read from it, with a token that has only
**Zone: Read**; see the Cloudflare section of [docs/CONFIG.md](../../docs/CONFIG.md).

- **Visitor network (ASN):** add the Request Header Transform Rule described in
  [docs/CONFIG.md](../../docs/CONFIG.md) ("Visitor network") to each domain yourself.
- **Blocking bans at Cloudflare's edge:** Aegis does not do this for you. It can export its bans for
  you to upload; see the Cloudflare section of [docs/CONFIG.md](../../docs/CONFIG.md).

## Adding a site

See [Putting a site behind Aegis](../../docs/ADDING_A_SITE.md). In short:

1. Add a route with `enforcement: shadow`, so the new site is watch-only while the others enforce.
2. Add the hostname to the tunnel.
3. Detach any Pages custom domain or Worker route that still serves the hostname.
4. Run `aegisctl check <host>` (or use the console's check button) to confirm the traffic reaches Aegis.

## Adding Aegis to an existing Docker Compose stack

You do not have to use this folder's `compose.yml`. To put Aegis in front of an app that already has
its own compose file, add these services to it. The points below are the ones that tend to go wrong.

```yaml
networks:
  edge:                          # Aegis and the tunnel or reverse proxy; the app joins it too
    enable_ipv6: false
    ipam:
      config:
        - subnet: 10.213.78.0/24 # fixed, so trusted_proxies below can name it

services:
  aegis-config:                  # seeds the config once, then exits
    image: ghcr.io/doppelops/aegis:${AEGIS_VERSION:-latest}
    command: ["init-config", "--from", "/seed/aegis.yaml", "--out", "/var/lib/aegis/aegis.yaml", "--if-missing"]
    restart: "no"
    volumes:
      - ./aegis.seed.yaml:/seed/aegis.yaml:ro
      - aegis-data:/var/lib/aegis

  aegis:
    image: ghcr.io/doppelops/aegis:${AEGIS_VERSION:-latest}
    command: ["--config", "/var/lib/aegis/aegis.yaml"]
    restart: unless-stopped
    depends_on:
      aegis-config: {condition: service_completed_successfully}
    volumes:
      - aegis-data:/var/lib/aegis
    networks:
      edge:
        aliases: [aegis-edge]    # the name the tunnel or reverse proxy sends traffic to
      default: {}                # the network the app is already on

volumes:
  aegis-data:
```

(Add `aegis-init`, `aegis-admin-token` and `aegis-ui` from this folder's `compose.yml` for signing keys
and the console; they work unchanged.)

- **Seed the config without a helper container.** `aegis init-config --from <seed> --out <file> --if-missing`
  copies the seed to a writable place the first time and does nothing afterwards, so settings saved from
  the console survive a redeploy. The file is created with mode `0600`. The data volume (`/var/lib/aegis`)
  is already owned by the container user; a new named volume mounted at `/etc/aegis` would belong to
  root, and the copy would fail.
- **Check the config before you deploy.** `docker run --rm -v "$PWD/aegis.seed.yaml:/c.yaml:ro" ghcr.io/doppelops/aegis:<version> validate --config /c.yaml`
  reads the file and reports problems without starting anything or touching any key. Add `--strict` to
  treat warnings as errors and `--json` for a machine-readable report.
- **Keep `identity.trusted_proxies` exact.** If the reverse proxy or tunnel shares the app's `default`
  network, a rollback (pointing the proxy back at the app) is instant, but the proxy then reaches Aegis
  from a subnet you did not choose. Give Aegis and the proxy their own network with a fixed IPv4 subnet
  and `enable_ipv6: false` (as `edge` above), point the proxy at the alias (`http://aegis-edge:8080`)
  rather than the service name, and list exactly that subnet in `identity.trusted_proxies`. Anything
  wider lets another container claim to be the proxy and set the client address.
- **A missing console password must not stop your app.** Write the password as
  `AEGIS_UI_PASSWORD: "${AEGIS_UI_PASSWORD:-}"`, not `${AEGIS_UI_PASSWORD:?...}`. With `:?`, a missing
  value makes `docker compose up` fail for the whole stack. With `:-`, only `aegis-ui` refuses to start
  (it will not run without a password unless you set `AEGIS_UI_ALLOW_ANONYMOUS=true` on a trusted LAN),
  and your app and Aegis keep running.
- **Name the console.** Set `AEGIS_UI_INSTANCE_NAME` (for example `shop prod`) and `AEGIS_UI_INSTANCE_ENV`
  (`prod`, `staging`, `dev` or `test`) so the login page, the header and the browser tab say which
  server you are on.

## Upgrading

Set the new `AEGIS_VERSION` in `.env` and check out the same release (for the compose file and the
example config), then `docker compose -f deploy/tunnel/compose.yml up -d`. Config, keys and metrics live
outside the image and are kept. To go back, set the previous version and run the same command.

Running a branch or an unreleased commit: `git checkout <ref>`, then add
`-f deploy/tunnel/compose.build.yml` and `--build` to the command.

## Where to look

| What | Where |
|---|---|
| Console | `http://AEGIS_LAN_BIND:9095` |
| Prometheus | `http://AEGIS_LAN_BIND:9091` |
| Grafana, if turned on (Aegis Edge Overview) | `http://AEGIS_LAN_BIND:3000` |
| Access log | `docker compose -f deploy/tunnel/compose.yml logs -f aegis` |

Grafana is optional: set `COMPOSE_PROFILES=grafana` in `.env` to start it. Aegis and the console work
without it. Its dashboards need no sign-in, and signing in is off until you set `GRAFANA_ADMIN_PASSWORD` in
`.env` (then sign in as `admin`). Prometheus has no sign-in of its own, so keep `AEGIS_LAN_BIND` on a
network you trust.
