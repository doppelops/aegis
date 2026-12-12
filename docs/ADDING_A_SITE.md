# Putting a site behind Aegis

This guide adds one public hostname to an Aegis that runs behind a Cloudflare Tunnel
([deploy/tunnel](../deploy/tunnel/README.md)). It covers sites you run yourself and sites hosted on
Cloudflare Pages, Cloudflare Workers, Render, Fly or Cloud Run.

A site is behind Aegis only when Cloudflare sends its traffic into the tunnel. If anything else still
answers for the hostname (a Pages custom domain, a Worker route, an old DNS record), visitors skip Aegis
without any error. Step 5 checks for that.

## 1. Add the route (watch-only)

Add a route to `aegis.yaml`, above the `*` catch-all. You can also use **Add site** on the console's Sites
page, where new sites start watch-only. Choose *On a hosting service* for Pages, Workers, Render, Fly or
Cloud Run (it sets `rewrite_host`).

```yaml
server:
  proxy:
    routes:
      - name: shop
        hosts: ["shop.example", "www.shop.example"]
        upstream: "https://shop.pages.dev" # the platform's own address, not the public hostname
        rewrite_host: true                 # needed for Pages, Workers, Render, Fly, Cloud Run
        enforcement: shadow                # watch-only: log what would be challenged, pass everything
```

- **Hosted platforms** pick the site by the `Host` header, so they need `rewrite_host: true`. Without
  it, Cloudflare answers error 1000. Aegis warns about this when it loads the config.
- **A server you run** keeps the visitor's `Host`: leave `rewrite_host` out.
- List each hostname exactly (`shop.example` and `www.shop.example`). `aegisctl check` only checks
  hostnames that are listed in a route.

The file reloads within seconds. Watch the log for `config warning` lines.

## 2. Add the tunnel hostname

In Cloudflare Zero Trust → Networks → Tunnels → your tunnel → Public Hostname, add each hostname with
service `http://aegis:8080`. Cloudflare creates a proxied CNAME to the tunnel. If a DNS record for the
hostname already exists, Cloudflare refuses: delete the old record first and note its value for the
undo step.

## 3. Detach the old hosting from the hostname

The platform must stop answering for the public hostname itself:

| Platform | What to change | Undo |
|---|---|---|
| Cloudflare Pages | Pages project → Custom domains: remove the hostname. The project keeps serving at `name.pages.dev`, which is your `upstream`. | Add the custom domain back. |
| Cloudflare Workers | Worker → Settings → Domains & Routes: delete the routes for the hostname and turn on the `workers.dev` address. Use `https://name.account.workers.dev` as the `upstream`. | Re-add the routes. Turn `workers.dev` back off if it was off. |
| Render, Fly, Cloud Run | Nothing. Keep the platform's own address as the `upstream`. | — |
| Your own server | Point `upstream` at its LAN address and make sure only Aegis can reach it. | — |

## 4. Wait for DNS

The new tunnel record usually applies within a minute. Clear a stale local cache with your OS's DNS
flush command if needed.

## 5. Check that the site is behind Aegis

```
aegisctl check shop.example www.shop.example
```

Or press the check button on the route in the console's Routes page. Aegis fetches
`https://<host>/.well-known/aegis/check` from outside and reports:

- **behind Aegis: yes**: the request went through the tunnel back to this Aegis, matched the expected
  route, and came from a trusted sender.
- **no** names the reason:
  - something else served the hostname (step 2 or 3 is not done);
  - a redirect happened first;
  - a different Aegis answered;
  - no route matches this host;
  - an earlier route caught the host.
- A **trusted: no** warning means `identity.trusted_proxies` does not include the network cloudflared
  connects from, so visitor IPs would be wrong.

`aegisctl status` and the console also show each route's last request time. A route that never gets
traffic is the other sign that the hostname does not reach Aegis.

## 6. Watch, then enforce

With `challenge.self_test: true` (on in the tunnel example), open
`https://shop.example/.well-known/aegis/test` in a browser. It always shows the challenge, even on a
watch-only route. After you pass it, Aegis shows its own "Passed" page. Add `?kind=metarefresh` to see the
no-JavaScript challenge.

While the route is watch-only, Aegis logs `shadow decision` lines and counts `mode="shadow"` in
`aegis_decisions_total` for what it would have challenged or blocked. When that looks right, remove
`enforcement: shadow` from the route, or set it to `enforce`.

## Undo

1. In the tunnel, delete the public hostname.
2. Restore the old DNS record, Pages custom domain or Worker routes (step 3).
3. Delete the route from `aegis.yaml`.
