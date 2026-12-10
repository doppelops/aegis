# ADR-0017: Optional web application firewall (Coraza and the OWASP Core Rule Set)

## Status

Accepted (2026-12-10).

## Context

Aegis decides who is calling: bot scores, challenges, bans. It does not look for attacks inside a
request, such as SQL injection or cross-site scripting. The accepted open standard for that is the
OWASP Core Rule Set (CRS), written in the SecLang rule language.

## Decision

- Use [Coraza](https://github.com/corazawaf/coraza) v3 with the
  [CRS](https://github.com/corazawaf/coraza-coreruleset) v4. Both are OWASP projects, Apache-2.0 and
  pure Go (`CGO_ENABLED=0` still holds). Writing our own rules was not considered.
- Off by default. When on, the default is `mode: observe`: matches are recorded and nothing is
  blocked. `mode: enforce` blocks. A route can set `waf: off | observe | enforce`.
- Watch-only (`shadow`) routes are never blocked.
- Proxy mode only. Forward-auth does not receive the request body.
- It runs last, only on requests that are about to be forwarded, so challenged and banned clients
  cost nothing extra. Responses are not inspected.
- Build tag `aegis_no_waf` leaves both libraries out; such a build refuses `waf.enabled: true`.
- A match is a `request.denied` event with reason `waf:<rule ids>` (mode `shadow` when only
  observed), and is counted in `aegis_waf_requests_total`.
- If the firewall itself fails on a request, the request is let through and counted as `error`,
  like other signal providers.

## Configuration

```yaml
waf:
  enabled: true
  mode: observe              # observe | enforce
  paranoia_level: 1          # 1-4
  exclude_rules: [911100]    # allow PUT, PATCH and DELETE
  request_body_limit: 32768  # bytes of each body to check
  rules_file: /etc/aegis/waf.conf
server:
  proxy:
    routes:
      - name: uploads
        paths: [/upload/*]
        upstream: http://127.0.0.1:3000
        waf: "off"
```

`rules_file` holds your own SecLang rules. It is loaded before the CRS, which is where CRS puts
per-path exclusions (`ctl:ruleRemoveById`); to remove a rule everywhere use `exclude_rules`. Like
other file paths it can only be changed on the server, not from the console.

## Things to know before enforcing

- Watch in `observe` first. The CRS defaults allow only GET, HEAD, POST and OPTIONS (rule 911100),
  so REST APIs need it excluded.
- Only the first `request_body_limit` bytes of a body are checked. The whole body is still
  forwarded, so an attack placed after the limit is not seen. Compressed bodies are not unpacked.
- A body is read up to the limit before it is forwarded. Turn the firewall off on routes that stream
  requests (gRPC, long uploads).
- A request with 1000 or more parameters is refused (rule 200007), because Coraza would not read
  past them.
- Coraza needs a writable temporary directory. In a read-only container mount a `tmpfs` on `/tmp`
  (`deploy/tunnel/compose.yml` does).

## Cost

Measured on a Ryzen AI 9 HX 370, paranoia level 1:

- A request without a body: about 0.4 ms of CPU.
- A body: about 3 ms per KiB (32 KiB about 100 ms, 128 KiB about 450 ms).

So the default body limit is 32 KiB, not the 128 KiB Coraza suggests, and at most half the CPUs
check bodies larger than 4 KiB at the same time; others wait. The binary grows by about 6 MB.
