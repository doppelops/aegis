# Live end-to-end tests

Real `aegis`, real `aegis-ui` and a tiny local origin, all on free `127.0.0.1` ports, driven by headless
Chromium through the Console. Nothing leaves the machine. The site (`mysite.test`) uses a **non-default
profile** on purpose: a Console control that only works on `profiles.default` fails here.

```
make test-e2e                              # builds what it needs, then runs
E2E_BROWSER_CHANNEL=chrome make test-e2e   # use an installed Google Chrome (no download)
E2E_INSTALL_BROWSER=1 make test-e2e        # fetch Playwright's Chromium first (CI)
E2E_KEEP_LOGS=1 make test-e2e              # keep the temp folder with aegis.log / aegis-ui.log
```

`tests/full-loop.spec.ts` holds seven scenarios in order (they share one running Aegis):
Datacenter action, real proof of work in the browser, a deny rule, MCP calls (JSON refusals, the Agent
endpoints preset), Watch only vs Enforce, an errors-free pass over every Console page, and the User-Agent and Referer on Events.

`tests/plugins.spec.ts` covers the Add-ons page. Plain `aegis` has no plugin panels, so its Console must
show no Add-ons item. A second Aegis, `bin/aegis-e2e-panels` (built from `tests/e2e/panelplugin`, one
demo panel, not shipped), runs with its own `aegis-ui`. There a setting is changed, saved, and still saved
after a reload, and an action asks first, then shows its answer.
