# Environment Notes

**Date:** 2026-09-20
**Environment:** macOS `26.0.1` (Mac, running Burp Suite + this session's tooling) ↔ Kali GNU/Linux Rolling `2026.1` (`192.168.100.11`, hosts the Juice Shop Docker container on port 3000), same LAN.

## Burp → local-network reachability

**Observed behavior:** Burp's `send_http1_request` MCP tool cannot reach `192.168.100.11:3000` (Kali's LAN IP) — repeated calls return `httpResponse=null` with no error message. This happens even though:
- `curl` from this same Mac to `http://192.168.100.11:3000/` succeeds (`200 OK`).
- Real Firefox browser traffic on the Kali box itself, proxied through this same Burp instance and visible in Burp's own Proxy HTTP history, also fails to reach `192.168.100.11:3000` (logged as `<no response>` for every request to that host, including plain `GET /`).
- `send_http1_request` calls do not appear in Burp's Proxy HTTP history at all (confirmed via `get_proxy_http_history_regex`) — that tool uses Burp's own outbound HTTP client, bypassing the intercepting proxy listener entirely, so this isn't a proxy-listener-configuration problem.

**Confirmed working workaround:** an SSH local port-forward from the Mac to Kali, then point Burp at the Mac's own loopback instead of the LAN IP:
```
ssh -N -L 13000:localhost:3000 kali
```
Then issue Burp requests against `http://127.0.0.1:13000` (`targetHostname: "127.0.0.1"`, `targetPort: 13000`, `usesHttps: false`). This has been used successfully multiple times in this session — real `200`/`401`/`403` responses came back immediately once routed through the tunnel, vs. `null` every time against the direct LAN IP.

**Suspected root cause:** macOS Local Network Privacy permission not granted to the Java/Burp process. Burp (a Java application) is not listed under System Settings → Privacy & Security → Local Network, and no permission prompt appears on launch to request it — consistent with macOS silently denying local-subnet (`192.168.x.x`) connections from an app that was never granted (or never prompted for) that permission, while loopback (`127.0.0.1`) traffic is unaffected since it isn't gated by that same permission.

**Ruled out as the cause (checked via Burp's own settings, this session):** upstream proxy (`servers: []`, unconfigured at both user and project level), SOCKS proxy (`use_proxy: false`), and DNS/hostname-resolution overrides (`hostname_resolution: []`, `lookup_policy: "use_system_default"`) are all clean defaults — nothing in Burp's own network configuration is redirecting or blocking traffic to `192.168.100.11`. This is consistent with (not proof of) the root cause being outside Burp's own settings, at the OS sandboxing layer.

**Rule:** Burp's request tools reach Kali-hosted targets only via SSH tunnel to `127.0.0.1:<port>`, not direct LAN IP.
