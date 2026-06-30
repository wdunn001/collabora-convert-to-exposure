# Collabora Online — Unauthenticated `convert-to` Exposure Behind Reverse Proxies

A practical security advisory + mitigation guide for a common, easy-to-miss
misconfiguration in self-hosted **Collabora Online / CODE** deployments.

> **TL;DR** When Collabora Online is placed behind a reverse proxy (the standard
> Nextcloud / ownCloud setup), its `convert-to` REST API is frequently reachable
> **unauthenticated from the internet** — because Collabora's built-in IP allowlist
> (`net.post_allow`) checks the *proxy's* address, not the real client. The result is
> a free, public, headless document-conversion service that also exposes the full
> LibreOffice import/parser stack to attacker-supplied files.

This is a **deployment / hardening issue**, not a code vulnerability in Collabora
itself. The behavior of `convert-to` and `post_allow` is documented upstream — this
repo exists to make the proxy-bypass footgun (and its fix) obvious.

---

## Summary

Collabora Online (CODE) ships a `convert-to` REST API for headless document
conversion (`/cool/convert-to/<format>`; older builds: `/lool/convert-to/<format>`).
Access is gated by the `net.post_allow` IP allowlist in `coolwsd.xml`, which by
default permits private and loopback ranges.

`post_allow` matches the **TCP peer address** of the incoming connection. Behind a
reverse proxy, that peer is the **proxy** (a private/container IP), so the allowlist
matches for **every** proxied request — including those that originate from the
public internet. Collabora does **not** consult `X-Forwarded-For` for this check, so
forwarding the real client IP at the proxy does not close the hole.

The interactive editing path (WOPI) is **not** affected: opening/editing a document
still requires a per-session WOPI access token issued by your integrator (Nextcloud,
etc.). This advisory is specifically about the `convert-to` REST API.

## Affected setups

Any internet-reachable CODE instance that is:

1. fronted by a reverse proxy (nginx, Caddy, Traefik, HAProxy, `jwilder/nginx-proxy`,
   a Kubernetes ingress, …) that forwards the `convert-to` path, **and**
2. relying on the default `post_allow` private-range allowlist for protection.

## Impact

- **Resource abuse / DoS** — anyone can consume your CPU/RAM converting arbitrary
  documents; conversion is expensive and trivially parallelized.
- **LibreOffice parser attack surface** — `convert-to` feeds attacker-controlled
  files into the full LibreOffice import stack, historically a rich source of
  memory-safety / RCE CVEs. An open endpoint reaches that surface unauthenticated.
- **Server-side request risks** — depending on `lok_allow` and document features
  (external references, `=WEBSERVICE()`, embedded/remote objects), crafted documents
  can be used to probe internal services.
- **Fingerprinting** — confirms the software and version to scanners.

## Proof of concept

No authentication, no WOPI token:

```bash
# Use a host you OWN or are explicitly AUTHORIZED to test.
TARGET="https://collabora.example.com"
printf 'unauthenticated convert-to probe\n' > poc.txt
curl -sS -o out.pdf -w '%{http_code} %{content_type}\n' \
     -F "data=@poc.txt" "$TARGET/cool/convert-to/pdf"
file out.pdf      # "PDF document" => the endpoint is exposed
```

A `200` response whose body begins with `%PDF-` confirms exposure.
`poc/convert-to-poc.sh` is a self-checking version (tries both `/cool` and `/lool`).

## Why the allowlist doesn't protect you

`coolwsd.xml` (defaults, abridged):

```xml
<net desc="Network settings">
  <post_allow desc="Allow/deny client IP address for POST(REST)." allow="true">
    <host>192\.168\.[0-9]{1,3}\.[0-9]{1,3}</host>
    <host>10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}</host>
    <host>172\.1[6789]\.[0-9]{1,3}\.[0-9]{1,3}</host>
    <host>127\.0\.0\.1</host>
    <!-- ...IPv6-mapped variants... -->
  </post_allow>
</net>
```

`post_allow` evaluates the **socket peer**. With a proxy in front, that peer is the
proxy (e.g. `172.x.x.x`), which matches the allowlist — so the rule passes for an
internet client exactly as it does for a LAN client. There is no per-client
distinction at this layer.

## Mitigation (recommended)

**Block `convert-to` at the reverse proxy.** Interactive editing (WOPI) does not use
it, so a blanket block is safe for typical Nextcloud/ownCloud document editing,
including in-editor "Export / Download as PDF" (that runs inside the authenticated
WOPI session, not via this REST API).

See [`mitigations/`](mitigations/) for drop-in snippets:

- [`mitigations/caddy.snippet`](mitigations/caddy.snippet)
- [`mitigations/nginx.snippet`](mitigations/nginx.snippet)

If you genuinely need `convert-to` from a specific backend, allow **only that
backend's real client IP at the proxy** (deny everyone else there) — do not rely on
Collabora's `post_allow`, which can't see the real client.

## Defense in depth — stopping it entirely

- **Don't expose CODE publicly unless you must.** If only your server-side integrator
  talks to it, keep it on an internal network and never port-forward it.
- **Keep CODE patched** — the real danger behind an open `convert-to` is the
  LibreOffice parser CVE surface.
- **Restrict `lok_allow`** to limit external data sources inside documents.
- **Verify the admin console is auth-gated** — `/browser/dist/admin/admin.html` should
  return `401` (set `username`/`password` for `coolwsd`).
- **WAF / rate-limit** the public endpoint.

> Note: putting a *forward-auth* proxy (Authelia/Authentik/“login page”) in front of
> Collabora does **not** work — it breaks the WOPI protocol and the integrator's
> server-to-server discovery/callbacks. Secure CODE via the WOPI token + `aliasgroup`
> allowlist, and lock down `convert-to` at the proxy as above.

## Responsible use

This material is for **defensive** purposes — understanding and fixing a
misconfiguration. Only test systems you own or are explicitly authorized to assess.

## References

- Collabora Online docs — administration, `coolwsd.xml` `net`/`post_allow`, WOPI, admin console.
- Nextcloud + Collabora community guidance — secure CODE via `aliasgroup` + WOPI
  allowlist; forward-auth in front of CODE is unsupported.

## License

[MIT](LICENSE)
