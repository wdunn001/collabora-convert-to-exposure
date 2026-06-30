# Collabora Online — Unauthenticated REST Endpoint Exposure Behind Reverse Proxies

A practical security advisory + mitigation guide for a common, easy-to-miss
misconfiguration in self-hosted **Collabora Online / CODE** deployments.

> **TL;DR** When Collabora Online is placed behind a reverse proxy (the standard
> Nextcloud / ownCloud setup), a whole **family** of its REST endpoints —
> `convert-to`, `extract-link-targets`, `get-thumbnail`, `render-search-result` — is
> frequently reachable **unauthenticated from the internet**, because Collabora's
> built-in IP allowlist (`net.post_allow`) checks the *proxy's* address, not the real
> client. The result is a free, public, headless document-processing service that
> feeds attacker-supplied files into the full LibreOffice import/parser stack. The two
> *practically reachable* risks are **DoS amplification** and **unauthenticated
> internal SSRF**; parser memory-corruption → RCE is real but gated by the sandbox.

This is a **deployment / hardening issue**, not a code vulnerability in Collabora
itself. The behavior of these endpoints and `post_allow` is documented upstream —
this repo exists to make the proxy-bypass footgun (and its fix) obvious.

---

## Summary

Collabora Online (CODE) ships several REST endpoints for headless document
processing. The best known is `convert-to` (`/cool/convert-to/<format>`; older
builds: `/lool/convert-to/<format>`), but it is **one of a family** that share the
same gate. Access is controlled by the `net.post_allow` IP allowlist in
`coolwsd.xml`, which by default permits private and loopback ranges.

`post_allow` matches the **TCP peer address** of the incoming connection. Behind a
reverse proxy, that peer is the **proxy** (a private/container IP), so the allowlist
matches for **every** proxied request — including those that originate from the
public internet. Collabora does **not** consult `X-Forwarded-For` for this check, so
forwarding the real client IP at the proxy does not close the hole.

The interactive editing path (WOPI) is **not** affected: opening/editing a document
still requires a per-session WOPI access token issued by your integrator (Nextcloud,
etc.). This advisory is about the unauthenticated REST family, not WOPI.

## Does this affect Microsoft 365 / OneDrive? (and how WOPI direction works)

**No.** These endpoints are **Collabora/LibreOffice-Online–specific** (`coolwsd`).
`convert-to`, `extract-link-targets`, `get-thumbnail`, `render-search-result` and the
`/cool/*` + `/lool/*` path prefixes do **not** exist in Microsoft's Office for the web
/ Office Online Server / OneDrive / SharePoint. Microsoft's hosted services are not
reachable for "convert-to" abuse this way, and **blocking these paths at your proxy
cannot break Microsoft 365 / OneDrive interop** — there are no such paths to block on
the Microsoft side.

**WOPI is not the exposed surface here, and it isn't an open inbound channel.** Roles:

- **WOPI host** = the *storage* (Nextcloud, SharePoint, OneDrive). It exposes the WOPI
  REST API (`/wopi/files/<id>` → `CheckFileInfo` / `GetFile` / `PutFile`).
- **WOPI client** = the *editor* (Collabora Online, Office for the web). It calls the
  host's WOPI API.

The flow is: the user's browser opens the editor URL (`.../cool.html?WOPISrc=<host
URL>&access_token=<token>`); the **WOPI client (Collabora) then makes server-to-server
calls back to the WOPI host (Nextcloud)** to fetch/save the file. So yes, data moves
both directions (GetFile/PutFile), but every WOPI call is **token-gated** and
**initiated by the editor against the storage host** — it is *not* an endpoint where an
arbitrary internet user can push an unauthenticated "incoming WOPI request" and have it
processed. A self-hosted **Collabora is the WOPI client**, so it does **not** even
serve WOPI-host endpoints; the only thing it exposes is the editor + this REST family.

In short: the bug is the REST family bypassing `post_allow` via the proxy — **not**
WOPI, and **not** anything Microsoft. The WOPI token model is exactly what keeps the
*editing* path safe; `convert-to` & friends are the outlier because they were never
meant to be reachable from outside the trusted network.

## It's an endpoint family, not just `convert-to`

All of the following are gated by the same `post_allow` (which the proxy bypasses),
so all are reachable unauthenticated from the public path. Observed against a stock
Nextcloud + CODE behind a reverse proxy:

| Endpoint                              | Unauth result               | Risk                                |
| ------------------------------------- | --------------------------- | ----------------------------------- |
| `/cool/convert-to/{pdf,txt,…}`        | `200` (returns conv. file)  | conversion abuse + parser surface   |
| `/cool/extract-link-targets`          | `200` (JSON)                | parses attacker doc                 |
| `/cool/get-thumbnail`                 | `200` (PNG)                 | full doc render of attacker doc     |
| `/cool/render-search-result`          | (same class)                | renders attacker doc                |
| `/browser/dist/admin/…` (admin UI)    | `401` ✓ gated               | —                                   |
| `/hosting/discovery`                  | `200` (info, by design)     | low (fingerprinting)                |

The admin console is correctly auth-gated and `/hosting/discovery` is public by
design. The problem is the four processing endpoints — **any mitigation has to cover
the whole `/cool/*` (+ legacy `/lool/*`) processing family, not just `convert-to`.**

## Affected setups

Any internet-reachable CODE instance that is:

1. fronted by a reverse proxy (nginx, Caddy, Traefik, HAProxy, `jwilder/nginx-proxy`,
   a Kubernetes ingress, …) that forwards the `/cool/*` paths, **and**
2. relying on the default `post_allow` private-range allowlist for protection.

## Impact / severity deep-dive

These four endpoints are **not** lightweight metadata reads. `convert-to`,
`extract-link-targets`, `get-thumbnail`, and `render-search-result` all **fully load
the document through the LibreOffice import filters** — the same C++ code path as
*opening* the file — inside a sandboxed "kit" process, then return their slice
(converted file / link JSON / PNG). So any of them engages the **entire LibreOffice
import surface** for whatever format you send, including the historically buggiest
legacy binary filters (`.doc`/`.xls`/`.ppt`/RTF/…).

### 1. How big a document will it parse? (→ DoS amplification)

On a stock deployment there is effectively **no hard size cap**:

- **Edge / proxy:** typically no request-body limit configured → unlimited upload.
- **coolwsd defaults:** `limit_virt_mem_mb = 0` (unlimited RAM per doc),
  `limit_file_size_mb = 0`, `limit_num_open_files = 0`. The only brakes are **time**
  (`limit_load_secs` / `limit_convert_secs` = 100s) and a janitor that kills a doc
  only once it is **idle AND** over `limit_dirty_mem_mb` (~3 GB) or >85% CPU, plus a
  global `memproportion` (~80% of the container).
- **Net:** one cheap unauthenticated request can legitimately burn ~100 s × N threads
  of CPU and multiple GB of RAM before timing out, and you can feed arbitrarily
  large/complex files → strong **DoS amplification**.

### 2. What can "escape" the parse?

**(a) Data egress / SSRF — real and reachable right now.** Documents can carry
external references (remote images, OLE objects, `=WEBSERVICE()`, external links). On
parse, LibreOffice **fetches them**, gated by `lok_allow`. If `lok_allow` allows
private ranges (e.g. `192.168.x`, `172.16–31.x`, `127.0.0.1` — a common/default-ish
state), an unauthenticated attacker can submit a document that makes your Collabora
**fetch internal URLs** (probe/hit internal services), with the response coming back
through the rendered thumbnail / converted PDF / extracted-link JSON. That is
**unauthenticated SSRF into your LAN via the public endpoints** — the most serious
*practically reachable* item here.

**(b) Memory-corruption → code execution — real but contained.** A crafted document
can trigger a LibreOffice parser CVE → code execution **inside the kit process**.
That process is sandboxed: `seccomp = true` (fatal if it can't enable), chroot jail +
mount namespaces, container non-privileged (only `CAP_MKNOD` on top of the default
Docker seccomp profile). So a parser RCE lands **jailed**; reaching the host requires
a *second* seccomp/kernel/container escape. The sandbox raises the bar a lot but is
not absolute (kernel-bug escapes exist). The only real defense against parser CVEs is
**stay patched** — so this is the *lowest-leverage* item to chase and we deliberately
ship **no exploit** for it (see "Scope" below).

### Other impacts

- **Fingerprinting** — `/hosting/discovery` and error behavior confirm the software
  and version to scanners.

## Bottom line

Ranked by real, present, unauthenticated reachability:

1. **DoS amplification** — no effective size/memory cap; cheap to trigger.
2. **Internal SSRF** — via `lok_allow` permitting private ranges; exfil through
   rendered/converted output.
3. **Parser RCE-to-host** — gated by the seccomp + chroot sandbox; defense is patching.

## Proof of concept

No authentication, no WOPI token. `convert-to` is the cleanest single check:

```bash
# Use a host you OWN or are explicitly AUTHORIZED to test.
TARGET="https://collabora.example.com"
printf 'unauthenticated convert-to probe\n' > poc.txt
curl -sS -o out.pdf -w '%{http_code} %{content_type}\n' \
     -F "data=@poc.txt" "$TARGET/cool/convert-to/pdf"
file out.pdf      # "PDF document" => the endpoint is exposed
```

A `200` response whose body begins with `%PDF-` confirms exposure.
[`poc/convert-to-poc.sh`](poc/convert-to-poc.sh) is a self-checking version that
probes the **whole family** (`convert-to`, `extract-link-targets`, `get-thumbnail`)
across both `/cool` and legacy `/lool` paths. It is **detection-only** — it sends a
benign text file and reports which endpoints answer unauthenticated; it does not
attempt SSRF, send hostile documents, or exploit anything.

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

## Mitigation

The fix has three independent parts. Part 1 is the main one (closes the
unauthenticated exposure); 2 and 3 are defense-in-depth that reduce severity even if
something is exposed.

### 1. Block/allowlist the whole REST family at the reverse proxy

Interactive editing (WOPI) does not use these paths, so blocking them is safe for
typical Nextcloud/ownCloud document editing, including in-editor "Export / Download
as PDF" (that runs inside the authenticated WOPI session, not via this REST API).

See [`mitigations/`](mitigations/) for drop-in snippets that cover the **whole
family** (`convert-to`, `extract-link-targets`, `get-thumbnail`,
`render-search-result`, current + legacy paths):

- [`mitigations/caddy.snippet`](mitigations/caddy.snippet)
- [`mitigations/nginx.snippet`](mitigations/nginx.snippet)

> **⚠ Nextcloud thumbnail caveat.** Nextcloud calls `get-thumbnail` **server-side**
> to render document previews in the Files app. A *blanket* block of the family is
> fully closed but **loses document thumbnails** (cosmetic — editing is unaffected).
> If you want to keep previews, use the **IP-allowlist** form instead: allow the
> family **only from your Nextcloud backend's real client IP** (and deny everyone
> else at the proxy). Do **not** rely on Collabora's `post_allow` for this — it can't
> see the real client. Both snippets include the allowlist variant.

### 2. Tighten `lok_allow` to deny internal ranges (kills the SSRF)

`lok_allow` controls which hosts LibreOffice may fetch from while parsing a document.
Remove the private/loopback ranges so a malicious document cannot make Collabora
reach into your LAN:

```xml
<net desc="Network settings">
  <!-- Only allow outbound references LibreOffice genuinely needs (often: none).
       Do NOT include 192.168.*, 10.*, 172.16-31.*, or 127.0.0.1 here. -->
  <lok_allow desc="Allow LibreOffice to load content from these hosts." allow="true">
    <!-- e.g. an explicit public asset host, or leave empty to deny all -->
  </lok_allow>
</net>
```

### 3. Cap the DoS amplification

- **Edge:** set a request-body size limit on the proxy (e.g. nginx
  `client_max_body_size 50m;`, Caddy `request_body { max_size 50MB }`).
- **coolwsd:** set real limits instead of `0` — e.g. `limit_virt_mem_mb` to a sane
  per-doc ceiling, and lower `limit_load_secs` / `limit_convert_secs` from 100s.

### 4. Keep CODE patched (the only defense vs. parser CVEs)

The danger behind any open processing endpoint is the LibreOffice parser CVE surface,
and the sandbox is the backstop, not the cure. Note that **derived/custom CODE images
(e.g. baked with your own CA for WOPI) do not auto-update via Watchtower** — set an
explicit rebuild/update cadence. Verify your build: `coolwsd --version`, then map it
to known CVEs. Keep the sandbox on (`seccomp`, chroot, non-privileged container).

### Also

- **Don't expose CODE publicly unless you must.** If only your server-side integrator
  talks to it, keep it on an internal network and never port-forward it.
- **Verify the admin console is auth-gated** — `/browser/dist/admin/admin.html` should
  return `401` (set `username`/`password` for `coolwsd`).
- **WAF / rate-limit** the public endpoint.

> Note: putting a *forward-auth* proxy (Authelia/Authentik/"login page") in front of
> Collabora does **not** work — it breaks the WOPI protocol and the integrator's
> server-to-server discovery/callbacks. Secure CODE via the WOPI token + `aliasgroup`
> allowlist, and lock down the REST family at the proxy as above.

## Scope / responsible disclosure

This material is for **defensive** purposes — understanding and fixing a
misconfiguration. It intentionally contains:

- a **detection-only** PoC (confirms exposure with a benign file),
- the **SSRF** and **DoS** analysis as config/logic issues you can verify and fix,

and intentionally **omits** any working memory-corruption / code-execution exploit
for the LibreOffice parser. Such an artifact would be a transferable weapon against
every Collabora on the internet, not a check specific to your deployment; the correct
mitigation for parser CVEs is "stay patched + keep the sandbox on," which no PoC
changes. Only test systems you own or are explicitly authorized to assess.

## References

- Collabora Online docs — administration, `coolwsd.xml` `net`/`post_allow`/`lok_allow`,
  resource limits, WOPI, admin console, sandbox (`seccomp`).
- Nextcloud + Collabora community guidance — secure CODE via `aliasgroup` + WOPI
  allowlist; forward-auth in front of CODE is unsupported; Nextcloud uses
  `get-thumbnail` server-side for Files previews.

## License

[MIT](LICENSE)
