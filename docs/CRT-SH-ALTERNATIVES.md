# Subdomain and certificate-transparency sources: alternatives to crt.sh

Tested on 2026-12-23. Why this note exists: the tools that look up a domain's subdomains (theHarvester, dork-runner) used `crt.sh` as their only certificate source. `crt.sh` is a free community service and was unreliable that day (HTTP 502 and 404 answers, one answer after 28 seconds). A run with no data came back as an empty "success", so the failure was invisible. The fix is more than one source and a visible status per source.

## Results of a live test

One request per source, for one large public domain, from the platform's server (a plain `curl` from the host, not through the tools container).

| Source | URL pattern | Result | Key needed | Limits and notes |
|---|---|---|---|---|
| Cert Spotter (SSLMate) | `https://api.certspotter.com/v1/issuances?domain=DOMAIN&include_subdomains=true&expand=dns_names` | 200, 1.8 s, 60 KB JSON | None for light use | A real certificate-transparency source. Free account: 100 single-host and 10 full-domain queries an hour. Without an account only "a limited number" per hour (no figure published). |
| AnubisDB | `https://anubisdb.com/subdomains/DOMAIN` | 200, 0.4 s, 60 KB (JSON list) | None | No limit stated. The older `jldc.me/anubis/...` address redirects here. |
| HackerTarget | `https://api.hackertarget.com/hostsearch/?q=DOMAIN` | 200, 0.6 s, text `host,ip` lines | Optional | Free daily limit not confirmed. |
| urlscan.io | `https://urlscan.io/api/v1/search/?q=domain:DOMAIN` | 200, 8.7 s | Account recommended | Its documentation says unauthenticated use gets only a minor quota. |
| RapidDNS | `https://rapiddns.io/subdomain/DOMAIN?full=1` | 200 (HTML page) | API needs a paid plan | API: 60 requests a minute per IP; pages: 30 a minute. Terms of service not read. |
| Wayback Machine (CDX) | `https://web.archive.org/cdx/search/cdx?...` | Works (used by dork-runner) | None | Archived URLs, not certificates. |
| AlienVault OTX | `.../api/v1/indicators/domain/DOMAIN/passive_dns` | 403 "Authentication required" | Yes for this endpoint | theHarvester's README says no key; the test says otherwise. |
| BufferOver | `https://tls.bufferover.run/dns?q=.DOMAIN` | 403 | Yes | Not usable without a key. |
| crt.sh | `https://crt.sh/?q=%25.DOMAIN&output=json` | 404, 502, or 200 after 28 s | None | Unreliable. Not an IP block: a second address got the same errors. |

theHarvester's README lists 24 modules that need no key, among them certspotter, crtsh, otx, rapiddns, urlscan, subdomaincenter, waybackarchive and duckduckgo. Per that table hackertarget's key is optional. Always check a module on your own network: the OTX result above differs from the README.

## Plan used by the platform

1. harvester: `-b crtsh,certspotter,hackertarget` (all answered in the test), plus AnubisDB if theHarvester has a module for it.
2. dork-runner: add AnubisDB and Cert Spotter next to crt.sh and Wayback; show each source as ok, failed or skipped.
3. A result where every source failed is an error and is not cached.
4. The result lists every source with its status, so "crt.sh unavailable" reads differently from "no subdomains".

## How to repeat the test

```
D=example.com
curl -s -o /dev/null -w "certspotter %{http_code} %{time_total}s\n" "https://api.certspotter.com/v1/issuances?domain=$D&include_subdomains=true&expand=dns_names"
curl -s -o /dev/null -w "anubisdb %{http_code} %{time_total}s\n" "https://anubisdb.com/subdomains/$D"
curl -s -o /dev/null -w "hackertarget %{http_code} %{time_total}s\n" "https://api.hackertarget.com/hostsearch/?q=$D"
curl -s -o /dev/null -w "crt.sh %{http_code} %{time_total}s\n" "https://crt.sh/?q=%25.$D&output=json"
```

Free services change their limits without notice. Re-test before relying on one, and respect each service's terms.

## Sources

- SSLMate Cert Spotter CT Search API: https://sslmate.com/ct_search_api/
- AnubisDB: https://anubisdb.com/
- theHarvester README (module table): https://github.com/laramies/theHarvester/blob/dev/README.md
- RapidDNS API help: https://rapiddns.io/help/api
- urlscan.io API introduction: https://docs.urlscan.io/pages/api-intro
