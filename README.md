# SleuthRecon

SleuthRecon is a free, static page that builds outbound links to public OSINT and recon tools for a domain you are authorized to research. It also includes two built-in tools: a Google dork builder and an encoding toolkit. It does not scan targets, call third-party APIs, or store what you type. The collection is a work in progress, and more sources will be added over time.

**Live site:** [https://amer0049.github.io/sleuthrecon/](https://amer0049.github.io/sleuthrecon/)

## Features

- One search box for a domain, plus an optional IP field
- Thirty-eight public tools, grouped by category, opened as deep links in a new tab
- Pre-built search-engine queries (`site:`, public PDFs, swagger/openapi, GraphQL, login/admin pages, and similar)
- A Google dork builder that combines search operators with the entered domain and opens or copies Google and Bing links
- An encoding toolkit for Base64, URL, and hex encode/decode, plus a JWT decoder (decode only, no signature verification)
- Works entirely in the browser — no backend, accounts, or tracking
- Built for authorized lab and research use

## How to use it

1. Open the [live site](https://amer0049.github.io/sleuthrecon/).
2. Enter a domain you have permission to investigate. You can also add an IPv4 or IPv6 address for IP-only tools.
3. Choose a tool. Each button opens that service with the target already filled in.

SleuthRecon only constructs links. Any lookup happens on the destination site, under that site's terms.

## Sources

Thirty-eight sources, grouped by category:

**Subdomains / certificates (5)** — crt.sh, RapidDNS, SecurityTrails, Subdomain Center, DNSDumpster (landing page)

**DNS / WHOIS (5)** — nslookup.io, ViewDNS DNS Report, who.is, DNSlytics, MXToolbox

**Historical (3)** — Wayback Machine, urlscan.io, archive.today

**Tech fingerprinting (7)** — BuiltWith, Netcraft, Shodan, Qualys SSL Labs, Security Headers, Censys, Mozilla Observatory

**Code / leak search (4)** — GitHub Code Search, grep.app, PublicWWW, Intelligence X

**IP / ASN / hosting (5)** — host.io, Hurricane Electric BGP Toolkit, IPinfo, AbuseIPDB, GreyNoise

**URL / reputation (6)** — VirusTotal, URLVoid, OTX (LevelBlue), Google Safe Browsing (Transparency Report), Pulsedive, URLhaus

**Search engine dorks (3)** — Google, Bing, DuckDuckGo

Some tools also offer an IP-specific link (for example Shodan Host or VirusTotal IP). Those buttons stay off until you enter a valid address. They are variants of the sources above, not extra sources.

## Built-in tools

Both tools run entirely in the browser and make no network requests.

**Google dork builder** — Uses the domain from the search box (via `site:`) and lets you add `filetype:`, `ext:`, `inurl:`, `intitle:`, `intext:`, and free-text terms. It shows the combined query and offers buttons to open it on Google or Bing, copy the query, or copy the Google link.

**Encoding toolkit** — Base64, URL, and hex encode/decode (UTF-8 safe), and a JWT decoder that shows the header and payload, plus issued, not-before, and expiry times when present. The JWT decoder is decode only: it does not verify signatures, so decoded claims should never be treated as trusted.

## Authorized use

For authorized research and education only. Use these links against targets you have permission to investigate, such as your own systems or an approved lab. SleuthRecon is a link builder, not a scanner, and it is not intended for looking up private individuals.

## Security

- The site is static only. There is no server-side processing, database, login, or analytics.
- Nothing you type is stored or sent through this page.
- A strict Content Security Policy allows same-origin scripts, styles, and images only (`default-src 'none'`).
- The referrer policy is `no-referrer`.
- Domain and IP values are validated with strict patterns before any link is built.
- Every value inserted into a URL template is passed through `encodeURIComponent`.
- Outbound links use `rel="noopener noreferrer"` and open in a new tab.
- There are no inline scripts or styles, and no third-party scripts, fonts, or ads.

To report a security issue, see [SECURITY.md](SECURITY.md).

## License

MIT. See [LICENSE](LICENSE).

Made by [Shadow Mimo](https://github.com/Amer0049)
