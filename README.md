# SleuthRecon

SleuthRecon is a free, static page that builds outbound links to public OSINT and recon tools for a domain you are authorized to research. It does not scan targets, call third-party APIs, or store what you type. The collection is a work in progress, and more sources will be added over time.

**Live site:** [https://amer0049.github.io/sleuthrecon/](https://amer0049.github.io/sleuthrecon/)

## Features

- One search box for a domain, plus an optional IP field
- Thirty public tools, grouped by category, opened as deep links in a new tab
- Pre-built search-engine queries (`site:`, public PDFs, and similar)
- Works entirely in the browser — no backend, accounts, or tracking
- Built for authorized lab and research use

## How to use it

1. Open the [live site](https://amer0049.github.io/sleuthrecon/).
2. Enter a domain you have permission to investigate. You can also add an IPv4 or IPv6 address for IP-only tools.
3. Choose a tool. Each button opens that service with the target already filled in.

SleuthRecon only constructs links. Any lookup happens on the destination site, under that site's terms.

## Sources

Thirty sources, grouped by category:

**Subdomains / certificates (3)** — crt.sh, RapidDNS, SecurityTrails

**DNS / WHOIS (3)** — nslookup.io, ViewDNS DNS Report, who.is

**Historical (3)** — Wayback Machine, urlscan.io, archive.today

**Tech fingerprinting (5)** — BuiltWith, Netcraft, Shodan, Qualys SSL Labs, Security Headers

**Code / leak search (4)** — GitHub Code Search, grep.app, PublicWWW, Intelligence X

**IP / ASN / hosting (5)** — host.io, Hurricane Electric BGP Toolkit, IPinfo, AbuseIPDB, GreyNoise

**URL / reputation (4)** — VirusTotal, URLVoid, OTX (LevelBlue), Google Safe Browsing (Transparency Report)

**Search engine dorks (3)** — Google, Bing, DuckDuckGo

Some tools also offer an IP-specific link (for example Shodan Host or VirusTotal IP). Those buttons stay off until you enter a valid address. They are variants of the sources above, not extra sources.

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
