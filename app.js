(function (root) {
  "use strict";

  var DOMAIN_RE = /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  var IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
  var IPV6_RE = /^(?:[0-9a-f]{1,4}:){7}[0-9a-f]{1,4}$|^[0-9a-f:]{2,39}$/i;
  var UNSAFE_RE = /[<>"'`\\()\s]|[\u0000-\u001f\u007f]/;

  var CATEGORIES = [
    {
      id: "certs",
      title: "Subdomains / certificates",
      desc: "Names seen in public Certificate Transparency logs and passive DNS.",
      tools: [
        { name: "crt.sh", template: "https://crt.sh/?q=%25.{domain}" },
        { name: "RapidDNS", template: "https://rapiddns.io/subdomain/{domain}" },
        { name: "SecurityTrails", template: "https://securitytrails.com/domain/{domain}" }
      ]
    },
    {
      id: "dns",
      title: "DNS / WHOIS",
      desc: "Live records, a DNS health report, and the public registration record.",
      tools: [
        { name: "nslookup.io", template: "https://www.nslookup.io/domains/{domain}/dns-records/" },
        { name: "ViewDNS Report", template: "https://viewdns.info/dnsreport/?domain={domain}" },
        { name: "who.is", template: "https://who.is/whois/{domain}" }
      ]
    },
    {
      id: "history",
      title: "Historical",
      desc: "Archived pages and previously submitted URL scans.",
      tools: [
        { name: "Wayback Machine", template: "https://web.archive.org/web/*/{domain}/*" },
        { name: "urlscan.io", template: "https://urlscan.io/domain/{domain}" },
        { name: "archive.today", template: "https://archive.ph/{domain}" }
      ]
    },
    {
      id: "tech",
      title: "Tech fingerprinting",
      desc: "Stack, hosting, open services, and TLS or header grades.",
      tools: [
        { name: "BuiltWith", template: "https://builtwith.com/{domain}" },
        { name: "Netcraft", template: "https://sitereport.netcraft.com/?url={domain}" },
        { name: "Shodan", template: "https://www.shodan.io/domain/{domain}" },
        { name: "SSL Labs", template: "https://www.ssllabs.com/ssltest/analyze.html?d={domain}&latest" },
        { name: "Security Headers", template: "https://securityheaders.com/?q={domain}" }
      ]
    },
    {
      id: "code",
      title: "Code / leak search",
      desc: "Public code and web-source mentions of the domain.",
      tools: [
        { name: "GitHub Code", template: "https://github.com/search?q=%22{domain}%22&type=code" },
        { name: "grep.app", template: "https://grep.app/search?q={domain}" },
        { name: "PublicWWW", template: "https://publicwww.com/websites/%22{domain}%22/" },
        { name: "Intelligence X", template: "https://intelx.io/?s={domain}" }
      ]
    },
    {
      id: "ip",
      title: "IP / ASN / hosting",
      desc: "Hosting, BGP, and IP reputation. Some links need an address in the IP field.",
      tools: [
        { name: "host.io", template: "https://host.io/{domain}" },
        { name: "HE BGP", template: "https://bgp.he.net/dns/{domain}" },
        { name: "HE BGP (IP)", template: "https://bgp.he.net/ip/{ip}", needs: "ip" },
        { name: "Shodan Host", template: "https://www.shodan.io/host/{ip}", needs: "ip" },
        { name: "IPinfo", template: "https://ipinfo.io/{ip}", needs: "ip" },
        { name: "AbuseIPDB", template: "https://www.abuseipdb.com/check/{ip}", needs: "ip" },
        { name: "GreyNoise", template: "https://viz.greynoise.io/ip/{ip}", needs: "ip" }
      ]
    },
    {
      id: "rep",
      title: "URL / reputation",
      desc: "Malware and reputation views from public scanners and exchange feeds.",
      tools: [
        { name: "VirusTotal", template: "https://www.virustotal.com/gui/domain/{domain}" },
        { name: "VirusTotal (IP)", template: "https://www.virustotal.com/gui/ip-address/{ip}", needs: "ip" },
        { name: "URLVoid", template: "https://www.urlvoid.com/scan/{domain}/" },
        { name: "OTX", template: "https://otx.alienvault.com/indicator/domain/{domain}" },
        { name: "Safe Browsing", template: "https://transparencyreport.google.com/safe-browsing/search?url={domain}" }
      ]
    },
    {
      id: "dorks",
      title: "Search engine dorks",
      desc: "Pre-built queries. They only open a search engine with the domain filled in.",
      tools: [
        { name: "Google site:", template: "https://www.google.com/search?q=site%3A{domain}" },
        { name: "Google PDFs", template: "https://www.google.com/search?q=site%3A{domain}%20filetype%3Apdf" },
        { name: "Google inurl:api", template: "https://www.google.com/search?q=site%3A{domain}%20inurl%3Aapi" },
        { name: "Google \"index of\"", template: "https://www.google.com/search?q=site%3A{domain}%20intitle%3A%22index+of%22" },
        { name: "Bing site:", template: "https://www.bing.com/search?q=site%3A{domain}" },
        { name: "Bing PDFs", template: "https://www.bing.com/search?q=site%3A{domain}%20filetype%3Apdf" },
        { name: "DuckDuckGo site:", template: "https://duckduckgo.com/?q=site%3A{domain}" }
      ]
    }
  ];

  function normalizeDomain(raw) {
    var value = String(raw || "").trim().toLowerCase();
    if (!value) return { ok: false, error: "Enter a domain to build the links." };
    if (UNSAFE_RE.test(value)) {
      return { ok: false, error: "Use a plain domain such as example.com." };
    }
    if (/^(javascript|data|vbscript|file|about):/i.test(value)) {
      return { ok: false, error: "Use a plain domain such as example.com." };
    }
    value = value.replace(/^\s*https?:\/\//, "");
    value = value.replace(/^\/+/, "");
    value = value.split("/")[0].split("?")[0].split("#")[0];
    if (value.indexOf("@") !== -1) {
      return { ok: false, error: "Use a plain domain such as example.com." };
    }
    if (value.indexOf(":") !== -1) {
      value = value.split(":")[0];
    }
    value = value.replace(/^\.+/, "").replace(/\.+$/, "");
    if (!DOMAIN_RE.test(value)) {
      return { ok: false, error: "Use a plain domain such as example.com." };
    }
    return { ok: true, value: value };
  }

  function isValidIPv6(value) {
    if (!IPV6_RE.test(value) || value.indexOf(":::") !== -1) return false;
    var halves = value.split("::");
    if (halves.length > 2) return false;
    function partsOk(side) {
      if (side === "") return true;
      var parts = side.split(":");
      for (var i = 0; i < parts.length; i++) {
        if (!/^[0-9a-f]{1,4}$/i.test(parts[i])) return false;
      }
      return true;
    }
    if (halves.length === 1) {
      var full = value.split(":");
      return full.length === 8 && partsOk(value);
    }
    if (!partsOk(halves[0]) || !partsOk(halves[1])) return false;
    var left = halves[0] === "" ? 0 : halves[0].split(":").length;
    var right = halves[1] === "" ? 0 : halves[1].split(":").length;
    return left + right <= 7;
  }

  function normalizeIP(raw) {
    var value = String(raw || "").trim();
    if (!value) return { ok: true, value: "", empty: true };
    if (UNSAFE_RE.test(value) || /[<>]/.test(value)) {
      return { ok: false, error: "Enter a valid IPv4 or IPv6 address, or leave IP blank." };
    }
    if (IPV4_RE.test(value)) return { ok: true, value: value };
    if (isValidIPv6(value)) return { ok: true, value: value };
    return { ok: false, error: "Enter a valid IPv4 or IPv6 address, or leave IP blank." };
  }

  function buildHref(template, domain, ip) {
    if (typeof template !== "string" || template.indexOf("https://") !== 0) return null;
    var href = template
      .replace(/\{domain\}/g, encodeURIComponent(domain || ""))
      .replace(/\{ip\}/g, encodeURIComponent(ip || ""));
    if (href.indexOf("{") !== -1) return null;
    try {
      var parsed = new URL(href);
      if (parsed.protocol !== "https:") return null;
      if (parsed.username || parsed.password) return null;
    } catch (err) {
      return null;
    }
    if (/^\s*javascript:/i.test(href) || /[\u0000-\u001f]/.test(href)) return null;
    return href;
  }

  function bindUi() {
    var domainInput = document.getElementById("domain");
    var ipInput = document.getElementById("ip");
    var statusEl = document.getElementById("status");
    var results = document.getElementById("results");
    var form = document.getElementById("target");
    if (!domainInput || !ipInput || !statusEl || !results || !form) return;

    function render() {
      var domainResult = normalizeDomain(domainInput.value);
      var ipResult = normalizeIP(ipInput.value);
      var domainOk = domainResult.ok;
      var ipOk = ipResult.ok && !ipResult.empty;
      var error = !domainResult.ok ? domainResult.error : !ipResult.ok ? ipResult.error : "";

      domainInput.classList.toggle("is-invalid", !domainResult.ok);
      ipInput.classList.toggle("is-invalid", !ipResult.ok);
      statusEl.textContent = error;

      var domain = domainResult.ok ? domainResult.value : "";
      var ip = ipOk ? ipResult.value : "";

      results.textContent = "";
      CATEGORIES.forEach(function (category) {
        var card = document.createElement("article");
        card.className = "card";
        card.id = category.id;

        var heading = document.createElement("h2");
        heading.textContent = category.title;
        card.appendChild(heading);

        var desc = document.createElement("p");
        desc.className = "desc";
        desc.textContent = category.desc;
        card.appendChild(desc);

        var list = document.createElement("div");
        list.className = "tools";
        var needsIpShown = false;

        category.tools.forEach(function (tool) {
          var needsIp = tool.needs === "ip";
          var enabled = needsIp ? ipOk : domainOk;
          var href = enabled ? buildHref(tool.template, domain, ip) : null;
          var node;
          if (href) {
            node = document.createElement("a");
            node.className = "tool";
            node.setAttribute("href", href);
            node.rel = "noopener noreferrer";
            node.target = "_blank";
            node.referrerPolicy = "no-referrer";
          } else {
            node = document.createElement("span");
            node.className = "tool is-off";
            node.title = needsIp ? "Enter an IP to enable this link" : "Enter a valid domain to enable this link";
            if (needsIp) needsIpShown = true;
          }
          node.textContent = tool.name;
          list.appendChild(node);
        });

        card.appendChild(list);
        if (needsIpShown && !ipOk) {
          var hint = document.createElement("p");
          hint.className = "hint";
          hint.textContent = "Enter an IP above to enable the greyed-out IP tools.";
          card.appendChild(hint);
        }
        results.appendChild(card);
      });
    }

    form.addEventListener("submit", function (event) {
      event.preventDefault();
      render();
    });
    domainInput.addEventListener("input", render);
    ipInput.addEventListener("input", render);
    render();
  }

  var api = {
    DOMAIN_RE: DOMAIN_RE,
    IPV4_RE: IPV4_RE,
    CATEGORIES: CATEGORIES,
    normalizeDomain: normalizeDomain,
    normalizeIP: normalizeIP,
    buildHref: buildHref
  };

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", bindUi);
    } else {
      bindUi();
    }
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.SleuthRecon = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
