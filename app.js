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
        { name: "SecurityTrails", template: "https://securitytrails.com/domain/{domain}" },
        { name: "Subdomain Center", template: "https://www.subdomain.center/?domain={domain}" },
        { name: "DNSDumpster", template: "https://dnsdumpster.com/" }
      ]
    },
    {
      id: "dns",
      title: "DNS / WHOIS",
      desc: "Live records, a DNS health report, and the public registration record.",
      tools: [
        { name: "nslookup.io", template: "https://www.nslookup.io/domains/{domain}/dns-records/" },
        { name: "ViewDNS Report", template: "https://viewdns.info/dnsreport/?domain={domain}" },
        { name: "who.is", template: "https://who.is/whois/{domain}" },
        { name: "DNSlytics", template: "https://search.dnslytics.com/search?q={domain}" },
        { name: "MXToolbox", template: "https://mxtoolbox.com/SuperTool.aspx?action=mx%3a{domain}&run=toolpage" }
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
        { name: "Security Headers", template: "https://securityheaders.com/?q={domain}" },
        { name: "Censys", template: "https://platform.censys.io/search?q={domain}" },
        { name: "Mozilla Observatory", template: "https://developer.mozilla.org/en-US/observatory/analyze?host={domain}" }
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
        { name: "Safe Browsing", template: "https://transparencyreport.google.com/safe-browsing/search?url={domain}" },
        { name: "Pulsedive", template: "https://pulsedive.com/indicator/{domain}" },
        { name: "URLhaus", template: "https://urlhaus.abuse.ch/host/{domain}/" }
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
        { name: "Google swagger/openapi", template: "https://www.google.com/search?q=site%3A{domain}%20(inurl%3Aswagger%20OR%20inurl%3Aopenapi)" },
        { name: "Google graphql", template: "https://www.google.com/search?q=site%3A{domain}%20inurl%3Agraphql" },
        { name: "Google login/admin", template: "https://www.google.com/search?q=site%3A{domain}%20(inurl%3Alogin%20OR%20inurl%3Aadmin)" },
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

  // ---------------------------------------------------------------------------
  // Built-in tools: Google dork builder and encoding toolkit.
  // Everything below runs locally in the browser. No network calls are made.
  // ---------------------------------------------------------------------------

  var SEARCH_ENGINES = {
    google: "https://www.google.com/search?q=",
    bing: "https://www.bing.com/search?q="
  };

  function quoteTerm(value) {
    var v = String(value || "").trim().replace(/"/g, "");
    if (!v) return "";
    return /\s/.test(v) ? '"' + v + '"' : v;
  }

  // options: { site: bool, filetype: string, inurl: string, intitle: string, intext: string, ext: string, extra: string }
  function buildDorkQuery(domain, options) {
    var opts = options || {};
    var parts = [];
    if (opts.site && domain) parts.push("site:" + domain);
    ["filetype", "ext", "inurl", "intitle", "intext"].forEach(function (op) {
      var term = quoteTerm(opts[op]);
      if (term) parts.push(op + ":" + term);
    });
    var extra = String(opts.extra || "").trim();
    if (extra) parts.push(extra);
    return parts.join(" ");
  }

  function buildSearchUrl(engine, query) {
    var base = SEARCH_ENGINES[engine];
    if (!base || !query) return null;
    return base + encodeURIComponent(query);
  }

  function bytesToBase64(bytes) {
    var binary = "";
    for (var i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  function base64ToBytes(text) {
    var clean = String(text || "").replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean) || clean.length % 4 === 1) {
      throw new Error("Input is not valid Base64.");
    }
    while (clean.length % 4 !== 0) clean += "=";
    var binary;
    try {
      binary = atob(clean);
    } catch (err) {
      throw new Error("Input is not valid Base64.");
    }
    var bytes = new Uint8Array(binary.length);
    for (var i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  function utf8Encode(text) {
    return new TextEncoder().encode(String(text));
  }

  function utf8Decode(bytes) {
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    } catch (err) {
      throw new Error("Decoded bytes are not valid UTF-8 text.");
    }
  }

  function bytesToHex(bytes) {
    var out = "";
    for (var i = 0; i < bytes.length; i++) out += bytes[i].toString(16).padStart(2, "0");
    return out;
  }

  function hexToBytes(text) {
    var clean = String(text || "").replace(/^0x/i, "").replace(/[\s:,-]+/g, "");
    if (!clean || !/^[0-9a-f]+$/i.test(clean) || clean.length % 2 !== 0) {
      throw new Error("Input is not valid hex (use pairs of 0-9 and a-f).");
    }
    var bytes = new Uint8Array(clean.length / 2);
    for (var i = 0; i < bytes.length; i++) bytes[i] = parseInt(clean.substr(i * 2, 2), 16);
    return bytes;
  }

  var ENCODERS = {
    b64e: function (text) { return bytesToBase64(utf8Encode(text)); },
    b64d: function (text) { return utf8Decode(base64ToBytes(text)); },
    urle: function (text) { return encodeURIComponent(text); },
    urld: function (text) {
      try {
        return decodeURIComponent(String(text).replace(/\+/g, "%20"));
      } catch (err) {
        throw new Error("Input is not valid URL-encoded text.");
      }
    },
    hexe: function (text) { return bytesToHex(utf8Encode(text)); },
    hexd: function (text) { return utf8Decode(hexToBytes(text)); }
  };

  function transform(mode, text) {
    if (!Object.prototype.hasOwnProperty.call(ENCODERS, mode)) {
      return { ok: false, error: "Unknown operation." };
    }
    try {
      return { ok: true, value: ENCODERS[mode](String(text || "")) };
    } catch (err) {
      return { ok: false, error: err && err.message ? err.message : "Could not process the input." };
    }
  }

  function decodeJwtPart(part) {
    var text = utf8Decode(base64ToBytes(part));
    try {
      return JSON.stringify(JSON.parse(text), null, 2);
    } catch (err) {
      return text;
    }
  }

  function formatJwtTime(seconds) {
    var d = new Date(seconds * 1000);
    if (isNaN(d.getTime())) return null;
    return d.toISOString().replace("T", " ").replace(/\.\d+Z$/, " UTC");
  }

  // Decode only: the signature is shown as present or absent and is never checked.
  function decodeJwt(token) {
    var raw = String(token || "").trim().replace(/^Bearer\s+/i, "");
    if (!raw) return { ok: false, error: "Paste a JWT to decode." };
    var parts = raw.split(".");
    if (parts.length !== 3 && parts.length !== 5) {
      return { ok: false, error: "A JWT has three dot-separated parts (five if encrypted). This input has " + parts.length + "." };
    }
    if (parts.length === 5) {
      return { ok: false, error: "This looks like an encrypted JWT (JWE). Its payload cannot be decoded without the key." };
    }
    var header, payload;
    try {
      header = decodeJwtPart(parts[0]);
      payload = decodeJwtPart(parts[1]);
    } catch (err) {
      return { ok: false, error: "Could not decode the token. Check that it is a complete JWT." };
    }
    var times = [];
    try {
      var claims = JSON.parse(payload);
      [["iat", "Issued"], ["nbf", "Not before"], ["exp", "Expires"]].forEach(function (pair) {
        var v = claims && claims[pair[0]];
        if (typeof v === "number") {
          var t = formatJwtTime(v);
          if (t) {
            var note = "";
            if (pair[0] === "exp") note = v * 1000 < Date.now() ? " (expired)" : " (not expired)";
            times.push(pair[1] + " (" + pair[0] + "): " + t + note);
          }
        }
      });
    } catch (err) {
      // Payload is not JSON; skip timestamps.
    }
    return {
      ok: true,
      header: header,
      payload: payload,
      signature: parts[2] ? "present" : "empty",
      times: times
    };
  }

  function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function" && window.isSecureContext) {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      var area = document.createElement("textarea");
      area.value = text;
      area.setAttribute("readonly", "");
      area.style.position = "fixed";
      area.style.opacity = "0";
      document.body.appendChild(area);
      area.select();
      var ok = false;
      try {
        ok = document.execCommand("copy");
      } catch (err) {
        ok = false;
      }
      document.body.removeChild(area);
      if (ok) resolve(); else reject(new Error("copy failed"));
    });
  }

  function setLink(node, href) {
    if (!node) return;
    if (href) {
      node.setAttribute("href", href);
      node.classList.remove("is-off");
      node.removeAttribute("aria-disabled");
    } else {
      node.removeAttribute("href");
      node.classList.add("is-off");
      node.setAttribute("aria-disabled", "true");
    }
  }

  function bindDorkBuilder() {
    var domainInput = document.getElementById("domain");
    var extra = document.getElementById("dork-extra");
    var queryOut = document.getElementById("dork-query");
    var google = document.getElementById("dork-google");
    var bing = document.getElementById("dork-bing");
    var copyQuery = document.getElementById("dork-copy-query");
    var copyGoogle = document.getElementById("dork-copy-google");
    var status = document.getElementById("dork-status");
    var ops = Array.prototype.slice.call(document.querySelectorAll("#dork-builder input[data-op]"));
    if (!domainInput || !extra || !queryOut || !google || !bing || !copyQuery || !copyGoogle) return;

    var current = { query: "", google: null };

    function readOptions() {
      var opts = { extra: extra.value };
      ops.forEach(function (box) {
        var op = box.getAttribute("data-op");
        if (!box.checked) return;
        if (op === "site") {
          opts.site = true;
          return;
        }
        var field = document.getElementById("dork-" + op);
        var value = field ? field.value.trim() : "";
        if (op === "filetype" || value) opts[op] = op === "filetype" ? field.value : value;
      });
      return opts;
    }

    function render() {
      var domainResult = normalizeDomain(domainInput.value);
      var opts = readOptions();
      var domain = domainResult.ok ? domainResult.value : "";
      var query = buildDorkQuery(domain, opts);
      current.query = query;
      current.google = buildSearchUrl("google", query);
      queryOut.textContent = query || "Choose at least one operator or enter extra terms.";
      setLink(google, current.google);
      setLink(bing, buildSearchUrl("bing", query));
      if (opts.site && !domain) {
        status.classList.remove("is-error");
        status.textContent = query
          ? "site: is skipped because the Domain field above is empty or invalid. The rest of the query still works."
          : "Enter a domain in the Domain field above, or add extra terms or other operators.";
      } else {
        status.textContent = "";
      }
    }

    function flash(message) {
      status.textContent = message;
    }

    copyQuery.addEventListener("click", function () {
      if (!current.query) return flash("Nothing to copy yet.");
      copyText(current.query).then(function () { flash("Query copied."); }, function () { flash("Copy failed. Select the query and copy it manually."); });
    });
    copyGoogle.addEventListener("click", function () {
      if (!current.google) return flash("Nothing to copy yet.");
      copyText(current.google).then(function () { flash("Google link copied."); }, function () { flash("Copy failed. Open the link and copy it from the address bar."); });
    });

    var card = document.getElementById("dork-builder");
    [domainInput, extra].concat(ops).forEach(function (el) {
      el.addEventListener("input", render);
      el.addEventListener("change", render);
    });
    if (card) {
      ["input", "change", "keyup", "paste", "cut"].forEach(function (type) {
        card.addEventListener(type, function () {
          if (type === "paste" || type === "cut") {
            setTimeout(render, 0);
          } else {
            render();
          }
        });
      });
    }
    // Typing a value into an operator's text box turns that operator on.
    ["inurl", "intitle", "intext", "ext"].forEach(function (op) {
      var field = document.getElementById("dork-" + op);
      var box = document.querySelector('#dork-builder input[data-op="' + op + '"]');
      if (!field || !box) return;
      field.addEventListener("input", function () {
        if (field.value.trim() && !box.checked) box.checked = true;
        render();
      });
    });
    [google, bing].forEach(function (link) {
      link.addEventListener("click", function (event) {
        if (!link.getAttribute("href")) event.preventDefault();
      });
    });
    render();
  }

  var ENC_LABELS = {
    b64e: "Base64 encode",
    b64d: "Base64 decode",
    urle: "URL encode",
    urld: "URL decode",
    hexe: "Hex encode",
    hexd: "Hex decode"
  };

  function bindEncodingToolkit() {
    var input = document.getElementById("enc-input");
    var output = document.getElementById("enc-output");
    var copy = document.getElementById("enc-copy");
    var status = document.getElementById("enc-status");
    var jwtParts = document.getElementById("jwt-parts");
    var jwtHeader = document.getElementById("jwt-header");
    var jwtPayload = document.getElementById("jwt-payload");
    var jwtTimes = document.getElementById("jwt-times");
    var buttons = Array.prototype.slice.call(document.querySelectorAll("#encoding-toolkit button[data-enc]"));
    if (!input || !output || !status || !jwtParts || buttons.length === 0) return;

    buttons.forEach(function (button) {
      button.addEventListener("click", function () {
        var mode = button.getAttribute("data-enc");
        status.textContent = "";
        status.classList.remove("is-error");
        if (!input.value) {
          jwtParts.hidden = true;
          output.value = "";
          status.textContent = "Type or paste something in the Input box first.";
          status.classList.add("is-error");
          input.focus();
          return;
        }
        if (mode === "jwt") {
          var jwt = decodeJwt(input.value);
          if (!jwt.ok) {
            jwtParts.hidden = true;
            output.value = "";
            status.textContent = jwt.error;
            status.classList.add("is-error");
            return;
          }
          jwtParts.hidden = false;
          jwtHeader.value = jwt.header;
          jwtPayload.value = jwt.payload;
          jwtTimes.textContent = jwt.times.join(" · ");
          output.value = jwt.header + "\n\n" + jwt.payload;
          status.classList.remove("is-error");
          status.textContent = "JWT decoded. Signature " + jwt.signature + ", not verified.";
          return;
        }
        jwtParts.hidden = true;
        var result = transform(mode, input.value);
        if (!result.ok) {
          output.value = "";
          status.textContent = result.error;
          status.classList.add("is-error");
          return;
        }
        output.value = result.value;
        status.classList.remove("is-error");
        status.textContent = ENC_LABELS[mode] ? ENC_LABELS[mode] + " done." : "Done.";
      });
    });

    if (copy) {
      copy.addEventListener("click", function () {
        if (!output.value) {
          status.textContent = "Nothing to copy yet.";
          return;
        }
        copyText(output.value).then(function () { status.textContent = "Output copied."; }, function () { status.textContent = "Copy failed. Select the output and copy it manually."; });
      });
    }
  }

  function bindUtilities() {
    bindDorkBuilder();
    bindEncodingToolkit();
  }

  var api = {
    DOMAIN_RE: DOMAIN_RE,
    IPV4_RE: IPV4_RE,
    CATEGORIES: CATEGORIES,
    normalizeDomain: normalizeDomain,
    normalizeIP: normalizeIP,
    buildHref: buildHref,
    buildDorkQuery: buildDorkQuery,
    buildSearchUrl: buildSearchUrl,
    transform: transform,
    decodeJwt: decodeJwt
  };

  if (typeof document !== "undefined") {
    if (document.readyState === "loading") {
      document.addEventListener("DOMContentLoaded", bindUi);
      document.addEventListener("DOMContentLoaded", bindUtilities);
    } else {
      bindUi();
      bindUtilities();
    }
  }

  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }
  root.SleuthRecon = api;
})(typeof globalThis !== "undefined" ? globalThis : this);
