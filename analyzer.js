/* =========================================================
   SecuriFeed — js/analyzer.js
   URL risk scoring engine.
   Score: 0-100. Green ≤ 25 | Yellow 26-59 | Red ≥ 60
   Each check returns { name, desc, triggered, score, type }
   ========================================================= */
"use strict";

var Analyzer = (function () {

  /* Known brand names for typosquatting checks */
  var BRANDS = [
    "google","facebook","paypal","amazon","microsoft","apple","netflix",
    "instagram","twitter","linkedin","dropbox","github","youtube","yahoo",
    "gmail","outlook","office","adobe","ebay","whatsapp","telegram",
    "snapchat","tiktok","reddit","spotify","discord","steam","twitch",
    "binance","coinbase","chase","citibank","wellsfargo","barclays","hsbc"
  ];

  /* Suspicious TLDs weighted by abuse frequency */
  var BAD_TLDS = {
    tk:5, ml:5, ga:5, cf:5, gq:5,   // free Freenom TLDs — highest abuse
    xyz:4, top:4, club:3, online:3,
    site:3, website:3, space:3, live:3,
    icu:4, buzz:3, click:4, link:3,
    info:2, biz:2, pw:4, cc:3
  };

  /* URL shorteners that hide the real destination */
  var SHORTENERS = [
    "bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","buff.ly",
    "is.gd","rb.gy","cutt.ly","short.io","tiny.cc","lnkd.in"
  ];

  /* Phishing keyword patterns found in paths / queries */
  var PHISH_KEYWORDS = [
    /\bverif(y|ication)\b/i, /\bsecure\b/i, /\bupdate\b/i,
    /\bconfirm\b/i, /\baccount\b/i, /\bpassword\b/i,
    /\bsign.?in\b/i, /\blog.?in\b/i, /\bwebscr\b/i,
    /\bbilling\b/i, /\bsuspend/i, /\brecover\b/i
  ];

  /* Lookalike character substitutions */
  var LOOKALIKES = [
    [/0/g,"o"],[/1/g,"l"],[/3/g,"e"],[/4/g,"a"],[/5/g,"s"],
    [/8/g,"b"],[/rn/g,"m"],[/vv/g,"w"]
  ];

  /* -------------------------------------------------------
     Parse URL safely, return null on failure
     ------------------------------------------------------- */
  function parseURL(raw) {
    raw = raw.trim();
    if (!raw) return null;
    if (!/^https?:\/\//i.test(raw)) raw = "http://" + raw;
    try { return new URL(raw); }
    catch (e) { return null; }
  }

  /* -------------------------------------------------------
     Check 01 — Protocol (HTTP vs HTTPS)
     ------------------------------------------------------- */
  function checkSSL(url) {
    var https = url.protocol === "https:";
    return {
      name: "Protocol",
      desc: https
        ? "Site uses HTTPS — traffic is encrypted in transit."
        : "Site uses HTTP — no encryption. Credentials sent in plain text.",
      triggered: !https,
      score: https ? 0 : 25,
      type: "ssl"
    };
  }

  /* -------------------------------------------------------
     Check 02 — IP address as host
     ------------------------------------------------------- */
  function checkIP(url) {
    var ipv4 = /^\d{1,3}(\.\d{1,3}){3}$/.test(url.hostname);
    return {
      name: "IP Address URL",
      desc: ipv4
        ? "Domain is a raw IPv4 address — legitimate services never use these for user-facing pages."
        : "Domain appears to be a named host, not a raw IP.",
      triggered: ipv4,
      score: ipv4 ? 30 : 0
    };
  }

  /* -------------------------------------------------------
     Check 03 — Suspicious TLD
     ------------------------------------------------------- */
  function checkTLD(url) {
    var parts = url.hostname.split(".");
    var tld   = parts[parts.length - 1].toLowerCase();
    var risk  = BAD_TLDS[tld] || 0;
    var triggered = risk >= 3;
    return {
      name: "Top-Level Domain",
      desc: triggered
        ? ("." + tld + " is disproportionately used in phishing campaigns (often free to register).")
        : ("." + tld + " is a standard TLD with no unusual abuse pattern."),
      triggered: triggered,
      score: risk >= 5 ? 20 : risk >= 3 ? 12 : 0
    };
  }

  /* -------------------------------------------------------
     Check 04 — Typosquatting (brand in lookalike form)
     ------------------------------------------------------- */
  function checkTyposquat(url) {
    var host = url.hostname.toLowerCase();
    // Normalize lookalike chars to find hidden brand names
    var normalized = host;
    LOOKALIKES.forEach(function(pair) { normalized = normalized.replace(pair[0], pair[1]); });

    var found = BRANDS.filter(function(brand) {
      // Brand appears in normalized host but not as an exact match (that would be legit)
      return normalized.indexOf(brand) !== -1 && host.indexOf(brand) === -1;
    });
    var triggered = found.length > 0;
    return {
      name: "Typosquatting",
      desc: triggered
        ? ("Lookalike brand detected: \"" + found.join(", ") + "\" hidden in hostname via character substitution.")
        : "No lookalike character substitutions detected.",
      triggered: triggered,
      score: triggered ? 25 : 0
    };
  }

  /* -------------------------------------------------------
     Check 05 — Brand in subdomain (not in real domain)
     ------------------------------------------------------- */
  function checkSubdomainBrand(url) {
    var parts = url.hostname.split(".");
    if (parts.length < 3) return { name:"Subdomain Brand Abuse", desc:"No suspicious subdomains detected.", triggered:false, score:0 };
    var subs = parts.slice(0, -2).join(".").toLowerCase();
    var realDomain = parts.slice(-2)[0].toLowerCase();
    var foundInSub = BRANDS.filter(function(b) { return subs.indexOf(b) !== -1 && realDomain.indexOf(b) === -1; });
    var triggered = foundInSub.length > 0;
    return {
      name: "Subdomain Brand Abuse",
      desc: triggered
        ? ("Brand name \"" + foundInSub[0] + "\" appears only in the subdomain — the real domain is " + parts.slice(-2).join(".") + ".")
        : "Brand names appear in the correct domain position.",
      triggered: triggered,
      score: triggered ? 22 : 0
    };
  }

  /* -------------------------------------------------------
     Check 06 — Phishing keywords in path / query
     ------------------------------------------------------- */
  function checkKeywords(url) {
    var target = (url.pathname + url.search).toLowerCase();
    var hits = PHISH_KEYWORDS.filter(function(rx) { return rx.test(target); });
    var triggered = hits.length >= 2;
    return {
      name: "Phishing Keywords",
      desc: triggered
        ? (hits.length + " phishing-related keywords found in the URL path/query (verify, secure, login, etc.).")
        : (hits.length <= 1
          ? "No unusual keyword density detected."
          : "One phishing keyword present — borderline."),
      triggered: triggered,
      score: triggered ? Math.min(hits.length * 5, 15) : 0
    };
  }

  /* -------------------------------------------------------
     Check 07 — Excessive hyphens in domain
     ------------------------------------------------------- */
  function checkHyphens(url) {
    var host = url.hostname;
    var count = (host.match(/-/g) || []).length;
    var triggered = count >= 3;
    return {
      name: "Excessive Hyphens",
      desc: triggered
        ? (count + " hyphens in domain — attackers use hyphens to build long, brand-mimicking domains.")
        : (count + " hyphen(s) — within normal range."),
      triggered: triggered,
      score: triggered ? 10 : 0
    };
  }

  /* -------------------------------------------------------
     Check 08 — @ symbol in URL (credential hijack trick)
     ------------------------------------------------------- */
  function checkAt(url) {
    var raw = url.href;
    var triggered = raw.indexOf("@") !== -1 && raw.indexOf("@") < raw.indexOf(url.hostname);
    return {
      name: "@ Symbol in URL",
      desc: triggered
        ? "An @ symbol appears before the hostname — browsers ignore everything before it, masking the real destination."
        : "No @ symbol misuse detected.",
      triggered: triggered,
      score: triggered ? 30 : 0
    };
  }

  /* -------------------------------------------------------
     Check 09 — URL Shortener
     ------------------------------------------------------- */
  function checkShortener(url) {
    var host = url.hostname.toLowerCase();
    var triggered = SHORTENERS.some(function(s) { return host === s || host.endsWith("." + s); });
    return {
      name: "URL Shortener",
      desc: triggered
        ? "This URL passes through a shortener service — the real destination is hidden."
        : "URL resolves to a direct domain, not a shortener.",
      triggered: triggered,
      score: triggered ? 15 : 0
    };
  }

  /* -------------------------------------------------------
     Check 10 — URL length (very long = suspicious)
     ------------------------------------------------------- */
  function checkLength(url) {
    var len = url.href.length;
    var triggered = len > 100;
    return {
      name: "URL Length",
      desc: triggered
        ? ("URL is " + len + " characters — unusually long URLs are often used to obscure the real destination.")
        : ("URL is " + len + " characters — within normal range."),
      triggered: triggered,
      score: triggered ? (len > 150 ? 10 : 5) : 0
    };
  }

  /* -------------------------------------------------------
     Run all checks and compute final score
     ------------------------------------------------------- */
  function analyze(raw) {
    var url = parseURL(raw);
    if (!url) return null;

    var checks = [
      checkSSL(url),
      checkIP(url),
      checkTLD(url),
      checkTyposquat(url),
      checkSubdomainBrand(url),
      checkKeywords(url),
      checkHyphens(url),
      checkAt(url),
      checkShortener(url),
      checkLength(url)
    ];

    var rawScore = checks.reduce(function(sum, c) { return sum + c.score; }, 0);
    var score    = Math.min(rawScore, 100);

    var level, color;
    if (score <= 25)      { level = "LOW RISK";    color = "#49C5BB"; }
    else if (score <= 59) { level = "MEDIUM RISK"; color = "#E8C339"; }
    else                  { level = "HIGH RISK";   color = "#E2574C"; }

    return { url: url, checks: checks, score: score, level: level, color: color };
  }

  return { analyze: analyze };
})();
