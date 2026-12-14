/* =========================================================
   SecuriFeed — js/app.js
   Tab controller + analyzer UI rendering + boot.
   ========================================================= */
"use strict";

/* ---------------------------------------------------------
   Tab system
   --------------------------------------------------------- */
(function () {
  var tabBtns = document.querySelectorAll(".tab-btn");
  var tabPanes = document.querySelectorAll(".tab-content");

  tabBtns.forEach(function (btn) {
    btn.addEventListener("click", function () {
      var target = btn.getAttribute("data-tab");

      tabBtns.forEach(function (b) { b.classList.remove("active"); });
      tabPanes.forEach(function (p) { p.classList.add("hidden"); p.classList.remove("active"); });

      btn.classList.add("active");
      var pane = document.getElementById("tab-" + target);
      if (pane) { pane.classList.remove("hidden"); pane.classList.add("active"); }

      // Lazy-load news on first visit
      if (target === "news") NewsFeed.load();
    });
  });
})();

/* ---------------------------------------------------------
   Analyzer UI
   --------------------------------------------------------- */
(function () {
  var input      = document.getElementById("url-input");
  var analyzeBtn = document.getElementById("analyze-btn");
  var resetBtn   = document.getElementById("reset-btn");
  var results    = document.getElementById("results");
  var quickTests = document.getElementById("quick-tests");
  var dialArc    = document.getElementById("dial-arc");
  var dialScore  = document.getElementById("dial-score");
  var verdictLbl = document.getElementById("verdict-label");
  var sslIcon    = document.getElementById("ssl-icon");
  var sslTitle   = document.getElementById("ssl-title");
  var sslDetail  = document.getElementById("ssl-detail");
  var sslStatus  = document.getElementById("ssl-status");
  var domainParts = document.getElementById("domain-parts");
  var breakdown  = document.getElementById("breakdown-list");

  /* Circumference of r=50 circle ≈ 314 */
  var CIRC = 314;

  function renderScore(score, color) {
    var offset = CIRC - (score / 100) * CIRC;
    dialArc.style.strokeDashoffset = offset;
    dialArc.style.stroke = color;
    dialScore.textContent = score;
    dialScore.style.fill  = color;
  }

  function renderSSL(sslCheck) {
    if (!sslCheck.triggered) {
      sslIcon.textContent  = "🔒";
      sslTitle.textContent = "HTTPS — Encrypted";
      sslTitle.style.color = "var(--teal)";
      sslDetail.textContent = "Connection is encrypted. Certificate is assumed valid by the browser.";
    } else {
      sslIcon.textContent  = "⚠";
      sslTitle.textContent = "HTTP — No Encryption";
      sslTitle.style.color = "var(--red)";
      sslDetail.textContent = "No encryption. Any data entered on this page is transmitted in plain text.";
    }
  }

  function renderDomainParts(url) {
    var host  = url.hostname;
    var parts = host.split(".");
    var tld   = parts[parts.length - 1];
    var domain = parts.length >= 2 ? parts[parts.length - 2] + "." + tld : host;
    var subs  = parts.length > 2 ? parts.slice(0, -2).join(".") : "—";
    var path  = url.pathname + url.search || "/";

    domainParts.innerHTML = [
      { label: "Protocol",  val: url.protocol.replace(":", "") },
      { label: "Subdomain", val: subs },
      { label: "Domain",    val: domain },
      { label: "Path",      val: path.length > 40 ? path.slice(0, 40) + "…" : path }
    ].map(function (row) {
      return '<div class="domain-part-row">' +
        '<span class="dp-label">' + row.label + '</span>' +
        '<span class="dp-val">'   + row.val   + '</span>' +
        '</div>';
    }).join("");
  }

  function renderBreakdown(checks) {
    breakdown.innerHTML = checks.map(function (c) {
      var cls  = c.triggered ? "triggered" : (c.score === 0 ? "ok" : "info");
      var icon = c.triggered ? "⚠" : "✓";
      var pts  = c.triggered ? ("+" + c.score) : "0";
      return (
        '<div class="bd-item ' + cls + '">' +
          '<span class="bd-icon">' + icon + '</span>' +
          '<div class="bd-body">' +
            '<div class="bd-name">' + c.name + '</div>' +
            '<div class="bd-desc">' + c.desc + '</div>' +
          '</div>' +
          '<span class="bd-score">' + pts + '</span>' +
        '</div>'
      );
    }).join("");
  }

  function runAnalysis(raw) {
    if (!raw || !raw.trim()) {
      input.style.borderColor = "var(--red)";
      setTimeout(function () { input.style.borderColor = ""; }, 1000);
      return;
    }

    var result = Analyzer.analyze(raw);
    if (!result) {
      input.style.borderColor = "var(--red)";
      input.setAttribute("placeholder", "Invalid URL — include http:// or https://");
      setTimeout(function () { input.style.borderColor = ""; }, 1200);
      return;
    }

    var sslCheck = result.checks.find(function (c) { return c.type === "ssl"; }) || result.checks[0];

    renderScore(result.score, result.color);
    verdictLbl.textContent = result.level;
    verdictLbl.style.color = result.color;
    renderSSL(sslCheck);
    renderDomainParts(result.url);
    renderBreakdown(result.checks);

    quickTests.style.display = "none";
    results.classList.remove("hidden");
    results.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  analyzeBtn.addEventListener("click", function () { runAnalysis(input.value); });

  input.addEventListener("keydown", function (e) {
    if (e.key === "Enter") runAnalysis(input.value);
  });

  resetBtn.addEventListener("click", function () {
    results.classList.add("hidden");
    quickTests.style.display = "";
    input.value = "";
    input.focus();
    /* Reset dial */
    dialArc.style.strokeDashoffset = CIRC;
    dialArc.style.stroke = "#E2574C";
    dialScore.textContent = "0";
    dialScore.style.fill  = "#E8EDF3";
    verdictLbl.textContent = "—";
    verdictLbl.style.color = "";
  });

  /* Quick test buttons */
  document.querySelectorAll(".quick-btn").forEach(function (btn) {
    btn.addEventListener("click", function () {
      var url = btn.getAttribute("data-url");
      input.value = url;
      runAnalysis(url);
    });
  });
})();

/* ---------------------------------------------------------
   Boot
   --------------------------------------------------------- */
PhishGame.init();
