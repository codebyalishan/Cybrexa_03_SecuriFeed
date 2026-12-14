/* =========================================================
   SecuriFeed — js/game.js
   10-round phishing URL identification quiz.
   ========================================================= */
"use strict";

var PhishGame = (function () {

  var ROUNDS = [
    {
      safe:  "https://www.paypal.com/signin",
      phish: "http://paypa1-secure.tk/signin",
      explain: "paypa1-secure.tk uses a '1' instead of 'l', a free .tk TLD, and HTTP — three simultaneous red flags."
    },
    {
      safe:  "https://accounts.google.com/login",
      phish: "http://google-accounts-verify.xyz/login",
      explain: "The real domain is google-accounts-verify.xyz — Google has nothing to do with it despite appearing in the path-like subdomain structure."
    },
    {
      safe:  "https://www.amazon.com/orders",
      phish: "http://192.168.50.20/amazon/account/update",
      explain: "Legitimate services never use raw IP addresses for user-facing pages."
    },
    {
      safe:  "https://linkedin.com/in/profile",
      phish: "https://linkedin.com.secure-verify.ml/profile",
      explain: "The real domain here is secure-verify.ml — LinkedIn is in the subdomain, not the actual domain."
    },
    {
      safe:  "https://www.netflix.com/account",
      phish: "http://netf1ix-account-confirm.online/billing/update",
      explain: "netf1ix replaces 'l' with '1', uses HTTP, has multiple hyphens, .online TLD, and the words confirm and update in the path."
    },
    {
      safe:  "https://github.com/login",
      phish: "https://bit.ly/gh-login-verify",
      explain: "URL shorteners hide the real destination. This could lead anywhere."
    },
    {
      safe:  "https://www.microsoft.com/en-us/account",
      phish: "https://micros0ft-support.com/account/verify/password",
      explain: "'0' replacing 'o' in microsoft, plus verify and password keywords in the path."
    },
    {
      safe:  "https://www.apple.com/shop/buy-iphone",
      phish: "http://apple-id-suspended-verify.cf/account/recover",
      explain: "Multiple hyphens, .cf (free Freenom TLD), HTTP, and suspended/verify/recover are classic scare-tactic phishing words."
    },
    {
      safe:  "https://twitter.com/i/notifications",
      phish: "https://twitter.com@phish-site.ru/i/notifications",
      explain: "The @ symbol tricks browsers into ignoring twitter.com — the real destination is phish-site.ru."
    },
    {
      safe:  "https://www.dropbox.com/login",
      phish: "http://dr0pbox-secure-login-update-account-verify.com/signin",
      explain: "dr0pbox (digit substitution), 5+ hyphens, HTTP, and the URL is 67 characters — every major warning sign at once."
    }
  ];

  var state = { round: 0, score: 0, answered: false };

  var startBtn   = document.getElementById("start-btn");
  var replayBtn  = document.getElementById("replay-btn");
  var gameStart  = document.getElementById("game-start");
  var gameRound  = document.getElementById("game-round");
  var gameEnd    = document.getElementById("game-end");
  var roundCtr   = document.getElementById("round-counter");
  var scoreCtr   = document.getElementById("score-counter");
  var optWrap    = document.getElementById("game-options");
  var feedbackEl = document.getElementById("game-feedback");
  var endTitle   = document.getElementById("end-title");
  var endScore   = document.getElementById("end-score");
  var endMessage = document.getElementById("end-message");

  function show(el)  { el.classList.remove("hidden"); }
  function hide(el)  { el.classList.add("hidden"); }

  function shuffle(arr) {
    var a = arr.slice();
    for (var i = a.length - 1; i > 0; i--) {
      var j = Math.floor(Math.random() * (i + 1));
      var t = a[i]; a[i] = a[j]; a[j] = t;
    }
    return a;
  }

  function renderRound() {
    var r = ROUNDS[state.round];
    state.answered = false;

    roundCtr.textContent = "Round " + (state.round + 1) + " / " + ROUNDS.length;
    scoreCtr.textContent = "Score: " + state.score;

    hide(feedbackEl);
    feedbackEl.className = "game-feedback hidden";

    var opts = shuffle([
      { url: r.safe,  isPhish: false },
      { url: r.phish, isPhish: true  }
    ]);

    optWrap.innerHTML = opts.map(function (o, i) {
      return '<button class="game-opt" data-phish="' + o.isPhish + '">' + o.url + '</button>';
    }).join("");

    optWrap.querySelectorAll(".game-opt").forEach(function (btn) {
      btn.addEventListener("click", function () { handleAnswer(btn, r); });
    });
  }

  function handleAnswer(btn, r) {
    if (state.answered) return;
    state.answered = true;

    var isPhish = btn.getAttribute("data-phish") === "true";
    var correct = isPhish;

    if (correct) state.score++;

    // Highlight all buttons
    optWrap.querySelectorAll(".game-opt").forEach(function (b) {
      b.disabled = true;
      var p = b.getAttribute("data-phish") === "true";
      if (p) b.classList.add("correct");
    });
    if (!correct) btn.classList.add("wrong");

    // Feedback
    feedbackEl.className = "game-feedback " + (correct ? "correct-fb" : "wrong-fb");
    feedbackEl.innerHTML =
      (correct ? "✓ Correct! " : "✗ Wrong. ") +
      r.explain +
      '<br><button class="next-btn" id="next-btn">' +
        (state.round + 1 < ROUNDS.length ? "Next Round →" : "See Results →") +
      "</button>";
    show(feedbackEl);

    document.getElementById("next-btn").addEventListener("click", function () {
      state.round++;
      if (state.round < ROUNDS.length) {
        renderRound();
      } else {
        showEnd();
      }
    });
  }

  function showEnd() {
    hide(gameRound);
    show(gameEnd);

    var s = state.score;
    var t = ROUNDS.length;
    endScore.textContent = s + " / " + t;

    if (s === t)        { endTitle.textContent = "Perfect Score!";       endMessage.textContent = "Flawless. You spotted every phishing URL."; }
    else if (s >= 8)    { endTitle.textContent = "Excellent!";           endMessage.textContent = "Strong threat instincts — you caught most attacks."; }
    else if (s >= 6)    { endTitle.textContent = "Good Work";            endMessage.textContent = "You're getting there — review the Learning Doc for the patterns you missed."; }
    else if (s >= 4)    { endTitle.textContent = "Needs Practice";       endMessage.textContent = "A few tricky ones slipped through. Study the detection breakdown and replay."; }
    else                { endTitle.textContent = "Keep Studying";        endMessage.textContent = "Phishing URLs are designed to fool — read the Learning Doc and try again."; }
  }

  function startGame() {
    state.round  = 0;
    state.score  = 0;
    hide(gameStart);
    hide(gameEnd);
    show(gameRound);
    renderRound();
  }

  function init() {
    if (startBtn)  startBtn.addEventListener("click",  startGame);
    if (replayBtn) replayBtn.addEventListener("click", startGame);
  }

  return { init: init };
})();
