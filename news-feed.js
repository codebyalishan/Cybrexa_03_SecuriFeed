/* =========================================================
   SecuriFeed — js/news-feed.js
   Loads news from data/news-data.json and renders cards.
   ========================================================= */
"use strict";

var NewsFeed = (function () {

  function renderCard(item) {
    return (
      '<article class="news-card">' +
        '<span class="nc-tag ' + item.category + '">' + item.category.toUpperCase() + '</span>' +
        '<h3>' + item.title + '</h3>' +
        '<p>' + item.summary + '</p>' +
        '<div class="nc-footer">' +
          '<span class="nc-source">' + item.source + '</span>' +
          '<span>' + item.date + '</span>' +
        '</div>' +
      '</article>'
    );
  }

  function load() {
    var grid = document.getElementById("news-grid");
    if (!grid) return;

    fetch("data/news-data.json")
      .then(function (r) { return r.json(); })
      .then(function (data) {
        grid.innerHTML = data.map(renderCard).join("");
      })
      .catch(function () {
        grid.innerHTML =
          '<p class="mono" style="color:var(--dim);padding:20px 0;">' +
          'Feed unavailable — open via a local server (python3 -m http.server) to load JSON data.' +
          '</p>';
      });
  }

  return { load: load };
})();
