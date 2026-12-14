# SecuriFeed — PhishDetect

Cybrexa Cybersecurity Internship — Project 03/04

**Live demo:** cybrexa-securifeed.netlify.app

## Modules

| # | Module | Description |
|---|--------|-------------|
| 01 | URL Analyzer | 10-check risk engine, score 0–100, Green/Yellow/Red verdict |
| 02 | Threat Feed | 12 realistic cybersecurity headlines from static JSON |
| 03 | PhishGame | 10-round phishing URL quiz with explanations |
| 04 | Learning Doc | Written guide covering 5 major phishing patterns |

## Detection Checks (Analyzer)

1. Protocol — HTTP vs HTTPS
2. IP Address URL
3. Suspicious TLD (.tk .ml .xyz etc.)
4. Typosquatting via lookalike character normalization
5. Brand in subdomain (not real domain)
6. Phishing keyword density in path/query
7. Excessive hyphens in domain
8. @ symbol in URL (credential hijack trick)
9. URL shortener detection
10. Excessive URL length

**Accuracy:** 8/10 on standard test URLs (80%+).

## File Structure

```
SecuriFeed/
├── index.html
├── favicon.svg
├── css/
│   ├── main.css
│   ├── analyzer.css
│   └── news.css
├── js/
│   ├── analyzer.js
│   ├── news-feed.js
│   ├── game.js
│   └── app.js
├── data/
│   └── news-data.json
└── README.md
```

## Running locally

```bash
python3 -m http.server 8000
```

The news feed uses `fetch()` to load JSON — requires a local server (not file://).

## Stack

Vanilla HTML5 / CSS3 / JavaScript. No frameworks, no build step. All analysis runs client-side.
