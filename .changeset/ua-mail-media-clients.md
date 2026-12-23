---
"@exortek/ua": patch
---

Name mail, media-player and feed-reader clients that send a WebKit or Gecko token. The User-Agent Thunderbird really sends (`Mozilla/5.0 (…) Gecko/20100101 Thunderbird/115.10.1`) was parsed as browser "Mozilla 5.0" and iTunes as "WebKit", both without a `type`, because the generic fallback rules ran first. They now parse as Thunderbird (`type: 'email'`) and iTunes (`type: 'mediaplayer'`).
