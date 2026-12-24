---
'@exortek/ua': patch
---

`detectBot()` classifies Google's ad crawlers, Slack's link-preview fetchers and Lighthouse. `AdsBot-Google`, `AdsBot-Google-Mobile` and `Mediapartners-Google` are reported under their full names in the advertising category (they were `AdsBot` / `Mediapartners` with the generic category), and `APIs-Google` under its full name. `Slackbot`, `Slackbot-LinkExpanding` and `Slack-ImgProxy` are social-preview fetchers (`Slack-ImgProxy` and an unversioned Slackbot were not detected), and `Chrome-Lighthouse` is a performance fetcher. `verifyCrawler()` checks the renamed Google crawlers against google.com as before.
