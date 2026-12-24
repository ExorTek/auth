import { NAME, VERSION, TYPE, CRAWLER, FETCHER, CLI, LIBRARY } from '../constants.js';

const CRAWLER_PROPS = [NAME, VERSION, [TYPE, CRAWLER]];
const FETCHER_PROPS = [NAME, VERSION, [TYPE, FETCHER]];

// CRAWLERS

export const crawlerRules = [
  // Search engine crawlers
  [
    /(googlebot|google-inspectiontool|storebot-google)(?:-image|-video|-news)?\/?([\w.]*)/i,
    /((?:adsbot|apis|mediapartners)-google(?:-mobile)?)(?:\/([\w.]+))?/i,
  ],
  CRAWLER_PROPS,

  [/(bingbot|adidxbot|bingpreview)\/([\w.]+)/i],
  CRAWLER_PROPS,

  [
    /(yandex(?:(?:mobile)?(?:accessibility|additional|com|renderresources|screenshot|sprav)?bot|image(?:s|resizer)|adnet|blogs|favicons|market|media|metrika|news|ontodb(?:api)?|partner|rca|tracker|turbo|verti(?:cal)?s|webmaster|video(?:parser)?))\/([\w.]+)/i,
  ],
  CRAWLER_PROPS,

  [/(baiduspider[-imagevdonwsfcpr]{0,7})\/?([\w.]*)/i],
  CRAWLER_PROPS,

  [/(duckduckbot|duckduckgo-favicons-bot)\/([\w.]+)/i],
  CRAWLER_PROPS,

  [/(msnbot(?:-media)?)\/?([\w.]*)/i],
  CRAWLER_PROPS,

  [/(yahoo! slurp)(?:\/([\w.]+))?/i],
  CRAWLER_PROPS,

  [/(applebot(?:-extended)?)\/?([\w.]*)/i],
  CRAWLER_PROPS,

  [/(seekportbot|mojeekbot|qwantbot(?:-news)?|yepbot|bravebot|kagibot|iaskbot|perplexitybot)\/([\w.-]+)/i],
  CRAWLER_PROPS,

  [/(seznambot|yeti)\/([\w.]+)/i],
  CRAWLER_PROPS,

  [/(sogou (?:pic|head|web|orion|news) spider)\/([\w.]+)/i],
  CRAWLER_PROPS,

  [/(coccocbot-(?:image|web))\/([\w.]+)/i],
  CRAWLER_PROPS,

  [/(daum(?:oa)?(?:-image)?|hubspot crawler)[ /]([\w.]+)/i],
  CRAWLER_PROPS,

  [/(y!?j-(?:asr|br[uw]|dscv|mmp|vsidx|wsc))\/([\w.]+)/i],
  CRAWLER_PROPS,

  // AI training crawlers
  [/(gptbot|openai-searchbot|openai image downloader)\/([\w.]+)/i],
  CRAWLER_PROPS,

  [/(claude(?:bot|-searchbot|-web)|anthropic-ai)\/?([\w.]*)/i],
  CRAWLER_PROPS,

  [/(deepseekbot|chatglm-spider|kimibot(?:-search)?|pangu(?:bot)?)\/([\w.]+)/i],
  CRAWLER_PROPS,

  [/(ccbot|cohere-training-data-crawler)\/([\w.]+)/i],
  CRAWLER_PROPS,

  [/(bytespider|tiktokspider|facebookbot|meta-(?:externalagent|externalads|webindexer))\/?([\w.]*)/i],
  CRAWLER_PROPS,

  [/(amazonbot|amzn-searchbot)\/([\w.]+)/i],
  CRAWLER_PROPS,

  // PetalBot sends no version; the bare word "petal" needs one (Petal Search app).
  [/(petalbot)\/?([\w.]*)/i],
  CRAWLER_PROPS,

  [
    /(xai-bot|youbot|petal|huggingface-bot|replicate-bot|runpod-bot|together-bot|timpibot|sbintuitionsbot|kangaroo bot)\/([\w.]+)/i,
  ],
  CRAWLER_PROPS,

  [/\b(google-extended|google-notebooklm|google-cloudvertexbot|google-?other(?:-image|-video)?|google-safety)/i],
  [NAME, [TYPE, CRAWLER]],

  // SEO crawlers
  [/(ahrefsbot|(?:semrush|splitsignal)bot[\w-]*|dotbot|mj12bot|screaming frog seo spider)\/([\w.]+)/i],
  CRAWLER_PROPS,

  [/(dataforseobot|brightedge crawler|audisto crawler|siteimprovebot|oncrawl|coveobot|diffbot|turnitinbot)\/([\w.]*)/i],
  CRAWLER_PROPS,

  [/(algolia crawler(?:[\w ]*)?)\/([\w.]+)/i],
  CRAWLER_PROPS,

  [/(blexbot|aihitbot|zumbot)\/([\w.]+)/i],
  CRAWLER_PROPS,

  // Archive crawlers
  [/(ia_archiver|archive\.org_bot)\/?([\w.]*)/i],
  CRAWLER_PROPS,

  [/(webzio(?:-extended)?|omgili(?:bot)?)\/([\w.]*)/i],
  CRAWLER_PROPS,

  // Advertising
  [/(criteobot|contxbot|baidu-ads)\/([\w.]+)/i],
  CRAWLER_PROPS,

  // Security
  [/(virustotal)/i],
  [NAME, [TYPE, CRAWLER]],

  // Catch-all crawlers
  [
    /(360spider(?:-image|-video)?|v0bot|(?:firecrawl|twin)agent|velenpublicwebcrawler|magpie-crawler|cloudflare-autorag|atlassian(?:-|bot)|yacybot|imagesiftbot)\/?([\w.]*)/i,
  ],
  CRAWLER_PROPS,

  [/(ev-crawler)\/([\w.]+)/i],
  [[NAME, 'Headline'], VERSION, [TYPE, CRAWLER]],

  [/(yandexbot\/[\w.]+; mirrordetector)/i],
  [
    [NAME, /\/.+;/gi, ''],
    [TYPE, CRAWLER],
  ],

  [
    /\b(awario(?:smart|rss)?bot|exabot|surdotlybot|swiftbot|onespot-scraper|cotoyogi|freespoke|marginalia|proximic|teoma|elastic|linespider|yisouspider|startpageprivateimageproxy)/i,
  ],
  [NAME, [TYPE, CRAWLER]],

  [/\b(googledocs|google-pagerenderer|googleproducer|siteimprove(?=bot|\.com))/i],
  [NAME, [TYPE, CRAWLER]],

  // Automation / headless browsers
  [/(headlesschrome|phantomjs)\/?([\w.]*)/i],
  CRAWLER_PROPS,

  [/\b(selenium|playwright|cypress|puppeteer|zombie\.js|nightmare|webdriver)\b/i],
  [NAME, [TYPE, CRAWLER]],

  // Security scanners
  [/(nmap scripting engine|nikto|nessus|acunetix|openvas|masscan|qualys)\/([\w.]*)/i],
  CRAWLER_PROPS,

  [/\b(shodan|censys|burp suite|aws security scanner|zgrab)\/([\w.]*)/i],
  CRAWLER_PROPS,

  // Payment webhooks
  [/(stripe)\/([\w.]+)/i, /(braintree-webhooks)\/([\w.]+)/i, /(adyen httpclient)\/([\w.]+)/i],
  FETCHER_PROPS,

  [/paypal ipn/i],
  [
    [NAME, 'PayPal IPN'],
    [TYPE, FETCHER],
  ],

  // Performance tools
  [/(gtmetrix|webpagetest|google page speed insights|pagespeed)\/([\w.]*)/i],
  FETCHER_PROPS,

  [/\b(pingdom|chrome-lighthouse)\b/i],
  [NAME, [TYPE, FETCHER]],

  // Link validators
  [/(w3c-checklink|w3c_validator|broken-link-checker|linkchecker)\/([\w.]*)/i],
  CRAWLER_PROPS,

  // Monitoring / APM
  [/(newrelicpinger|dynatracesynthetic|zabbix|nagios|sentry|datadog agent)\/([\w.]*)/i],
  FETCHER_PROPS,

  // AI agents (coding tools)
  [/(claude-code|manus-user|cursor)\/([\w.]+)/i],
  FETCHER_PROPS,

  // SaaS tools
  [/(hotjar|wappalyzer|whatcms|hubspot marketing grader)\/([\w.]*)/i],
  CRAWLER_PROPS,
];

// FETCHERS

export const fetcherRules = [
  // Social preview fetchers
  [/(twitterbot|redditbot|pinterestbot|linkedinbot|discordbot|telegrambot|whatsapp)\/([\w.]+)/i],
  FETCHER_PROPS,

  [/(slackbot(?:-linkexpanding|-imgproxy)?|slack-imgproxy)(?:[ /](\d[\w.]*))?/i],
  FETCHER_PROPS,

  [/(bluesky) cardyb\/([\w.]+)/i],
  FETCHER_PROPS,

  [/(facebookexternalhit|facebookcatalog|meta-externalfetcher)\/([\w.]+)/i],
  FETCHER_PROPS,

  [/snap url preview/i],
  [
    [NAME, 'Snapchat Preview'],
    [TYPE, FETCHER],
  ],

  // AI assistant fetchers
  [/(chatgpt-user|amzn-user|claude-user|perplexity-user|mistralai-user|kimi-user|cohere-ai)\/([\w.]+)/i],
  FETCHER_PROPS,

  [/(duckassistbot|gemini-deep-research)\/([\w.]+)/i],
  FETCHER_PROPS,

  [/agent-(novaact)\/([\w.]+)/i],
  FETCHER_PROPS,

  // Monitoring
  [/(uptimerobot|better uptime bot|uptimebot)\/([\w.]+)/i],
  FETCHER_PROPS,

  [/(google-site-verification|feedfetcher-google|googleimageproxy|google-read-aloud)/i],
  [NAME, [TYPE, FETCHER]],

  // Feed fetchers
  [/(feedly(?:bot)?)\/([\w.]+)/i],
  FETCHER_PROPS,

  [/(flipboardproxy)\/([\w.]+)/i],
  FETCHER_PROPS,

  // Misc fetchers
  [/(skypeuripreview) preview\/([\w.]+)/i],
  FETCHER_PROPS,

  [
    /(asana|bitlybot|blueno|bufferlinkpreviewbot|hubspot page fetcher|iframely|rogerbot|siteauditbot|zoombot|vercelbot|vercel(?:flags|tracing|-(favicon|screenshot)-bot))\/([\w.]+)/i,
  ],
  FETCHER_PROPS,

  [/(kakaotalk-scrap|mastodon)\/([\w.]+)/i],
  FETCHER_PROPS,

  [/(yandex(?:calendar|direct(?:dyn)?|fordomain|pagechecker|searchshop)|yadirectfetcher)\/([\w.]+)/i],
  FETCHER_PROPS,

  [
    /((?:better uptime |keybase|telegram|vercel)bot|lighthouse$|gemini-deep-research|google(?:docs|imageproxy|-read-aloud|-pagerenderer|producer)|snap url preview)/i,
  ],
  [NAME, [TYPE, FETCHER]],
];

// CLI TOOLS

export const cliRules = [
  [/(wget|curl|httpie|powershell)[\/ ]\(?([\w.-]+)/i, /(lynx|elinks)[\/ ]([\w.]+)/i],
  [NAME, VERSION, [TYPE, CLI]],
];

// LIBRARIES

export const libraryRules = [
  [
    /^((?:apache|go|java)-http-?client|axios|bun|dart|deno|got|(?:guzzle|lua-resty-|ocaml-co|ok)http|hackney|http\.rb|java|jetty|libwww-perl|needle|node(?:\.js|-fetch|-superagent)|php-soap|postmanruntime|python-(?:httpx|urllib[23]?|requests)|rest-client|scrapy)\/([\w.]+)/i,
    /(aiohttp|jsdom|nutch|undici)\/([\w.-]+)/i,
    /(adobeair)\/([\w.]+)/i,
  ],
  [NAME, VERSION, [TYPE, LIBRARY]],

  [/(node-fetch|phpcrawl|undici)/i],
  [NAME, [TYPE, LIBRARY]],
];
