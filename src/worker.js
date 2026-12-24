import { DurableObject } from "cloudflare:workers";

/* Feeds: weight = points added on a hit. cat = what the list tracks. */
// Curated lists of whole criminal networks publish blocks up to /12, which the general limits reject.
const NETWORK_LIST_LIMITS = { maxBlock: 2097152, maxIps: 32000000 };
const FEEDS = [
  { id: "spamhaus_drop", limits: NETWORK_LIST_LIMITS, name: "Spamhaus DROP", cat: "hijacked networks", w: 50, url: "https://www.spamhaus.org/drop/drop_v4.json" },
  { id: "feodo", name: "abuse.ch Feodo C2", cat: "botnet C2", w: 50, url: "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt" },
  { id: "firehol_l1", limits: NETWORK_LIST_LIMITS, name: "FireHOL Level 1", cat: "aggregate", w: 35, url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset" },
  { id: "botvrij", name: "botvrij.eu", cat: "malware IOCs", w: 30, url: "https://www.botvrij.eu/data/ioclist.ip-dst.raw" },
  { id: "dshield", name: "DShield top blocks", cat: "attackers", w: 30, url: "https://feeds.dshield.org/block.txt", fmt: "dshield" },
  { id: "et_compromised", name: "ET compromised", cat: "compromised hosts", w: 30, url: "https://rules.emergingthreats.net/blockrules/compromised-ips.txt" },
  { id: "ipsum3", name: "IPsum (3+ lists)", cat: "aggregate", w: 35, url: "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/3.txt" },
  { id: "tor_exit", name: "Tor exit nodes", cat: "anonymizer", w: 30, url: "https://check.torproject.org/torbulkexitlist" },
  { id: "isc_top", name: "SANS ISC top attackers", cat: "attackers", w: 25, url: "https://isc.sans.edu/api/sources/attacks/1000/?json", fmt: "isc" },
  { id: "et_block", limits: NETWORK_LIST_LIMITS, name: "ET block list", cat: "attackers", w: 30, url: "https://rules.emergingthreats.net/fwrules/emerging-Block-IPs.txt" },
  { id: "cins", name: "CINS Army", cat: "attackers", w: 25, url: "https://cinsscore.com/list/ci-badguys.txt" },
  { id: "binarydefense", name: "Binary Defense", cat: "attackers", w: 25, url: "https://www.binarydefense.com/banlist.txt" },
  { id: "mass_scanner", name: "Maltrail mass scanners", cat: "scanners", w: 35, url: "https://raw.githubusercontent.com/stamparm/maltrail/master/data/mass_scanner.txt" },
  { id: "mass_scanner_cidr", name: "Maltrail scanner ranges", cat: "scanners", w: 35, url: "https://raw.githubusercontent.com/stamparm/maltrail/master/data/mass_scanner_cidr.txt" },
  { id: "blocklist_de", name: "blocklist.de", cat: "brute force", w: 30, url: "https://lists.blocklist.de/lists/all.txt" },
  { id: "brute_force", name: "Brute-force sources (GreenSnow, BruteForceBlocker)", cat: "brute force", w: 25, urls: ["https://blocklist.greensnow.co/greensnow.txt", "https://danger.rulez.sk/projects/bruteforceblocker/blist.php"] },
  { id: "open_proxies", name: "Open proxies (SOCKS, SSL proxies)", cat: "anonymizer", w: 30, urls: ["https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/socks_proxy_7d.ipset", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/sslproxies_7d.ipset"] },
  { id: "firehol_abusers_1d", name: "FireHOL abusers (24h)", cat: "abusers", w: 30, url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_abusers_1d.netset" },
  { id: "spam_bots", name: "Spam bot lists (StopForumSpam, BotScout, Sblam, CleanTalk)", cat: "spam bots", w: 25, urls: ["https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/stopforumspam_7d.ipset", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/botscout_1d.ipset", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/sblam.ipset", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/cleantalk_new_7d.ipset"] },
  { id: "nerd_bad", name: "CESNET NERD bad reputation", cat: "attackers", w: 40, url: "https://nerd.cesnet.cz/nerd/data/bad_ips.txt" },
  { id: "firehol_l2", name: "FireHOL Level 2", cat: "aggregate", w: 25, url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset" },
  { id: "threatfox", maxBytes: 16 * 1024 * 1024, name: "ThreatFox recent IOCs", cat: "malware IOCs", w: 60, url: "https://threatfox-api.abuse.ch/api/v1/", fmt: "threatfox" },
  { id: "vpn_ranges", name: "X4BNet VPN ranges", cat: "anonymizer", w: 35, url: "https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt" },
  { id: "firehol_webserver", name: "FireHOL web server attackers", cat: "attackers", w: 40, url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_webserver.netset" },
  { id: "firehol_l3", name: "FireHOL Level 3 (30d)", cat: "aggregate", w: 20, url: "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level3.netset" },
  { id: "spamhaus_drop_v6", limits: { minBits: 24 }, name: "Spamhaus DROP IPv6", cat: "hijacked networks", w: 50, url: "https://www.spamhaus.org/drop/drop_v6.json" },
  { id: "firehol_webclient", name: "FireHOL web client abusers", cat: "attackers", w: 25, url: "https://iplists.firehol.org/files/firehol_webclient.netset" },
  { id: "honeypot_web", name: "Project Honey Pot web abusers", cat: "attackers", w: 30, urls: ["https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/php_commenters_30d.ipset", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/php_harvesters_30d.ipset", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/php_spammers_30d.ipset", "https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/php_dictionary_30d.ipset"] },
  { id: "bl_apache", name: "blocklist.de web-server attacks", cat: "attackers", w: 40, url: "https://lists.blocklist.de/lists/apache.txt" },
  { id: "bl_bots", name: "blocklist.de bot attacks", cat: "attackers", w: 35, url: "https://lists.blocklist.de/lists/bots.txt" },
  { id: "bl_login", name: "blocklist.de login brute force", cat: "brute force", w: 40, url: "https://lists.blocklist.de/lists/bruteforcelogin.txt" },
];

const HOSTING_RE = /amazon|aws|google|microsoft|azure|digitalocean|ovh|hetzner|linode|akamai|vultr|choopa|oracle|alibaba|tencent|contabo|m247|leaseweb|scaleway|cherry servers|datacamp|hostinger|colocrossing|hostwinds|psychz|servers\.com|tc datacenter|vps|hosting|cloud|data ?center|dedicated/i;
const BOT_UA_RE = /bot|crawl|spider|scan|curl|wget|python|go-http|httpx|aiohttp|okhttp|java\/|libwww|axios|node-fetch|undici|scrapy|headless|phantom|puppeteer|playwright|selenium|nuclei|zgrab|masscan|censys|shodan|expanse|(?:^|[^a-z0-9])(?:mcp|webmcp|chatgpt-user|claude-user|claude-web|perplexity-user|anthropic-ai|googleother|google-inspectiontool|google-read-aloud|feedfetcher-google|mediapartners-google|bingpreview|facebookexternalhit|facebot|slurp)(?=[^a-z0-9]|$)/i;
// These sites do not publish machine-discovery endpoints. Match route boundaries,
// not ordinary content names such as /mcp-guide or /assets/mcp-logo.svg.
const DISCOVERY_PROBE_RE = /^\/(?:\.well-known\/(?:webmcp|mcp(?:\.json)?|ai-plugin\.json|agent(?:-card)?\.json|agents\.json)|mcp|webmcp)(?:\/|$)/i;

function automatedClientPolicy(request) {
  const cf = request.cf || {}, bm = cf.botManagement || {};
  // Verified identifies the operator of a bot; it is not permission to crawl.
  if (bm.verifiedBot === true || String(cf.verifiedBotCategory || "").trim()) {
    return { blocked: true, reason: "verified bot prohibited by site policy" };
  }
  if (bm.signedAgent === true) return { blocked: true, reason: "automated agent prohibited by site policy" };
  const ua = request.headers.get("user-agent") || "";
  if (BOT_UA_RE.test(ua) || CRAWLER_UA.some(([, pattern]) => pattern.test(ua))) {
    return { blocked: true, reason: "automated client prohibited by site policy" };
  }
  return { blocked: false, reason: "" };
}
const PROBE_RE = /(?:^|\/)(?:\.(?!well-known(?:\/|$))[^/]+|wp-(?:admin|login(?:\.php)?|config(?:\.php)?|includes|content)|xmlrpc(?:\.php)?|phpmyadmin|adminer(?:\.php)?|cgi-bin|id_rsa|credentials(?:\.json)?|service-account(?:\.json)?|adminsdk|_environment|_profiler|actuator|server-status|boaform|HNAP1|backup(?:\.[^/]+)?|docker-compose(?:\.(?:ya?ml|json))?|kubeconfig|terraform\.tfstate)(?:\/|$)|\.(?:sql|bak)$|\/(?:etc\/passwd|proc\/self)(?:\/|$)/i;
// Apps such as Copyparty serve their own scripts and styles from a dot folder (/.cpr/w/ui.css). A static file inside a
// dot folder is not reconnaissance unless the folder is one scanners hunt for (.git, .env, .aws and the like).
const SENSITIVE_DOT_RE = /(?:^|\/)\.(?:env|git|svn|hg|bzr|cvs|aws|ssh|gnupg|docker|kube|azure|gcloud|config|vscode|idea|terraform|circleci|github|gitlab|travis|npmrc|yarnrc|pypirc|netrc|pgpass|s3cfg|boto|htaccess|htpasswd|ds_store|bash_history|zsh_history|history|mysql_history|ftpconfig|remote-sync|sftp|composer|dockerenv|well-known)(?:[./_-]|$)/i;
const DOT_ASSET_RE = /^\/\.[a-z0-9_-]{1,24}\/(?:[a-z0-9_.-]+\/){0,4}[a-z0-9_.-]+\.(?:js|mjs|css|map|png|svg|ico|gif|jpe?g|webp|avif|woff2?|ttf|otf|wasm)$/i;
function isDotFolderAsset(paths, rawPath, method) {
  return (method === "GET" || method === "HEAD") && !/%2e|\.\./i.test(rawPath) &&
    paths.every((path) => DOT_ASSET_RE.test(path) && !SENSITIVE_DOT_RE.test(path));
}
const EXPLOIT_RE = /(?:%2e%2e|%252e|\.\.\/|\.\.\\|union(?:%20|\s)+select|(?:<|%3c)script|jndi:|(?:cmd|exec|command|powershell)=|(?:file|gopher|dict):\/\/)/i;
const PROBE_RE2 = new RegExp("(?:^|\\/)(?:vendor\\/phpunit|phpunit|eval-stdin\\.php|(?:shell|c99|wso|r57|b374k|webshell|cmd|alfa)\\.php|manager\\/html|jmx-console|invoker\\/readonly|solr\\/admin|_ignition|telescope|horizon|setup\\.cgi|login\\.cgi|owa\\/auth|autodiscover\\/autodiscover\\.xml|remote\\/login|dana-na|global-protect|sdk\\/weblanguage|onvif|ctrlt\\/deviceupgrade|gponform|picsdesc\\.xml|stssys\\.htm|console\\/login|jenkins|hudson|struts|druid|nacos|(?:firebase|gcloud|gcp|google|aws|azure|service|svc)[-_]?(?:account|key|keys|credentials|creds|adminsdk|secret|secrets)[^/]{0,24}\\.(?:json|ya?ml)|[\\w.-]{0,30}(?:service[-_]?account|serviceaccount)[\\w.-]{0,24}\\.(?:json|ya?ml)|keyfile\\.json|key\\.json|secrets?\\.(?:json|ya?ml)|\\.php\\d?\\.(?:bak|old|swp|save|txt))(?:\\/|$|\\?)", "i");
const EXPLOIT_RE2 = new RegExp("(?:['\"][\\s+]*(?:or|and)[\\s+]+['\"\\d\\w]+[\\s+]*=|\\b(?:or|and)[\\s+]+\\d+[\\s+]*=[\\s+]*\\d+|sleep[\\s+]*\\([\\s+]*\\d|benchmark[\\s+]*\\(|waitfor[\\s+]+delay|information_schema|load_file[\\s+]*\\(|into[\\s+]+(?:out|dump)file|\\$\\{[^}]{1,80}\\}|(?:^|[^a-z])(?:eval|system|passthru|shell_exec|base64_decode|assert)[\\s+]*\\(|(?:php|expect|phar|zip):\\/\\/|data:text\\/html|\\/bin\\/(?:ba)?sh|cmd\\.exe|\\b(?:wget|curl)[\\s+]+https?:|%0d%0a|\\bon(?:error|load|mouseover)[\\s+]*=|javascript:|;\\.(?:css|js|png|jpe?g|gif|ico|svg|woff2?)\\b|\\.(?:php|asp|aspx|jsp)(?:;|%00)|(?:allow_url_include|auto_prepend_file)[\\s+]*=)", "i");
const SUSPICIOUS_METHOD_RE = /^(TRACE|CONNECT|TRACK|PROPFIND)$/i;
const ASSET_RE = /\.(js|mjs|css|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|map|mp3|wav|ogg|mp4|webm|wasm)$/i;
let PRO_HOSTS = new Set(["play.scotthome.xyz"]);
let ACCOUNT_ID = "a0c01e7692d33cb4602f72fd4f974c5a";
// Deployment settings come from wrangler vars (see wrangler.jsonc); the values in the code are fallbacks.
let configApplied = false;
function applyConfig(env) {
  if (configApplied || !env) return;
  configApplied = true;
  const list = (v) => String(v || "").split(",").map((x) => x.trim()).filter(Boolean);
  if (env.ACCOUNT_ID) ACCOUNT_ID = String(env.ACCOUNT_ID);
  if (env.PRO_HOSTS) PRO_HOSTS = new Set(list(env.PRO_HOSTS).map((h) => h.toLowerCase()));
  if (env.ZONE_IDS) CF_ZONE_IDS = list(env.ZONE_IDS);
  if (env.ACCESS_ISSUER) ACCESS_ISSUER = String(env.ACCESS_ISSUER);
  if (env.ACCESS_AUD) ACCESS_AUD = String(env.ACCESS_AUD);
  if (env.ACCESS_APPS) { try { ACCESS_APPS = normalizeAccessApps(JSON.parse(String(env.ACCESS_APPS))); } catch { console.error("ACCESS_APPS is not valid JSON; using the built-in map"); } }
}
const AE_DATASET = "threat_gateway_requests";
const HUMAN_TTL = 24 * 3600;
const VERDICT_TTL_MS = 60 * 1000;
const VERDICT_MAX = 5000;
const VERDICT_MAX_HITS = 120;
const WAF_LIST_MAX = 6000;
const WAF_FEEDS = ["spamhaus_drop", "feodo", "threatfox"];
// Broad feed ranges (wider than IPv4 /24 or IPv6 /64) join the firewall list only after the operator approves them.
const WIDE_APPROVALS_KEY = "waf_sync:approved_wide", WIDE_REVIEW_MAX = 20;

const CHALLENGE_AT = 25;
const BLOCK_AT = 70;
const PASS_HOURS = 6;
const CACHE_MS = 5 * 60 * 1000;

/* ---------- IP helpers ---------- */
function ip4ToInt(ip) {
  const p = ip.split(".");
  if (p.length !== 4) return null;
  let n = 0;
  for (const x of p) {
    const v = Number(x);
    if (!Number.isInteger(v) || v < 0 || v > 255) return null;
    n = n * 256 + v;
  }
  return n >>> 0;
}
/* ---------- Client identity trust boundary ---------- */
function canonicalClientIp(value) {
  if (typeof value !== "string" || !value || value.length > 45 || value !== value.trim()) return null;
  const v4 = (s) => {
    if (!/^(?:0|[1-9]\d{0,2})(?:\.(?:0|[1-9]\d{0,2})){3}$/.test(s)) return null;
    const parts = s.split(".").map(Number);
    return parts.every((part) => part <= 255) ? parts.join(".") : null;
  };
  if (!value.includes(":")) { const ip = v4(value); return ip === "0.0.0.0" ? null : ip; }
  if (!/^[0-9a-fA-F:.]+$/.test(value)) return null;
  if (value.includes(".") && !v4(value.slice(value.lastIndexOf(":") + 1))) return null;
  try {
    // The URL parser validates IPv6 grammar and emits its canonical representation.
    const host = new URL("http://[" + value + "]/" ).hostname;
    if (!host.startsWith("[") || !host.endsWith("]")) return null;
    const ip = host.slice(1, -1).toLowerCase();
    if (ip === "::") return null;
    const words = ipv6Words(ip);
    if (!words) return null;
    if (words[0] === 0 && words[1] === 0 && words[2] === 65535) {
      const n = words[3];
      return n ? [n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".") : null;
    }
    return ip;
  } catch { return null; }
}
function resolveGatewayClient(request) {
  // This is a Workers runtime boundary, not a header-based proxy authentication scheme.
  // Local adapters must create cf and overwrite the IP from their trusted transport;
  // do not copy either from client input. Same-zone Worker code remains operator-trusted.
  const cf = request.cf;
  if (!cf || typeof cf !== "object" || Array.isArray(cf) ||
      !/^[A-Z]{3}$/.test(cf.colo || "") || !Number.isInteger(cf.asn) || cf.asn < 0 || cf.asn > 4294967295 ||
      !/^HTTP\/(?:1\.[01]|2|3)$/.test(cf.httpProtocol || "")) {
    return { ip: null, reason: "untrusted-client-context" };
  }
  let ip = canonicalClientIp(request.headers.get("cf-connecting-ip"));
  if (!ip) return { ip: null, reason: "missing-or-invalid-client-ip" };
  // Pseudo IPv4 overwrite mode preserves the real address in CF-Connecting-IPv6.
  // Ignore that secondary header for ordinary IPv4/IPv6 so it cannot replace identity.
  const v4 = ip.includes(":") ? null : ip4ToInt(ip);
  if (v4 !== null && v4 >= 0xf0000000) {
    const v6 = canonicalClientIp(request.headers.get("cf-connecting-ipv6"));
    if (!v6 || !v6.includes(":")) return { ip: null, reason: "missing-pseudo-ipv4-source" };
    ip = v6;
  }
  // This address represents every cross-zone Worker, not a distinct visitor.
  // It cannot safely own an IP override, a rate-limit identity or a clearance cookie.
  if (ip === "2a06:98c0:3600::103") return { ip: null, reason: "shared-worker-client-identity" };
  return { ip, reason: "cloudflare-runtime-client" };
}
function clientIdentityResponse() {
  return new Response("Client identity could not be verified.", {
    status: 403, headers: { "cache-control": "no-store", "content-type": "text/plain; charset=utf-8" }
  });
}

function cidrToRange(ip, bitsRaw) {
  const start = ip4ToInt(ip);
  if (start === null) return null;
  const bits = bitsRaw === undefined ? 32 : Number(bitsRaw);
  if (!Number.isInteger(bits) || bits < 1 || bits > 32) return null;
  const size = 2 ** (32 - bits);
  const s = Math.floor(start / size) * size;
  return [s, s + size - 1];
}
const FIND_IP = /(?:^|[^\d.])(\d{1,3}(?:\.\d{1,3}){3})(?:\/(\d{1,2}))?(?![\d.])/;

function isPublic(r) {
  const a = Math.floor(r[0] / 16777216), b = Math.floor(r[0] / 65536) % 256;
  return !(a === 0 || a === 10 || a === 127 || a >= 224 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254));
}

export 
function ipv6Words(ip) {
  let s = String(ip || "").toLowerCase();
  if (s.startsWith("[") && s.endsWith("]")) s = s.slice(1, -1);  if (s.includes(".")) {
    const j = s.lastIndexOf(":");
    const v = ip4ToInt(s.slice(j + 1));
    if (j < 0 || v === null) return null;
    s = s.slice(0, j) + ":" + ((v >>> 16).toString(16)) + ":" + ((v & 65535).toString(16));
  }
  const parts = s.split("::");
  if (parts.length > 2) return null;
  const left = parts[0] ? parts[0].split(":").filter(Boolean) : [];
  const right = parts.length === 2 && parts[1] ? parts[1].split(":").filter(Boolean) : [];
  if (parts.length === 1 && left.length !== 8) return null;
  if (parts.length === 2 && left.length + right.length >= 8) return null;
  const groups = left.concat(new Array(8 - left.length - right.length).fill("0"), right);
  if (groups.length !== 8 || groups.some((x) => !/^[0-9a-f]{1,4}$/.test(x))) return null;
  const out = [];
  for (let i = 0; i < 8; i += 2) out.push((parseInt(groups[i], 16) * 65536 + parseInt(groups[i + 1], 16)) >>> 0);
  return out;
}
function isPublic6(w) {
  if (!w || w.every((x) => x === 0) || (w[0] === 0 && w[1] === 0 && w[2] === 0 && w[3] === 1)) return false;
  const top = w[0] >>> 24, second = (w[0] >>> 16) & 255;
  if ((top >= 0xfc && top <= 0xfd) || (top === 0xfe && second >= 0x80 && second <= 0xbf) || top >= 0xff) return false;
  if (w[0] === 0x20010db8) return false;
  return true;
}
function ipv6Prefix(ip, bitsRaw) {
  const words = ipv6Words(ip);
  const bits = bitsRaw === undefined ? 128 : Number(bitsRaw);
  if (!words || !Number.isInteger(bits) || bits < 0 || bits > 128 || !isPublic6(words)) return null;
  return { words, bits };
}
function v6Key(words, bits) {
  const x = words.slice();
  let rem = bits;
  for (let i = 0; i < 4; i++) {
    if (rem >= 32) rem -= 32;
    else if (rem <= 0) x[i] = 0;
    else { x[i] = (x[i] & (0xffffffff << (32 - rem))) >>> 0; rem = 0; }
  }
  return bits + "|" + x.map((v) => (v >>> 0).toString(16)).join(":");
}
function parseIPv6Feed(text) {
  const out = [], seen = new Set();
  for (const line of text.split(String.fromCharCode(10))) {
    for (const token of line.replaceAll(String.fromCharCode(9), " ").split(" ")) {
      let clean = token.trim();
      const starts = "[({'".split("").concat([String.fromCharCode(34)]);
      const ends = "])},;".split("").concat([String.fromCharCode(34), String.fromCharCode(39)]);
      while (clean && starts.includes(clean[0])) clean = clean.slice(1);
      while (clean && ends.includes(clean[clean.length - 1])) clean = clean.slice(0, -1);
      const parts = clean.split("/");
      if (!parts[0] || !parts[0].includes(":")) continue;
      const r = ipv6Prefix(parts[0], parts[1]);
      if (r) {
        const k = v6Key(r.words, r.bits);
        if (!seen.has(k)) { seen.add(k); out.push(r); }
      }
    }
  }
  return out;
}
function buildIndex6(perFeed) {
  const out = {};
  perFeed.forEach((feed, bit) => {
    for (const r of (feed && feed.v6) || []) {
      const k = v6Key(r.words, r.bits);
      out[k] = (out[k] || 0) | (2 ** bit);
    }
  });
  return out;
}
function lookup6(index, words) {
  for (let bits = 128; bits >= 0; bits--) {
    const mask = index[v6Key(words, bits)];
    if (mask) return mask;
  }
  return 0;
}

function parseThreatFoxFeed(text) {
  let payload;
  try { payload = JSON.parse(text); } catch { return { v4: new Uint32Array(0), v6: [] }; }
  const lines = [];
  for (const item of (payload.data || [])) {
    let raw = String(item.ioc || '').trim();
    if (!raw) continue;
    let ip = '';
    if (raw.startsWith('[')) { const close = raw.indexOf(']'); if (close > 0) ip = raw.slice(1, close); }
    if (!ip) { const v4 = raw.match(/\d{1,3}(?:\.\d{1,3}){3}/); if (v4) ip = v4[0]; }
    if (!ip) {
      const direct = ipv6Words(raw);
      if (direct) ip = raw;
      else { const cut = raw.lastIndexOf(':'); if (cut > 0 && /^\d+$/.test(raw.slice(cut + 1)) && ipv6Words(raw.slice(0, cut))) ip = raw.slice(0, cut); }
    }
    if (ip) lines.push(ip.includes(':') ? ip + '/128' : ip);
  }
  const textLines = lines.join('\n');
  return { v4: parseFeed(textLines), v6: parseIPv6Feed(textLines) };
}
function parseFeed(text, fmt) {
  const out = [];
  if (fmt === "isc") {
    for (const m of text.matchAll(/(\d{1,3}(?:\.\d{1,3}){3})/g)) { const r = cidrToRange(m[1]); if (r && isPublic(r)) out.push(r); }
  } else {
    for (const raw of text.split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line[0] === "#" || line[0] === ";" || line.startsWith("//")) continue;
      let r = null;
      if (fmt === "dshield") {
        const c = line.split(/\s+/);
        if (c.length >= 3) r = cidrToRange(c[0], c[2]);
      } else {
        const m = FIND_IP.exec(line);
        if (m) r = cidrToRange(m[1], m[2]);
      }
      if (r && isPublic(r)) out.push(r);
    }
  }
  out.sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const r of out) {
    const last = merged[merged.length - 1];
    if (last && r[0] <= last[1] + 1) { if (r[1] > last[1]) last[1] = r[1]; }
    else merged.push([r[0], r[1]]);
  }
  const arr = new Uint32Array(merged.length * 2);
  merged.forEach((r, i) => { arr[i * 2] = r[0]; arr[i * 2 + 1] = r[1]; });
  return arr;
}

/* One index for every feed: non-overlapping [start, end, bitmask] segments. */
export function buildIndex(perFeed) {
  const ev = [];
  perFeed.forEach((arr, bit) => {
    if (!arr) return;
    const m = 2 ** bit;
    for (let i = 0; i < arr.length; i += 2) { ev.push([arr[i], m]); ev.push([arr[i + 1] + 1, -m]); }
  });
  ev.sort((a, b) => a[0] - b[0]);
  const seg = [];
  let mask = 0, i = 0;
  while (i < ev.length) {
    const pos = ev[i][0];
    while (i < ev.length && ev[i][0] === pos) { mask += ev[i][1]; i++; }
    const next = i < ev.length ? ev[i][0] : 4294967296;
    if (mask > 0 && next > pos) {
      const last = seg.length ? seg[seg.length - 1] : null;
      if (last && last[2] === mask && last[1] + 1 === pos) last[1] = next - 1;
      else seg.push([pos, next - 1, mask]);
    }
  }
  const out = new Uint32Array(seg.length * 3);
  let unique = 0;
  seg.forEach((s, k) => { out[k * 3] = s[0]; out[k * 3 + 1] = s[1]; out[k * 3 + 2] = s[2]; unique += s[1] - s[0] + 1; });
  return { index: out, unique, segments: seg.length };
}
export function lookup(index, n) {
  let lo = 0, hi = index.length / 3 - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1, b = mid * 3;
    if (n < index[b]) hi = mid - 1; else if (n > index[b + 1]) lo = mid + 1; else return index[b + 2];
  }
  return 0;
}

/* ---------- Feeds ---------- */
// Feeds with several sources of the same kind share one membership bit: fetch them all and join the text.
async function fetchMulti(urls) {
  const parts = await Promise.all(urls.map(async (u) => { try { const r = await fetch(u, { headers: { "user-agent": "scotthome-threat-gateway/2.0 (+security@agentictrader.org)" }, cf: { cacheTtl: 0 }, signal: AbortSignal.timeout(8000) }); return r.ok ? await boundedFeedText(r) : ""; } catch { return ""; } }));
  const text = parts.join(String.fromCharCode(10));
  if (new TextEncoder().encode(text).byteLength > FEED_MAX_BYTES) throw Error("combined feed exceeds byte limit");
  return parts.every((p) => !p.trim()) ? new Response("all sources failed", { status: 502 }) : new Response(text, { status: 200 });
}
const FEED_MAX_BYTES = 4 * 1024 * 1024;
async function boundedFeedText(response, max = FEED_MAX_BYTES) {
  if (Number(response.headers.get("content-length")) > max) throw Error("feed exceeds byte limit");
  const bytes = await boundedBody({headers:response.headers,body:response.body}, max);
  if (!bytes) throw Error("feed exceeds byte limit");
  return new TextDecoder().decode(bytes);
}
const SHRINK_MAX_HOLDS = 4;
// Lists that legitimately swing in size from one download to the next.
const CHURNY_FEEDS = new Set(["threatfox", "firehol_abusers_1d", "isc_top", "open_proxies", "brute_force", "blocklist_de", "bl_apache", "bl_bots", "bl_login", "cins"]);
function validateFeedCandidate(parsed, previous, oldV4, oldV6, limits = {}) {
  const arr=parsed.v4, v6=parsed.v6, { maxBlock = 65536, maxIps = 4000000, minBits = 32 } = limits;
  if (arr.length/2 > 50000 || v6.length > 50000) throw Error("feed has too many ranges");
  let ips=0;
  for (let i=0;i<arr.length;i+=2) {
    const width=arr[i+1]-arr[i]+1;
    if (width>maxBlock) throw Error("feed contains an excessively broad IPv4 range");
    ips+=width;
  }
  if (ips>maxIps || v6.some(r=>r.bits<minBits)) throw Error("feed exceeds address-space limit");
  if (Number(previous?.ips)>0 && ips>Math.max(Number(previous.ips)*2, Number(previous.ips)+65536)) throw Error("feed growth requires review");
  // A list that suddenly loses most of its addresses (a broken or tampered download) would quietly stop protecting
  // against them. Keep the last good copy for a few runs; if the smaller list keeps coming back, accept it.
  const floor = Number.isFinite(limits.shrinkFloor) ? limits.shrinkFloor : 0.4;
  if (Number(previous?.ips)>=1000 && ips<Number(previous.ips)*floor && (Number(previous?.shrinkHolds)||0)<SHRINK_MAX_HOLDS) {
    const e=Error("feed shrank sharply; keeping the last good copy"); e.shrink=true; throw e;
  }
  if (oldV4 && oldV4.length%2===0 && oldV4.length) {
    let uncovered=0,j=0;
    for (let i=0;i<arr.length;i+=2) {
      let cursor=arr[i], end=arr[i+1];
      while(j<oldV4.length && oldV4[j+1]<cursor) j+=2;
      for(let k=j;k<oldV4.length && oldV4[k]<=end;k+=2) {
        if(oldV4[k]>cursor) uncovered+=oldV4[k]-cursor;
        cursor=Math.max(cursor,oldV4[k+1]+1);
        if(cursor>end) break;
      }
      if(cursor<=end) uncovered+=end-cursor+1;
    }
    if(uncovered>Math.max(65536,Number(previous?.ips||0)*.2)) throw Error("feed address replacement requires review");
  }
  if (Array.isArray(oldV6) && oldV6.length) {
    const known=new Set(oldV6.map(r=>v6Key(r.words,r.bits)));
    const newPrefixes=v6.filter(r=>!known.has(v6Key(r.words,r.bits))).length;
    if(newPrefixes>Math.max(1000,oldV6.length*.2)) throw Error("IPv6 feed replacement requires review");
  }
  return ips;
}
function sameWords(buffer, words) {
  if (!buffer || buffer.byteLength !== words.byteLength) return false;
  const old = new Uint32Array(buffer);
  return old.every((v, i) => v === words[i]);
}
/* Whole networks run by criminals. Matched by ASN, so it does not use one of the 32 IP list slots. */
const ASN_DROP = { id: "spamhaus_asn_drop", name: "Spamhaus ASN-DROP", cat: "hijacked networks", w: 50 };
const ASN_DROP_MAX_AGE_MS = 7 * 86400e3;
// Spamhaus asks for at most about one download a day. A bad download keeps the previous list.
async function updateAsnDrop(env, now = Date.now()) {
  const old = await env.INTEL.get("asndrop", "json").catch(() => null);
  if (old && now - old.at < 22 * 3600e3) return old;
  const res = await fetch("https://www.spamhaus.org/drop/asndrop.json", { headers: { "user-agent": "scotthome-threat-gateway/2.0 (+security@agentictrader.org)" }, cf: { cacheTtl: 0 }, signal: AbortSignal.timeout(8000) });
  if (!res.ok) throw new Error("HTTP " + res.status);
  const asns = [...new Set([...(await boundedFeedText(res)).matchAll(/"asn"\s*:\s*(\d+)/g)].map((m) => Number(m[1])))].filter((n) => n > 0);
  if (!asns.length || asns.length > 5000 || (old && asns.length > old.asns.length * 2 + 50)) throw new Error("unexpected ASN list size " + asns.length);
  const next = { at: now, asns };
  await env.INTEL.put("asndrop", JSON.stringify(next));
  return next;
}
async function updateFeeds(env) {
  const prev = (await env.INTEL.get("status", "json")) || {};
  const status = {};
  const perFeed = new Array(FEEDS.length);
  await Promise.all(FEEDS.map(async (f, bit) => {
    const t0 = Date.now();
    try {
      if (f.fmt === "threatfox" && !env.THREATFOX_AUTH_KEY) throw new Error("THREATFOX_AUTH_KEY not configured");
      const res = f.urls ? await fetchMulti(f.urls) : await fetch(f.url, f.fmt === "threatfox" ? { method: "POST", headers: { "user-agent": "scotthome-threat-gateway/2.0 (+security@agentictrader.org)", accept: "application/json", "content-type": "application/json", "Auth-Key": env.THREATFOX_AUTH_KEY }, body: JSON.stringify({ query: "get_iocs", days: 2 }), cf: { cacheTtl: 0 }, signal: AbortSignal.timeout(8000) } : { headers: { "user-agent": "scotthome-threat-gateway/2.0 (+security@agentictrader.org)" }, cf: { cacheTtl: 0 }, signal: AbortSignal.timeout(8000) });
      if (!res.ok) throw new Error("HTTP " + res.status);
      const body = await boundedFeedText(res, f.maxBytes);
      const text = f.id === "spamhaus_drop_v6" ? [...body.matchAll(/"cidr":"([^"]+)"/g)].map((m) => m[1]).join(String.fromCharCode(10)) : body;
      const parsed = f.fmt === "threatfox" ? parseThreatFoxFeed(text) : { v4: parseFeed(text, f.fmt), v6: parseIPv6Feed(text) };
      const arr = parsed.v4;
      const v6 = parsed.v6;
      if (arr.length === 0 && v6.length === 0) throw new Error("parsed 0 ranges");
      const [oldRaw,oldV6]=await Promise.all([env.INTEL.get("feed:"+f.id,"arrayBuffer").catch(()=>null),env.INTEL.get("feed6:"+f.id,"json").catch(()=>null)]);
      const ips = validateFeedCandidate(parsed, prev[f.id], oldRaw && oldRaw.byteLength%8===0 ? new Uint32Array(oldRaw):null,oldV6,{ ...(f.limits || {}), shrinkFloor: CHURNY_FEEDS.has(f.id) ? 0.15 : 0.4 });
      perFeed[bit] = { v4: arr, v6 };
      // Most lists are unchanged between runs; skipping those writes saves KV usage.
      if (!sameWords(oldRaw, arr)) await env.INTEL.put("feed:" + f.id, arr.buffer);
      if (JSON.stringify(oldV6) !== JSON.stringify(v6)) await env.INTEL.put("feed6:" + f.id, JSON.stringify(v6));
      status[f.id] = { name: f.name, cat: f.cat, weight: f.w, ok: true, ranges: arr.length / 2, ipv6Ranges: v6.length, ips, fetchedAt: Date.now(), ms: Date.now() - t0 };
    } catch (e) {
      const old = await env.INTEL.get("feed:" + f.id, "arrayBuffer").catch(() => null);
      const old6 = await env.INTEL.get("feed6:" + f.id, "json").catch(() => []);
      const previousAt = Number(prev[f.id]?.fetchedAt);
      const keepFor = e && e.shrink ? (SHRINK_MAX_HOLDS + 2) * 30 * 60e3 : INDEX_MAX_AGE_MS;
      if (old && old.byteLength % 8 === 0 && previousAt && Date.now()-previousAt<keepFor) perFeed[bit] = { v4: new Uint32Array(old), v6: old6 || [] };
      status[f.id] = { ...(prev[f.id] || {}), name: f.name, cat: f.cat, weight: f.w, ok: false, stale: !!perFeed[bit], error: String(e.message || e).slice(0, 120), failedAt: Date.now(),
        shrinkHolds: e && e.shrink ? (Number(prev[f.id]?.shrinkHolds) || 0) + 1 : 0 };
    }
  }));
  await updateAsnDrop(env).catch((e) => console.error("ASN list refresh failed", e && e.message));
  const t0 = Date.now();
  const { index, unique, segments } = buildIndex(perFeed.map((p) => p && p.v4));
  const index6 = buildIndex6(perFeed);
  await env.INTEL.put("index", index.buffer, { metadata: { builtAt: Date.now(), feeds: FEEDS.map((f) => f.id) } });
  await env.INTEL.put("index6", JSON.stringify(index6));
  const meta = { builtAt: Date.now(), buildMs: Date.now() - t0, uniqueIps: unique, segments, ipv6Ranges: Object.keys(index6).length, bytes: index.byteLength, feeds: FEEDS.length, live: Object.values(status).filter((s) => s.ok).length };
  await env.INTEL.put("status", JSON.stringify(status));
  await env.INTEL.put("meta", JSON.stringify(meta));
  intel = { at: 0, v4: null, v6: null, loading: null };
  return { status, meta };
}

const INDEX_MAX_AGE_MS = 2 * 3600e3;
const INDEX_DEADLINE_MS = 650;
let intel = { at:0, builtAt:0, v4:null, v6:null, loading:null };
function usableIndex(state,now=Date.now()) {
  if (!state.v4 || (state.builtAt && now-state.builtAt>INDEX_MAX_AGE_MS)) return { available:false, v4:null, v6:null };
  return { v4:state.v4, v6:state.v6, asns:state.asns, available:true, stale:now-state.at>CACHE_MS, builtAt:state.builtAt };
}
async function fetchIndex(env) {
  const [raw, v6, drop] = await Promise.all([
    env.INTEL.getWithMetadata("index", { type:"arrayBuffer", cacheTtl:300 }),
    env.INTEL.get("index6","json"),
    env.INTEL.get("asndrop","json").catch(()=>null),
  ]);
  const buf = raw?.value, builtAt = Number(raw?.metadata?.builtAt)||0;
  if (!buf || buf.byteLength%12 || !builtAt || Date.now()-builtAt>INDEX_MAX_AGE_MS) throw Error("Threat index missing, invalid or stale");
  const asns = new Set(drop && Date.now()-drop.at<ASN_DROP_MAX_AGE_MS ? drop.asns : []);
  return { at:Date.now(), builtAt, v4:new Uint32Array(buf), v6:v6||{}, asns };
}
function getIndex(env,ctx) {
  const state=intel, current=usableIndex(state);
  if (current.available && !current.stale) return current;
  if (!state.loading) {
    let timer;
    const deadline = new Promise((_,reject) => { timer=setTimeout(()=>reject(Error("Index timeout")),INDEX_DEADLINE_MS); });
    state.loading = Promise.race([fetchIndex(env),deadline]).then(next=>{
      if (intel===state) Object.assign(state,next);
      return usableIndex(intel);
    }).catch(()=>usableIndex(intel)).finally(()=>{clearTimeout(timer);state.loading=null;});
  }
  if (current.available) { ctx.waitUntil(state.loading); return current; }
  return state.loading;
}

/* ---------- Clearance cookie ---------- */
const hmacKeys = new Map();
function isSecretText(value) {
  return typeof value === "string" && value.trim().length > 0;
}
async function hmac(secret, msg) {
  // Never let an absent or non-string binding become an empty or predictable key.
  if (!isSecretText(secret)) throw new Error("Cookie signing secret unavailable");
  let key = hmacKeys.get(secret);
  if (!key) { key = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]); hmacKeys.set(secret, key); }
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg));
  return btoa(String.fromCharCode(...new Uint8Array(sig))).replace(/[+/=]/g, (c) => ({ "+": "-", "/": "_", "=": "" }[c]));
}
async function makePass(env, ip) {
  const exp = Date.now() + PASS_HOURS * 3600e3;
  return exp + "." + (await hmac(env.COOKIE_SECRET, exp + "|" + ip));
}
async function checkPass(env, request, ip) {
  if (!isSecretText(env.COOKIE_SECRET)) return false;
  const m = (request.headers.get("cookie") || "").match(/(?:^|;\s*)gw_pass=([0-9]+)\.([A-Za-z0-9_-]+)/);
  if (!m || Number(m[1]) < Date.now()) return false;
  return (await hmac(env.COOKIE_SECRET, m[1] + "|" + ip)) === m[2];
}
const DEVICE_TTL = 24 * 3600;
async function readDeviceCookie(env, request) {
  const m = (request.headers.get("cookie") || "").match(/(?:^|;\s*)gw_device=([A-Za-z0-9._-]+)/);
  if (!m || !isSecretText(env.COOKIE_SECRET)) return "";
  const parts = m[1].split(".");
  if (parts.length !== 3 || Number(parts[0]) < Date.now()) return "";
  return (await hmac(env.COOKIE_SECRET, parts[0] + "|" + parts[1])) === parts[2] ? m[1] : "";
}
async function makeDeviceCookie(env) {
  const exp = Date.now() + DEVICE_TTL * 1000;
  const nonce = crypto.randomUUID();
  return exp + "." + nonce + "." + (await hmac(env.COOKIE_SECRET, exp + "|" + nonce));
}
async function getIdentity(env, request) {
  const device=await readDeviceCookie(env,request);
  if (!device || !isSecretText(env.COOKIE_SECRET)) return {key:"",confidence:0,source:"",device};
  const host=new URL(request.url).hostname;
  const key=(await hmac(env.COOKIE_SECRET,"site-device|"+host+"|"+device.split(".")[1])).slice(0,32);
  return {key,confidence:85,source:"site-scoped signed cookie",device};
}
async function humanBinding(env, request, ip) {
  const device = await readDeviceCookie(env, request);
  return device ? "d:" + device.split(".")[1] : "ip:" + ip;
}
async function checkHuman(env, request, ip) {
  const m = (request.headers.get("cookie") || "").match(/(?:^|;\s*)gw_human=([0-9]+)\.([A-Za-z0-9_-]+)/);
  if (!m || !isSecretText(env.COOKIE_SECRET) || Number(m[1]) < Date.now()) return false;
  const bind = await humanBinding(env, request, ip);
  return (await hmac(env.COOKIE_SECRET, "human|" + m[1] + "|" + bind)) === m[2];
}
async function boundedBody(request, limit) {
  if (Number(request.headers.get("content-length")) > limit || !request.body) return null;
  const reader = request.body.getReader();
  const chunks = []; let used = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      used += value.byteLength;
      if (used > limit) { await reader.cancel(); return null; }
      chunks.push(value);
    }
  } catch { return null; }
  const out = new Uint8Array(used); let offset = 0;
  for (const c of chunks) { out.set(c, offset); offset += c.byteLength; }
  return out;
}
function turnstileMatches(result, request, action) {
  return result?.success === true && result.hostname === new URL(request.url).hostname && result.action === action;
}
async function humanBeacon(request, env, ip, ctx) {
  const headers = { "cache-control": "no-store" };
  if (!env.TURNSTILE_INVISIBLE_SECRET) return new Response(null, { status: 204, headers });
  // The outer handler records configuration failures and returns a local 503.
  if (!isSecretText(env.TURNSTILE_INVISIBLE_SECRET) || !isSecretText(env.COOKIE_SECRET)) throw new Error("Human verification configuration unavailable");
  const data = await boundedBody(request, 4096);
  if (!data) return new Response(null, { status: 413, headers });
  const rawB = new TextDecoder().decode(data);
  const cut = rawB.lastIndexOf("|");
  const token = cut > 0 ? rawB.slice(0, cut) : rawB;
  const browserTz = cut > 0 ? rawB.slice(cut + 1, cut + 65).replace(/[^A-Za-z0-9_\/+-]/g, "") : "";
  if (token.length > 2048) return new Response(null, { status: 400, headers });
  if (!token) return new Response(null, { status: 400, headers });
  const body = new FormData();
  body.append("secret", env.TURNSTILE_INVISIBLE_SECRET);
  body.append("response", token);
  body.append("remoteip", ip);
  const j = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body }).then((r) => r.json()).catch(() => ({ success: false }));
  if (!turnstileMatches(j, request, "gw_human")) return new Response(null, { status: 403, headers });
  // Device timezone vs IP location: 2h+ apart means the visitor is almost certainly on a VPN or proxy.
  const ipTz = String((request.cf || {}).timezone || "");
  if (browserTz && ipTz && browserTz !== ipTz) {
    const ob = tzOffsetMin(browserTz), oi = tzOffsetMin(ipTz);
    if (ob !== null && oi !== null && Math.abs(ob - oi) >= 120) {
      const cf = request.cf || {};
      const why = "browser " + browserTz + " vs IP " + ipTz;
      const k = autoKey(ip);
      if (k) ctx.waitUntil(env.INTEL.put("tzmm:" + k, why, { expirationTtl: 6 * 3600 }).catch(() => {}));
      logEvent(ctx, env, { ts: Date.now(), ip, country: cf.country || "", asn: cf.asn || 0, asorg: cf.asOrganization || "", host: new URL(request.url).hostname, path: "POST /__gw/human", ua: (request.headers.get("user-agent") || "").slice(0, 200), score: 15, action: "flag", reasons: "timezone mismatch: " + why + " (likely VPN/proxy), human status withheld", weight: 1, ...cfIntel(request), method: "POST", status: 403, threat_score: 0, automation_score: 15, behavior_score: 0, confidence: 40, fingerprint: "", mitigationSource: "Threat Gateway · human check withheld" });
      return new Response(null, { status: 403, headers });
    }
  }
  noteVisitor(ctx, env, request, ip, 0);
  const exp = Date.now() + HUMAN_TTL * 1000;
  const bind = await humanBinding(env, request, ip);
  const sig = await hmac(env.COOKIE_SECRET, "human|" + exp + "|" + bind);
  return new Response(null, { status: 204, headers: { ...headers, "set-cookie": "gw_human=" + exp + "." + sig + "; Path=/; Max-Age=" + HUMAN_TTL + "; Secure; HttpOnly; SameSite=Lax" } });
}
function humanSnippet(sitekey) {
  return '<script>(function(){if(window.__gwHumanLoaded)return;window.__gwHumanLoaded=1;window.__gwHuman=function(){try{var d=document.createElement("div");d.style.cssText="position:fixed;left:-9999px;width:0;height:0;overflow:hidden";document.body.appendChild(d);turnstile.render(d,{sitekey:' + JSON.stringify(sitekey) + ',action:"gw_human",callback:function(t){fetch("/__gw/human",{method:"POST",body:t+"|"+(function(){try{return Intl.DateTimeFormat().resolvedOptions().timeZone||""}catch(e){return""}})(),credentials:"same-origin",keepalive:true})},"error-callback":function(){return true}})}catch(e){}};var s=document.createElement("script");s.src="https://challenges.cloudflare.com/turnstile/v0/api.js?onload=__gwHuman&render=explicit";s.async=true;s.defer=true;document.head.appendChild(s)})();</script>';
}
function freshNav(request) {
  if (!request.headers.has("if-none-match") && !request.headers.has("if-modified-since")) return request;
  const h = new Headers(request.headers); h.delete("if-none-match"); h.delete("if-modified-since");
  return new Request(request, { headers: h });
}
function maybeInjectHuman(env, request, response, isNav, human) {
  if (human || !isNav || request.method !== "GET" || !env.TURNSTILE_INVISIBLE_SITEKEY || !isSecretText(env.TURNSTILE_INVISIBLE_SECRET) || !isSecretText(env.COOKIE_SECRET) || response.status !== 200) return response;
  if (!(response.headers.get("content-type") || "").includes("text/html")) return response;
  const snippet = humanSnippet(env.TURNSTILE_INVISIBLE_SITEKEY);
  return new HTMLRewriter().on("body", { element(el) { el.append(snippet, { html: true }); } }).transform(response);
}
async function maybeSetDeviceCookie(env, request, response, action, isNav, device) {
  if (!isSecretText(env.COOKIE_SECRET) || !isNav || request.method !== "GET" || (action !== "allow" && action !== "pass") || device) return response;
  const headers = new Headers(response.headers);
  headers.append("set-cookie", "gw_device=" + (await makeDeviceCookie(env)) + "; Path=/; Max-Age=" + DEVICE_TTL + "; Secure; HttpOnly; SameSite=Lax");
  return new Response(response.body, { status: response.status, statusText: response.statusText, headers });
}


/* ---------- Scoring ---------- */
// Centralize evidence used for scoring, cache eligibility, and behavior tracking.
// Security inspection accepts only completely inspected, explicitly bounded input.
const INSPECTION_TARGET_BYTES = 16 * 1024;
const INSPECTION_BODY_BYTES = 256 * 1024;
const INSPECTION_BODY_TIMEOUT_MS = 5000;
const INSPECTION_VALUE_LIMIT = 32768;

function inspectionVariants(value) {
  const variants = new Set([String(value || "")]);
  let current = String(value || "");
  for (let depth = 0; depth < 3; depth++) {
    let next = current.replace(/\+/g, " ");
    try { next = decodeURIComponent(next); }
    catch {
      // A malformed escape elsewhere must not hide a valid encoded segment.
      next = next.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
        try { return decodeURIComponent(run); }
        catch { return run.replace(/%([0-7][0-9a-f])/gi, (_, byte) => String.fromCharCode(parseInt(byte, 16))); }
      });
    }
    next = next.replace(/\\u([0-9a-f]{4})|\\x([0-9a-f]{2})/gi, (_, u, x) => String.fromCharCode(parseInt(u || x, 16)));
    next = next.replace(/&#(?:x([0-9a-f]+)|(\d+));?|&(lt|gt|quot|apos|amp);/gi, (raw, hex, dec, named) => {
      if (named) return ({ lt: "<", gt: ">", quot: '"', apos: "'", amp: "&" })[named.toLowerCase()];
      const point = parseInt(hex || dec, hex ? 16 : 10);
      return Number.isInteger(point) && point >= 0 && point <= 0x10ffff && !(point >= 0xd800 && point <= 0xdfff) ? String.fromCodePoint(point) : raw;
    });
    variants.add(next);
    if (next === current) break;
    current = next;
  }
  return [...variants];
}

function hasInspectionPattern(text) {
  return inspectionVariants(text).some((value) => EXPLOIT_RE.test(value) || EXPLOIT_RE2.test(value));
}

function requestEvidence(url, method) {
  const rawPath = String(url.pathname || "");
  const rawQuery = String(url.search || "");
  const urlTooLong = new TextEncoder().encode(rawPath + rawQuery).byteLength > INSPECTION_TARGET_BYTES;
  const abnormalMethod = SUSPICIOUS_METHOD_RE.test(method);
  if (urlTooLong) return {
    probe: false, suspiciousText: false, abnormalMethod, urlTooLong: true,
    pathKey: rawPath.toLowerCase().replace(/\/{2,}/g, "/").slice(0, 200), suspicious: true,
  };
  const paths = inspectionVariants(rawPath).map((path) => path.replace(/\\/g, "/").replace(/\/{2,}/g, "/"));
  // App files served from a dot folder are not reconnaissance. Query inspection, method checks and scoring still apply.
  const dotAsset = isDotFolderAsset(paths, rawPath, method);
  const authCallback = method === "POST" && rawPath === "/api/auth/callback/credentials";
  const probe = !dotAsset && !authCallback && paths.some((path) => PROBE_RE.test(path) || PROBE_RE2.test(path) || DISCOVERY_PROBE_RE.test(path));
  const suspiciousText = [...paths, ...inspectionVariants(rawQuery)].some((value) => EXPLOIT_RE.test(value) || EXPLOIT_RE2.test(value));
  return {
    probe, suspiciousText, abnormalMethod, urlTooLong: false,
    pathKey: paths[paths.length - 1].toLowerCase().replace(/\/{2,}/g, "/").slice(0, 200),
    suspicious: probe || suspiciousText || abnormalMethod,
  };
}

function cancelInspectionBody(request) {
  try { if (request.body && !request.body.locked) void request.body.cancel().catch(() => {}); } catch {}
}

async function readInspectionBody(request) {
  const lengthHeader = request.headers.get("content-length");
  const declaredLength = lengthHeader === null ? null : /^\d+$/.test(lengthHeader) ? Number(lengthHeader) : NaN;
  if (declaredLength !== null && (!Number.isSafeInteger(declaredLength) || declaredLength < 0)) {
    cancelInspectionBody(request);
    return { status: 400, reason: "invalid-content-length" };
  }
  if (declaredLength !== null && declaredLength > INSPECTION_BODY_BYTES) {
    cancelInspectionBody(request);
    return { status: 413, reason: "body-too-large" };
  }
  if (!request.body) return declaredLength ? { status: 400, reason: "body-length-mismatch" } : { bytes: null };
  const reader = request.body.getReader();
  const chunks = [];
  let used = 0, finished = false, timedOut = false, timer;
  const deadline = new Promise((_, reject) => {
    timer = setTimeout(() => { timedOut = true; reject(new Error("body-read-timeout")); }, INSPECTION_BODY_TIMEOUT_MS);
  });
  try {
    while (true) {
      const result = await Promise.race([reader.read(), deadline]);
      if (result.done) { finished = true; break; }
      if (!(result.value instanceof Uint8Array)) return { status: 400, reason: "invalid-body-stream" };
      used += result.value.byteLength;
      if (used > INSPECTION_BODY_BYTES) return { status: 413, reason: "body-too-large" };
      chunks.push(result.value);
    }
    if (declaredLength !== null && declaredLength !== used) return { status: 400, reason: "body-length-mismatch" };
    const bytes = new Uint8Array(used);
    let offset = 0;
    for (const chunk of chunks) { bytes.set(chunk, offset); offset += chunk.byteLength; }
    return { bytes };
  } catch { return { status: timedOut ? 408 : 400, reason: timedOut ? "body-read-timeout" : "body-read-failed" }; }
  finally {
    clearTimeout(timer);
    // Do not await cancellation: a stalled sender must not stall rejection.
    if (!finished) { try { void reader.cancel().catch(() => {}); } catch {} }
    try { reader.releaseLock(); } catch {}
  }
}

function inspectJsonValues(value) {
  const pending = [value];
  let visited = 0, suspicious = false;
  while (pending.length) {
    if (++visited > INSPECTION_VALUE_LIMIT) return { error: "too-many-body-values" };
    const item = pending.pop();
    if (typeof item === "string") suspicious = hasInspectionPattern(item) || suspicious;
    else if (item && typeof item === "object") {
      for (const [key, child] of Object.entries(item)) {
        suspicious = hasInspectionPattern(key) || suspicious;
        pending.push(child);
        if (pending.length + visited > INSPECTION_VALUE_LIMIT) return { error: "too-many-body-values" };
      }
    }
  }
  return { suspicious };
}

// Bodies a signed-in person's apps send that the text inspector cannot read: uploads, protobuf and gRPC calls
// (Memos), compressed or very large posts. Access has already proved who sent them, so they reach the app unread.
function signedInUnreadableBody(request) {
  const encoding = (request.headers.get("content-encoding") || "").trim().toLowerCase();
  if (encoding && encoding !== "identity") return true;
  const length = request.headers.get("content-length");
  if (length !== null && /^\d+$/.test(length) && Number(length) > INSPECTION_BODY_BYTES) return true;
  const media = (request.headers.get("content-type") || "").split(";", 1)[0].trim().toLowerCase();
  if (!media) return false;
  const readable = media === "application/json" || /^application\/[a-z0-9!#$&^_.+-]+\+json$/.test(media) ||
    media === "application/x-www-form-urlencoded" || media === "multipart/form-data" || /^text\/[a-z0-9!#$&^_.+-]+$/.test(media);
  return !readable;
}

async function inspectRequest(request, { signedIn = false } = {}) {
  const evidence = requestEvidence(new URL(request.url), request.method);
  const reject = (status, reason) => ({ request, evidence, coverage: "rejected:" + reason, rejectStatus: status, rejectReason: reason });
  if (evidence.urlTooLong) { cancelInspectionBody(request); return reject(414, "url-too-long"); }
  if ((request.method === "GET" || request.method === "HEAD") && request.body) {
    cancelInspectionBody(request); return reject(400, "body-on-read-method");
  }
  if (signedIn && request.body && signedInUnreadableBody(request)) {
    return { request, evidence, coverage: "url-complete;body-unread-signed-in", rejectStatus: 0, rejectReason: "" };
  }
  const encoding = (request.headers.get("content-encoding") || "").trim().toLowerCase();
  if (encoding && encoding !== "identity") { cancelInspectionBody(request); return reject(415, "unsupported-content-encoding"); }
  const read = await readInspectionBody(request);
  if (read.status) return reject(read.status, read.reason);
  if (read.bytes === null) return { request, evidence, coverage: "url-complete;body-none", rejectStatus: 0, rejectReason: "" };
  const bytes = read.bytes;
  let reusable;
  try {
    reusable = new Request(request, { body: bytes, cf: request.cf });
    // Native Workers preserve cf through Request construction; retain it in local runtimes too.
    if (request.cf && !reusable.cf) Object.defineProperty(reusable, "cf", { value: request.cf });
  } catch { return reject(400, "body-rebuild-failed"); }
  if (!bytes.byteLength) return { request: reusable, evidence, coverage: "url-complete;body-empty", rejectStatus: 0, rejectReason: "" };
  const contentType = request.headers.get("content-type") || "";
  const media = contentType.split(";", 1)[0].trim().toLowerCase();
  const charset = contentType.match(/(?:^|;)\s*charset\s*=\s*(?:"([^"]*)"|([^;\s]*))/i);
  if (charset && !/^(utf-8|utf8)$/i.test(charset[1] || charset[2] || "")) return reject(415, "unsupported-charset");
  const json = media === "application/json" || /^application\/[a-z0-9!#$&^_.+-]+\+json$/.test(media);
  const form = media === "application/x-www-form-urlencoded";
  const multipart = media === "multipart/form-data";
  const text = /^text\/[a-z0-9!#$&^_.+-]+$/.test(media);
  if (!json && !form && !multipart && !text) return reject(415, "unsupported-content-type");
  let decoded;
  try { decoded = new TextDecoder("utf-8", { fatal: true }).decode(bytes); }
  catch { return reject(400, "invalid-utf8-body"); }
  let bodySuspicious = hasInspectionPattern(decoded);
  if (json || /^[\s\uFEFF]*[\[{\"]/.test(decoded)) {
    let parsed, parsedOk = false;
    try { parsed = JSON.parse(decoded); parsedOk = true; }
    catch { if (json) return reject(400, "invalid-json-body"); }
    if (parsedOk) {
      const checked = inspectJsonValues(parsed);
      if (checked.error) return reject(413, checked.error);
      bodySuspicious = checked.suspicious || bodySuspicious;
    }
  }
  if (form) {
    const fields = new URLSearchParams(decoded);
    let count = 0;
    for (const [key, value] of fields) {
      if (++count > INSPECTION_VALUE_LIMIT) return reject(413, "too-many-body-values");
      bodySuspicious = hasInspectionPattern(key) || hasInspectionPattern(value) || bodySuspicious;
    }
  }
  if (multipart) {
    let fields;
    try { fields = await new Response(bytes, { headers: { "content-type": contentType } }).formData(); }
    catch { return reject(400, "invalid-multipart-body"); }
    let count = 0;
    for (const [key, value] of fields) {
      if (++count > INSPECTION_VALUE_LIMIT) return reject(413, "too-many-body-values");
      if (typeof value !== "string") return reject(415, "unsupported-file-part");
      bodySuspicious = hasInspectionPattern(key) || hasInspectionPattern(value) || bodySuspicious;
    }
  }
  const completeEvidence = {
    ...evidence, bodySuspicious,
    suspiciousText: evidence.suspiciousText || bodySuspicious,
    suspicious: evidence.suspicious || bodySuspicious,
  };
  return {
    request: reusable, evidence: completeEvidence,
    coverage: "url-complete;body-" + (json ? "json" : form ? "form" : multipart ? "multipart-text" : "text") + "-complete",
    rejectStatus: 0, rejectReason: "",
  };
}

function score(request, ip, index, isAsset, behavior, cachedIntel, identityBehavior, identity, human = false, learn = null, owner = false, evidenceForRequest = null) {
  const L = { private: learn?.private }; // Learning is observe-only; retain explicit per-host policy.
  const cf = request.cf || {};
  const h = request.headers;
  const bm = cf.botManagement || {};
  const ua = h.get("user-agent") || "";
  const reqUrl = new URL(request.url);
  const method = request.method.toUpperCase();
  const observed = evidenceForRequest || requestEvidence(reqUrl, method);
  const botPolicy = automatedClientPolicy(request);
  const verifiedBot = bm.verifiedBot === true || (bm.verifiedBot == null && !!cf.verifiedBotCategory);
  const b = behavior || {};
  const ib = identityBehavior || {};
  const reasons = [];
  let threat = 0, automation = 0, behaviorScore = 0, evidence = 0;
  // Points that only describe where a request comes from (a VPN, a datacenter, a listed network). They justify a check,
  // never a block on their own: iCloud Private Relay and ordinary VPN users look exactly like this.
  const net = { threat: 0, automation: 0, behavior: 0 };
  const add = (track, n, why, network = false) => {
    if (!n) return;
    if (track === "threat") threat += n;
    else if (track === "automation") automation += n;
    else behaviorScore += n;
    if (network) net[track === "threat" || track === "automation" ? track : "behavior"] += n;
    reasons.push(track + ":" + why + " +" + n);
    evidence++;
  };
  if (botPolicy.blocked) add("automation", BLOCK_AT, botPolicy.reason);
  const n = ip.includes(":") ? null : ip4ToInt(ip);
  let mask = 0;
  if (n !== null && index && index.v4) mask = lookup(index.v4, n);
  else if (n === null && index && index.v6) {
    const w = ipv6Words(ip);
    if (w) mask = lookup6(index.v6, w);
  }
  const feedHits = [];
  const asnListed = !!index?.asns?.has(Number(request.cf?.asn));
  if (mask || asnListed) {
    if (asnListed) { feedHits.push(ASN_DROP); reasons.push("feed:"+ASN_DROP.id); }
    FEEDS.forEach((f,bit)=>{if(mask&(2**bit)){ feedHits.push(f); reasons.push("feed:"+f.id); }});
    // Anonymizer lists are scored once, by the VPN, proxy or Tor rule below. Counting them here as well would let a
    // single fact (the visitor uses a VPN) add up two or three times.
    const anonymizerRule = !verifiedBot && feedHits.some((f) => f.cat === "anonymizer");
    const hintHits = anonymizerRule ? feedHits.filter((f) => f.cat !== "anonymizer") : feedHits;
    const strongest = hintHits.reduce((m, f) => Math.max(m, f === ASN_DROP ? ASN_DROP.w : Math.round(f.w * (TUNE[f.id] || 1))), 0);
    // A single supplier cannot force a challenge for an otherwise clean visitor.
    if (hintHits.length) add("threat", hintHits.length === 1 ? 10 : Math.min(45, strongest + 5 * (hintHits.length - 1)), "scheduled reputation hint, not independent proof", true);
  }
  const cloudOrigin = !verifiedBot && !!cf.asOrganization && HOSTING_RE.test(cf.asOrganization);
  if (cloudOrigin) add("automation", 10, "cloud hosting (weak signal)", true);
  // A page view from a datacenter with a desktop or phone browser name is a VPN, a proxy or a bot dressed as a browser.
  if (cloudOrigin && !isAsset && /^Mozilla\/5\.0 /.test(ua) && !BOT_UA_RE.test(ua)) add("automation", 15, "browser on a datacenter network (likely VPN or proxy)", true);
  const rawBotScore = Number(bm.score);
  const botScore = Number.isInteger(rawBotScore) && rawBotScore >= 1 && rawBotScore <= 99 ? rawBotScore : null;
  if (Number.isFinite(botScore) && !verifiedBot) {
    if (botScore < 10) add("automation", 45, "very low Cloudflare bot score");
    else if (botScore < 30) add("automation", 30, "low Cloudflare bot score");
    else if (botScore < 50) add("automation", 12, "medium Cloudflare bot score");
  }
  const detectionIds = Array.isArray(bm.detectionIds) ? bm.detectionIds : [];
  if (!verifiedBot && detectionIds.length) add("automation", Math.min(30, detectionIds.length * 10), "Cloudflare detection IDs");
  if (!verifiedBot && bm.jsDetection && bm.jsDetection.passed === false) add("automation", 20, "JavaScript detection failed");
  if (!verifiedBot && bm.signedAgent === false && bm.ja4) add("automation", 8, "unsigned automated client");
  if (!verifiedBot && !ua) add("automation", 30, "no user-agent");
  else if (!verifiedBot && !botPolicy.blocked && BOT_UA_RE.test(ua)) add("automation", 25, "bot-like UA");
  const probeCurrent = observed.probe;
  const exploitCurrent = observed.suspiciousText;
  const directScan = probeCurrent || exploitCurrent;
  const provenBot = botScore !== null && botScore < 10 && detectionIds.length > 0;
  const scannerListed = feedHits.some(f=>f.cat==="scanners");
  const cloudScanBoost = cloudOrigin ?
    (directScan && b.distinctProbes >= 2 ? 22 :
      (directScan && (scannerListed || provenBot) || scannerListed && provenBot ? 16 : 0)) : 0;
  if (cloudScanBoost) add("automation",cloudScanBoost,"cloud hosting corroborated by scanner evidence");
  // Reason-aware list weighting: what a list says about an IP matters most when the visitor does that thing.
  if (feedHits.length) {
    const cats = new Set(feedHits.map((f) => f.cat));
    const hostile = observed.suspicious;
    const attackerCat = ["attackers", "brute force", "abusers", "scanners", "compromised hosts", "botnet C2", "malware IOCs", "hijacked networks", "aggregate"].some((c) => cats.has(c));
    const otherCats = [...cats].filter((c) => c !== "anonymizer");
    if (hostile && attackerCat) add("threat", 25, "listed attacker probing: " + Array.from(cats).join("/"));
    else if (hostile && otherCats.length) add("threat", 15, "listed network probing");
    if (/login|admin|auth|signin|wp-|xmlrpc|ssh|ftp/i.test(reqUrl.pathname) && (cats.has("brute force") || cats.has("attackers"))) add("threat", 20, "brute-force source on login path");
    if (method === "POST" && cats.has("spam bots")) add("threat", 20, "spam source posting");
    // Nobody legitimate reaches these sites through a VPN, open proxy or Tor: enough on its own to require a check,
    // and scored once however many anonymizer lists carry the address.
    if (cats.has("anonymizer") && !verifiedBot) {
      if (hostile || (method !== "GET" && method !== "HEAD")) add("threat", 35, "VPN, proxy or Tor network with a hostile or write request");
      else add("threat", 25, "VPN, proxy or Tor network", true);
    }
  }
  if (probeCurrent) add("threat", 45, "probe path");
  if (exploitCurrent) add("threat", 45, "exploit-like path");
  if (SUSPICIOUS_METHOD_RE.test(method)) add("threat", 20, "suspicious method " + method);
  if (!isAsset && !verifiedBot) {
    if (!h.get("accept-language")) add("automation", 8, "no accept-language");
    if (!h.get("accept")) add("automation", 8, "no accept");
    if (/chrome|firefox|safari|edg/i.test(ua) && !h.get("sec-fetch-mode")) add("automation", 12, "browser UA without fetch metadata");
  }
  if (cf.tlsVersion && /TLSv1(\.0|\.1)?$/.test(cf.tlsVersion)) add("automation", 15, "old TLS");
  // Browser authenticity: a real browser's headers, protocol and platform hints agree with its User-Agent.
  if (!isAsset && !verifiedBot && /^Mozilla\/5\.0 .*(Chrome|Firefox|Safari)\//.test(ua) && !/bot|crawl|spider|slurp|facebookexternalhit|preview|; wv\)/i.test(ua)) {
    if (/Chrome\/\d+/.test(ua) && !/Firefox\//.test(ua) && !h.get("sec-ch-ua")) add("automation", 12, "Chrome UA without client hints");
    if (cf.httpProtocol === "HTTP/1.1" || cf.httpProtocol === "HTTP/1.0") add("automation", 10, "browser UA over " + cf.httpProtocol);
    const plat = (h.get("sec-ch-ua-platform") || "").replace(/"/g, "");
    if (plat) { const exp = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad|iPod/.test(ua) ? "iOS" : /Macintosh/.test(ua) ? "macOS" : /CrOS/.test(ua) ? "Chrome OS" : /Linux|X11/.test(ua) ? "Linux" : ""; if (exp && plat !== exp) add("automation", 15, "UA platform mismatches client hints"); }
    if ((h.get("accept") || "") === "*/*" && request.method === "GET" && !h.get("sec-fetch-mode")) add("automation", 8, "browser UA with curl-style Accept");
    // Header-consistency checks: tools that fake a browser UA rarely keep every header in step with it.
    const chromeMaj = Number((ua.match(/Chrome\/(\d+)/) || [])[1]) || 0;
    const ffMaj = Number((ua.match(/Firefox\/(\d+)/) || [])[1]) || 0;
    const chUa = h.get("sec-ch-ua") || "";
    if (chromeMaj && chUa) {
      const hv = chUa.match(/"(?:Chromium|Google Chrome|Microsoft Edge)";\s*v="(\d+)"/);
      if (hv && Math.abs(Number(hv[1]) - chromeMaj) > 1) add("automation", 15, "client hints version mismatches UA");
      const mob = h.get("sec-ch-ua-mobile");
      if ((mob === "?1" || mob === "?0") && (mob === "?1") !== /Mobile/.test(ua)) add("automation", 10, "client hints mobile flag mismatches UA");
    }
    const relAge = Math.floor((Date.now() - Date.UTC(2025, 5, 24)) / (28 * 86400000));
    const lag = /CrOS/.test(ua) ? 12 : 8;
    if (chromeMaj && !/OPR\/|SamsungBrowser|YaBrowser|UCBrowser|CriOS/.test(ua) && chromeMaj < 138 + relAge - lag) add("automation", 10, "browser version months out of date");
    else if (ffMaj && !/rv:(115|128|140)\./.test(ua) && ffMaj < 140 + relAge - lag) add("automation", 10, "browser version months out of date");
    const sfm = h.get("sec-fetch-mode"), sfd = h.get("sec-fetch-dest") || "", sfs = h.get("sec-fetch-site");
    if (sfm && (!sfd || !sfs)) add("automation", 12, "incomplete fetch metadata");
    else if (sfm === "navigate" && !/^(document|iframe|frame|embed|object)$/.test(sfd)) add("automation", 12, "navigation with non-document destination");
    if (sfd === "document" && method === "GET" && !/text\/html|\*\/\*/.test(h.get("accept") || "")) add("automation", 8, "page request not accepting HTML");
    if (cf.tlsVersion === "TLSv1.2" && (chromeMaj >= 100 || ffMaj >= 100 || /Version\/(1[6-9]|[2-9]\d)[.\d]* (Mobile\/\S+ )?Safari/.test(ua))) add("automation", 10, "modern browser UA over TLS 1.2");
  }
  if (h.get("x-forwarded-for") || h.get("via")) add("automation", 8, "proxy headers");
  if (b.distinctMissing >= 6) add("behavior", observed.suspicious || b.distinctProbes >= 1 ? 25 : 10, "many distinct origin 404 responses");
  else if (b.distinctMissing >= 3 && (observed.suspicious || b.distinctProbes >= 1)) add("behavior", 12, "corroborated origin 404 responses");
  if (b.distinctProbes >= 3) add("behavior", 40, "multiple distinct probe targets");
  else if (b.distinctProbes >= 2) add("behavior", 25, "distinct probe targets");
  else if (b.probes >= 3) add("behavior", 10, "repeated requests to one probe target");
  if (b.uniquePaths >= 8 && b.fiveMinute >= 10 && (b.distinctProbes >= 1 || observed.suspicious)) add("behavior", 15, "path fan-out with security evidence");
  if (b.nonGet >= 3) add("behavior", 12, "repeated non-GET requests");
  // Traffic volume belongs to independent route budgets, not scanner reputation.
  if (identity && identity.confidence >= 80) {
    if (ib.uniqueIps >= 2) add("behavior", 30, "same client across IPs");
    if (ib.uniquePaths >= 8 && ib.fiveMinute >= 10) add("behavior", 20, "same client path fan-out");
    if (ib.uniqueHosts >= 3) add("behavior", 20, "same client across hostnames");
    if (ib.uniqueUas >= 2) add("behavior", 20, "same client rotating UAs");
  }
  if (L.private && L.private.includes(reqUrl.hostname) && !owner && !human && !isAsset && !verifiedBot) add("automation", 40, "private site, visitor not recognised");
  if (owner) {
    const ca = botPolicy.blocked ? 0 : Math.min(30, automation), cb = Math.min(30, behaviorScore);
    automation -= ca; behaviorScore -= cb;
    if (ca || cb) reasons.push("automation:recognised owner network -" + (ca + cb));
  }
  if (!human && !isAsset && !verifiedBot && b.distinctProbes >= 2) add("automation", 10, "unverified client with distinct probes");
  if (human && !botPolicy.blocked && automation > 0) { const cut = Math.min(20, automation); automation -= cut; reasons.push("automation:verified human browser -" + cut); }
  const tr = [threat, automation, behaviorScore].sort((a, b) => b - a);
  let total = tr[0] + tr[1] * 0.5 + tr[2] * 0.25;
  const tn = [Math.max(0, threat - net.threat), Math.max(0, automation - net.automation), Math.max(0, behaviorScore - net.behavior)].sort((a, b) => b - a);
  const nonNetworkScore = Math.min(100, Math.round(tn[0] + tn[1] * 0.5 + tn[2] * 0.25));
  const hardBlock = (probeCurrent || exploitCurrent) && b.distinctProbes >= 3 && threat >= 45;
  const directAttack = (probeCurrent || exploitCurrent) && (b.distinctProbes >= 2 || (probeCurrent && exploitCurrent));
  if (!hardBlock && !directAttack && !botPolicy.blocked) total = Math.min(total, BLOCK_AT - 1);
  if (hardBlock) total = Math.max(total, 80);
  // Hosting evidence may increase challenge priority, never create a hard block by itself.
  if (cloudScanBoost && !hardBlock && total >= BLOCK_AT) {
    const prior = [threat, Math.max(0,automation-cloudScanBoost), behaviorScore].sort((a,b)=>b-a);
    if (prior[0]+prior[1]*.5+prior[2]*.25 < BLOCK_AT) total = BLOCK_AT-1;
  }
  if (botPolicy.blocked) total = Math.max(total, BLOCK_AT);
  total = Math.min(100, Math.round(total));
  // Strength of corroborating evidence, not a probability of malicious intent.
  const confidence = evidence ? Math.min(95, 15 + (probeCurrent || exploitCurrent ? 25 : 0) +
    (feedHits.length ? 12 : 0) +
    (b.distinctProbes >= 2 || b.distinctMissing >= 6 ? 25 : 0) +
    (botScore !== null && botScore < 30 ? 10 : 0) +
    (behaviorScore >= 30 ? 10 : 0)) : 0;
  return { score: total, nonNetworkScore, policyBlock:botPolicy.blocked, scannerFeed:feedHits.some(f=>f.id==="mass_scanner_cidr"), threatScore: Math.min(100, Math.round(threat)), automationScore: Math.min(100, Math.round(automation)), behaviorScore: Math.min(100, Math.round(behaviorScore)), confidence, reasons, hardBlock, botScore, ja4: String(bm.ja4 || ""), detectionIds };
}
function shouldChallengeFlaggedBrowser(request, host, sc, isAsset, passed, human) {
  const cf=request.cf||{}, bot=cf.botManagement||{};
  return PRO_HOSTS.has(host) && !isAsset && !passed && !human && request.method==="GET" &&
    request.headers.get("sec-fetch-mode")==="navigate" &&
    bot.verifiedBot!==true && !cf.verifiedBotCategory &&
    sc.scannerFeed===true && HOSTING_RE.test(cf.asOrganization||"") &&
    ((Number.isInteger(bot.score) && bot.score < 30) || (Array.isArray(bot.detectionIds) && bot.detectionIds.length > 0));
}
async function scannerFeedFresh(env) {
  const status=await kvJson(env,"status",{});
  const f=status.mass_scanner_cidr;
  return f?.ok===true && Number(f.fetchedAt)>Date.now()-75*60000;
}

function runSecuritySelfTest() {
  const headers = (extra) => ({ "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36", accept: "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8", "accept-language": "en-US,en;q=0.9", "sec-fetch-mode": "navigate", "sec-fetch-dest": "document", "sec-fetch-site": "none", "sec-ch-ua": "\"Chromium\";v=\"158\", \"Google Chrome\";v=\"158\", \"Not.A/Brand\";v=\"99\"", "sec-ch-ua-mobile": "?0", "sec-ch-ua-platform": "\"Windows\"", ...extra });
  const behavior = (extra) => ({ minute: 1, fiveMinute: 1, uniquePaths: 1, uniqueHosts: 1, uniqueUas: 1, uniqueIps: 1, probes: 0, nonGet: 0, badStatuses: 0, notFound: 0, ...extra });
  const baseCf = { country: "US", asOrganization: "Charter Communications Inc", tlsVersion: "TLSv1.3" };
  const cases = [
    { id: "normal-browser", label: "Normal residential browser", ip: "198.51.100.10", path: "/", expected: "allow", request: { headers: headers({}), cf: baseCf }, behavior: behavior() },
    { id: "benign-shared-vpn", label: "Ordinary browsing on a shared VPN", ip: "192.0.2.14", path: "/", expected: "allow", request: { headers: headers({}), cf: baseCf }, behavior: behavior({ fiveMinute: 12, uniquePaths: 10, uniqueHosts: 3, uniqueUas: 4 }), cachedIntel: { geo: { security: { vpn: true } } } },
    { id: "benign-missing-retry", label: "Reloads of a single missing page", ip: "192.0.2.15", path: "/", expected: "allow", request: { headers: headers({}), cf: baseCf }, behavior: behavior({ fiveMinute: 6, uniquePaths: 1, badStatuses: 6, notFound: 6, distinctMissing: 1 }) },
    { id: "benign-zero-score", label: "Unavailable vendor bot score", ip: "192.0.2.16", path: "/", expected: "allow", request: { headers: headers({}), cf: { ...baseCf, botManagement: { score: 0 } } }, behavior: behavior() },
    { id: "benign-help-route", label: "Backup help page is not a probe", ip: "192.0.2.30", path: "/backup-guide", expected: "allow", request:{headers:headers({}),cf:baseCf}, behavior:behavior() },
    { id: "distinct-broken-links", label: "Many origin misses during broken deploy", ip: "192.0.2.31", path: "/", expected: "allow", request:{headers:headers({}),cf:baseCf}, behavior:behavior({distinctMissing:8,uniquePaths:10,minute:40,fiveMinute:42}) },
    { id: "direct-correlated-targets", label: "Current direct indicator and corroborated distinct targets", ip: "192.0.2.32", path: "/wp-login.php", expected: "block", request:{headers:headers({}),cf:baseCf}, behavior:behavior({distinctProbes:3,probes:4}) },
    { id: "busy-vpn-not-attack", label: "Heavy traffic alone is not scanner evidence", ip: "192.0.2.33", path: "/", expected: "allow", request:{headers:headers({}),cf:{...baseCf,country:"CA"}}, behavior:behavior({minute:410,fiveMinute:450}) },
    { id: "benign-outage", label: "Repeated origin errors during service outage", ip: "192.0.2.17", path: "/", expected: "allow", request: { headers: headers({}), cf: baseCf }, behavior: behavior({ fiveMinute: 6, uniquePaths: 1, badStatuses: 6 }) },
    { id: "single-probe-retry", label: "One probe target repeated", ip: "192.0.2.18", path: "/", expected: "allow", request: { headers: headers({}), cf: baseCf }, behavior: behavior({ fiveMinute: 6, uniquePaths: 1, probes: 6, distinctProbes: 1 }) },
    { id: "diverse-probe-activity", label: "Multiple distinct probe targets", ip: "192.0.2.19", path: "/", expected: "challenge", request: { headers: headers({}), cf: baseCf }, behavior: behavior({ fiveMinute: 6, uniquePaths: 4, probes: 5, distinctProbes: 4 }) },
    { id: "quiet-rotating-client", label: "Low-and-slow residential proxy", ip: "198.51.100.20", path: "/", expected: "challenge", request: { headers: headers({}), cf: baseCf }, behavior: behavior({ fiveMinute: 8, uniqueIps: 2, uniqueUas: 2 }), identityBehavior: { fiveMinute: 8, uniquePaths: 4, uniqueHosts: 1, uniqueUas: 2, uniqueIps: 2 }, identity: { confidence: 100 } },
    { id: "error-sweep", label: "Uncorroborated 404 sweep", ip: "198.51.100.30", path: "/robots.txt", expected: "allow", request: { headers: headers({}), cf: baseCf }, behavior: behavior({ fiveMinute: 8, uniquePaths: 4, badStatuses: 6, notFound: 6, distinctMissing: 6 }) },
    { id: "hidden-probe", label: "Disguised browser probing", ip: "198.51.100.40", path: "/wp-login.php", expected: "challenge", request: { headers: headers({}), cf: baseCf }, behavior: behavior({ probes: 1, badStatuses: 1 }) },
    { id: "distributed-scan", label: "Distributed slow scan", ip: "198.51.100.50", path: "/", expected: "challenge", request: { headers: headers({}), cf: baseCf }, behavior: behavior(), identityBehavior: { fiveMinute: 14, uniquePaths: 10, uniqueHosts: 4, uniqueUas: 2, uniqueIps: 3 }, identity: { confidence: 100 } },
    { id: "threatfox-match", label: "Analyst-only cached reputation", ip: "203.0.113.66", path: "/", expected: "allow", request: { headers: headers({}), cf: baseCf }, behavior: behavior(), cachedIntel: { threatfox: { matchCount: 1 }, geo: { security: {} } } },
    { id: "tor-signal", label: "Tor exit with normal browser", ip: "203.0.113.77", path: "/", expected: "allow", request: { headers: headers({}), cf: baseCf }, behavior: behavior(), cachedIntel: { threatfox: { matchCount: 0 }, geo: { security: { tor: true } } } },
    { id: "hosting-bot", label: "Self-declared bot prohibited by site policy", ip: "203.0.113.88", path: "/robots.txt", expected: "block", request: { headers: headers({ "user-agent": "Spiderworld-LAB" }), cf: { ...baseCf, asOrganization: "Vultr Holdings, LLC" } }, behavior: behavior() },
    { id: "low-bot-score", label: "Browser with Cloudflare bot signals", ip: "198.51.100.90", path: "/", expected: "challenge", request: { headers: headers({}), cf: { ...baseCf, botManagement: { score: 5, verifiedBot: false, detectionIds: [101, 203], jsDetection: { passed: false }, ja4: "test-ja4" } } }, behavior: behavior() },
    { id: "verified-bot", label: "Verified search bot prohibited by site policy", ip: "192.0.2.44", path: "/", expected: "block", request: { headers: headers({ "user-agent": "Googlebot/2.1; +http://www.google.com/bot.html" }), cf: { ...baseCf, verifiedBotCategory: "Search Engine Optimization", botManagement: { score: 1, verifiedBot: true } } }, behavior: behavior() },
    { id: "mcp-client", label: "MCP client prohibited without origin access", ip: "192.0.2.45", path: "/", expected: "block", request: { headers: headers({ "user-agent": "mcp/1.0.0" }), cf: baseCf }, behavior: behavior() },
    { id: "method-query-abuse", label: "Suspicious method and query", ip: "198.51.100.110", path: "/api?cmd=cat%20/etc/passwd", expected: "challenge", request: { method: "TRACE", headers: headers({}), cf: baseCf }, behavior: behavior() },
    { id: "spoofed-client-hints", label: "Browser UA with stale hard-coded client hints on a cloud host", ip: "203.0.113.120", path: "/", expected: "challenge", request: { headers: headers({ "sec-ch-ua": "\"Chromium\";v=\"120\", \"Not.A/Brand\";v=\"99\"" }), cf: { ...baseCf, asOrganization: "Vultr Holdings, LLC" } }, behavior: behavior() },
    { id: "datacenter-browser", label: "Clean browser on a datacenter network (VPN or proxy)", ip: "203.0.113.121", path: "/", expected: "challenge", request: { headers: headers({}), cf: { ...baseCf, asOrganization: "Vultr Holdings, LLC" } }, behavior: behavior() },
    { id: "stale-browser-alone", label: "Old but consistent browser on a home network", ip: "198.51.100.121", path: "/", expected: "allow", request: { headers: headers({ "user-agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36", "sec-ch-ua": "\"Chromium\";v=\"120\", \"Not.A/Brand\";v=\"99\"" }), cf: baseCf }, behavior: behavior() }
  ];
  const severity = { allow: 0, challenge: 1, block: 2 };
  const results = cases.map((item) => {
    const req = { method: (item.request && item.request.method) || "GET", url: "https://simulated.invalid" + item.path, headers: new Headers((item.request && item.request.headers) || {}), cf: (item.request && item.request.cf) || {} };
    const sc = score(req, item.ip, null, false, item.behavior, item.cachedIntel, item.identityBehavior, item.identity);
    const action = sc.hardBlock || sc.score >= BLOCK_AT ? "block" : sc.score >= CHALLENGE_AT ? "challenge" : "allow";
    const passed = action === item.expected;
    return { id: item.id, label: item.label, simulatedIp: item.ip, path: item.path, expected: item.expected, actual: action, passed, score: sc.score, threat: sc.threatScore, automation: sc.automationScore, behavior: sc.behaviorScore, confidence: sc.confidence, reasons: sc.reasons };
  });
  return { simulatedOnly: true, generatedAt: Date.now(), summary: { total: results.length, passed: results.filter((r) => r.passed).length, bypasses: results.filter((r) => !r.passed && severity[r.expected] > severity[r.actual]).length, falsePositives: results.filter((r) => severity[r.actual] > severity[r.expected]).length }, results };
}

/* ---------- Pages ---------- */
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const siteOf = (host) => host.split(".").slice(-2).join(".");

/* Hacker theme (every host except PRO_HOSTS) */
const H_STYLE = `body{margin:0;background:#020402;color:#9DF5B8;font-family:'JetBrains Mono',ui-monospace,monospace}
a{color:#39FF7A}.crt{min-height:100vh;box-sizing:border-box;background-image:repeating-linear-gradient(0deg,rgba(57,255,122,.035) 0,rgba(57,255,122,.035) 1px,transparent 1px,transparent 3px);display:flex;flex-direction:column}
.bar{display:flex;flex-wrap:wrap;justify-content:space-between;background:#0B1F10;font-size:13px;line-height:28px}.bar span{padding:0 12px}.hl{background:#39FF7A;color:#020402;font-weight:700}
main{flex-grow:1;max-width:760px;width:100%;margin:0 auto;box-sizing:border-box;padding:64px 28px;display:flex;flex-direction:column;gap:20px}
h1{margin:0;font-family:VT323,monospace;font-weight:400;font-size:96px;line-height:.85;color:#39FF7A;text-shadow:0 0 6px rgba(57,255,122,.55),0 0 18px rgba(57,255,122,.18)}
.box{background:#04100A;border:1px solid #12361F;padding:16px 20px;font-size:14px;line-height:1.85;color:#5FAF78}.g{color:#39FF7A}.r{color:#FF4D4D}.w{color:#D9FFE5}
button{font:inherit;background:#39FF7A;color:#020402;border:0;padding:12px 20px;font-weight:700;cursor:pointer;min-height:44px}
@keyframes c{50%{opacity:0}}.cur{animation:c 1s steps(1) infinite}@media(prefers-reduced-motion:reduce){.cur{animation:none}}`;
const H_HEAD = (t, extra = "") => `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${t}</title><link href="https://fonts.googleapis.com/css2?family=VT323&family=JetBrains+Mono:wght@400;700&display=swap" rel="stylesheet"><style>${H_STYLE}</style>${extra}</head>`;

export function hackerBlock({ site, ray, note }) {
  return `${H_HEAD("Access denied")}<body><div class="crt"><div class="bar"><div><span class="hl">${esc(site)}</span><span>gateway</span></div><div><span class="r">BLOCKED</span></div></div>
<main><h1>ACCESS<br>DENIED</h1><p>&gt; ${esc(note || "your request was stopped before it reached the server.")}</p>
<div class="box"><div>[<span class="r">FAIL</span>] firewall ......... request denied</div><div><span class="g">root@edge:~$</span> trace <span class="w">${ray}</span> <span class="cur w">█</span></div></div>
<p style="font-size:14px;color:#5FAF78">supposed to have a key? send the trace id to <a href="mailto:access@agentictrader.org">access@agentictrader.org</a></p></main></div></body></html>`;
}
export function hackerChallenge({ site, ray, sitekey, ret }) {
  return `${H_HEAD("Verify", '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>')}<body><div class="crt"><div class="bar"><div><span class="hl">${esc(site)}</span><span>verify</span></div><div><span style="color:#FFB000">VERIFICATION REQUIRED</span></div></div>
<main><h1>PROVE<br>YOU'RE HUMAN</h1><p>&gt; your connection looks a little unusual. one quick check and you're through.</p>
<form method="POST" action="/__gw/verify" class="box" style="display:flex;flex-direction:column;gap:16px"><input type="hidden" name="return" value="${esc(ret)}"><div class="cf-turnstile" data-sitekey="${esc(sitekey)}" data-theme="dark" data-action="gw_challenge"></div><button type="submit">continue &gt;</button></form>
<p style="font-size:13px;color:#3E7A52">trace ${ray}</p></main></div></body></html>`;
}

/* Professional theme for play.scotthome.xyz (Specdrums Web) */
const P_STYLE = `*{box-sizing:border-box}body{margin:0;background:#101114;color:#F2F3F5;font:16px/1.6 Inter,system-ui,-apple-system,'Segoe UI',sans-serif;-webkit-font-smoothing:antialiased}
.wrap{min-height:100vh;display:flex;flex-direction:column}
.top{display:flex;align-items:center;justify-content:space-between;gap:12px;padding:18px 28px;border-bottom:1px solid #1E2026}
.brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:15px;color:#F2F3F5;text-decoration:none}.brand small{color:#8C919C;font-weight:400}
.dots{display:inline-grid;grid-template-columns:repeat(4,7px);gap:2px}.dots i{width:7px;height:7px;border-radius:2px;display:block}
.strip{display:grid;grid-template-columns:repeat(8,1fr);height:4px}
main{flex-grow:1;display:flex;align-items:center;justify-content:center;padding:48px 20px}
.card{width:100%;max-width:520px;background:#17181C;border:1px solid #24262D;border-radius:16px;overflow:hidden}
.card .body{padding:32px 32px 28px;display:flex;flex-direction:column;gap:16px}
.code{display:inline-flex;align-self:flex-start;font-size:12px;font-weight:600;letter-spacing:.04em;padding:4px 10px;border-radius:999px}
h1{margin:0;font-size:28px;line-height:1.2;font-weight:600;letter-spacing:-.01em}
p{margin:0;color:#B4B8C2}
dl{margin:4px 0 0;display:grid;grid-template-columns:auto minmax(0,1fr);gap:8px 16px;font-size:13px;background:#111216;border:1px solid #22242B;border-radius:10px;padding:14px 16px}
dt{color:#8C919C}dd{margin:0;font-family:ui-monospace,'SF Mono',Menlo,monospace;color:#E6E8EC;overflow-wrap:anywhere}
.actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:4px}
.btn{display:inline-flex;align-items:center;justify-content:center;min-height:44px;padding:0 18px;border-radius:10px;font:inherit;font-size:15px;font-weight:600;text-decoration:none;border:0;cursor:pointer}
.btn-primary{background:#F2F3F5;color:#101114}.btn-primary:hover{background:#fff}
.btn-ghost{background:transparent;color:#F2F3F5;border:1px solid #2E3038}.btn-ghost:hover{border-color:#4A4D57}
.foot{padding:20px 28px;color:#8C919C;font-size:13px;display:flex;flex-wrap:wrap;justify-content:space-between;gap:8px;border-top:1px solid #1E2026}
.foot a,p a{color:#F2F3F5}`;
const PADS = ["#C8463F", "#C9772F", "#C9A52F", "#7C9A3E", "#2F8079", "#2B5AA6", "#6A4A93", "#9A3F6A"];
const pDots = `<span class="dots" aria-hidden="true">${PADS.map((c) => `<i style="background:${c}"></i>`).join("")}</span>`;
const pStrip = `<div class="strip" aria-hidden="true">${PADS.map((c) => `<i style="background:${c}"></i>`).join("")}</div>`;
function proShell(title, inner, extraHead = "") {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>${title} · Specdrums Web</title><link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600&display=swap" rel="stylesheet"><style>${P_STYLE}</style>${extraHead}</head>
<body><div class="wrap"><header class="top"><a class="brand" href="/">${pDots}<span>Specdrums Web <small>· play.scotthome.xyz</small></span></a></header>
<main><div class="card">${pStrip}<div class="body">${inner}</div></div></main>
<footer class="foot"><span>Need help? <a href="mailto:access@agentictrader.org">access@agentictrader.org</a></span><span>Protected by Cloudflare</span></footer></div></body></html>`;
}
export function proBlock({ ray }) {
  return proShell("Access restricted", `<span class="code" style="background:rgba(200,70,63,.16);color:#F0948E">403 · Access restricted</span>
<h1>We couldn't let this request through</h1>
<p>This request was not permitted by the site’s security checks, so the page was not loaded.</p>
<dl><dt>Reference ID</dt><dd>${ray}</dd></dl>
<p style="font-size:14px">If you think this is a mistake, email <a href="mailto:access@agentictrader.org">access@agentictrader.org</a> and include the reference ID.</p>
<div class="actions"><a class="btn btn-primary" href="/">Go to home page</a></div>`);
}
export function proChallenge({ ray, sitekey, ret }) {
  return proShell("Quick check", `<span class="code" style="background:rgba(201,165,47,.16);color:#E8C766">Security check</span>
<h1>Just a quick check</h1>
<p>Before you continue to Specdrums Web, we need to confirm you're a person. This usually takes a second and you won't be asked again for a few hours.</p>
<form method="POST" action="/__gw/verify" style="display:flex;flex-direction:column;gap:14px"><input type="hidden" name="return" value="${esc(ret)}"><div class="cf-turnstile" data-sitekey="${esc(sitekey)}" data-theme="dark" data-action="gw_challenge"></div><div class="actions"><button class="btn btn-primary" type="submit">Continue</button></div></form>
<p style="font-size:13px;color:#8C919C">Reference ID ${ray}</p>`, '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>');
}
export function proError({ ray }) {
  return proShell("Temporarily unavailable", `<span class="code" style="background:rgba(43,90,166,.2);color:#8FB2EE">Temporarily unavailable</span>
<h1>We'll be right back</h1>
<p>Specdrums Web isn't responding at the moment. This is usually brief — the team has already been alerted. Please try again in a few minutes.</p>
<dl><dt>Reference ID</dt><dd>${ray}</dd></dl>
<div class="actions"><a class="btn btn-primary" href="">Try again</a><a class="btn btn-ghost" href="mailto:status@agentictrader.org">Report a problem</a></div>`);
}

const HTML_HEADERS = { "content-type": "text/html;charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex" };
function blockResponse(host, ip, ray, sc, country) {
  const html = PRO_HOSTS.has(host) ? proBlock({ ray: esc(ray) })
    : hackerBlock({ site: siteOf(host), ray: esc(ray), note: "this request was not permitted by the site’s security checks." });
  return new Response(html, { status: 403, headers: HTML_HEADERS });
}
function challengeResponse(env, host, ret, ray, sc) {
  const html = PRO_HOSTS.has(host) ? proChallenge({ ray: esc(ray), sitekey: env.TURNSTILE_SITEKEY, ret })
    : hackerChallenge({ site: siteOf(host), ray: esc(ray), sitekey: env.TURNSTILE_SITEKEY, ret });
  return new Response(html, { status: 403, headers: HTML_HEADERS });
}

async function verify(request, env, ip, ctx) {
  const noStore = { "cache-control": "no-store" };
  // Fail before consuming a Turnstile token if clearance cannot be issued.
  // The outer handler preserves error telemetry and returns a local 503.
  if (!isSecretText(env.TURNSTILE_SECRET) || !isSecretText(env.COOKIE_SECRET)) throw new Error("Verification configuration unavailable");
  const data = await boundedBody(request, 8192);
  if (!data) return new Response(null, { status: 413, headers: noStore });
  const form = await new Response(data, { headers: { "content-type": request.headers.get("content-type") || "" } }).formData().catch(() => null);
  const token = form?.get("cf-turnstile-response");
  if (typeof token !== "string" || !token || token.length > 2048) return new Response("Verification token required", { status: 400, headers: noStore });
  let ret = "/";
  try {
    const raw = String(form.get("return") || "/");
    const base = new URL(request.url);
    const dest = new URL(raw, base);
    if (raw.startsWith("/") && dest.origin === base.origin && !dest.pathname.startsWith("//")) ret = dest.pathname + dest.search;
  } catch {}
  const body = new FormData();
  body.append("secret", env.TURNSTILE_SECRET);
  body.append("response", token);
  body.append("remoteip", ip);
  const j = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body }).then((r) => r.json()).catch(() => null);
  if (!j) return new Response("Verification unavailable. Reload the previous page to retry.", { status: 503, headers: noStore });
  if (!turnstileMatches(j, request, "gw_challenge")) return new Response(null, { status: 303, headers: { ...noStore, location: ret } });
  const pass = await makePass(env, ip);
  noteVisitor(ctx, env, request, ip, 0);
  const cf = request.cf || {};
  logEvent(ctx, env, { ts: Date.now(), ip, country: cf.country || "", asn: cf.asn || 0, asorg: cf.asOrganization || "", host: new URL(request.url).hostname, path: ret.slice(0, 200), ua: (request.headers.get("user-agent") || "").slice(0, 200), score: 0, action: "verified", reasons: "turnstile solved", weight: 1, ...cfIntel(request), mitigationSource: "Cloudflare Turnstile · verified" });
  return new Response(null, { status: 303, headers: { ...noStore, location: ret, "set-cookie": `gw_pass=${pass}; Path=/; Max-Age=${PASS_HOURS * 3600}; Secure; HttpOnly; SameSite=Lax` } });
}

/* ---------- Logging ---------- */
function normUa(s) { return String(s || "").trim().replace(/^["']+|["']+$/g, "").trim(); }
// TLS ClientHello fingerprint (available on all plans). Browsers randomize it (GREASE), scan tools do not, so a repeat is a tool signature.
function tlsFp(cf) {
  const c = cf && cf.tlsClientCiphersSha1, e = cf && cf.tlsClientExtensionsSha1;
  if (!c && !e) return "";
  return "tls:" + String(c || "-").slice(0, 12) + "." + String(e || "-").slice(0, 12) + "." + (Number(cf.tlsClientHelloLength) || 0);
}
function tzOffsetMin(tz) {
  try {
    const s = new Date().toLocaleString("en-US", { timeZone: tz, timeZoneName: "longOffset" });
    const m = s.match(/GMT([+-])(\d{2}):?(\d{2})?/);
    if (!m) return /GMT$/.test(s) ? 0 : null;
    return (m[1] === "-" ? -1 : 1) * (Number(m[2]) * 60 + Number(m[3] || 0));
  } catch { return null; }
}
// Compact copy of the headers the scorer reads, so logged traffic can be replayed against new rules (tools/replay.mjs).
function headerSnapshot(request) {
  const h = request.headers, cf = request.cf || {}, o = {};
  for (const k of ["accept", "accept-language", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-site", "sec-ch-ua", "sec-ch-ua-mobile", "sec-ch-ua-platform"]) { const v = h.get(k); if (v) o[k] = v.slice(0, 160); }
  if (h.get("x-forwarded-for") || h.get("via")) o.proxy = 1;
  if (cf.httpProtocol) o.proto = String(cf.httpProtocol);
  return JSON.stringify(o).slice(0, 900);
}
function cfIntel(request) {
  const cf = request.cf || {};
  const bm = cf.botManagement || {};
  const num = (v) => v == null || v === "" || Number.isNaN(Number(v)) ? null : Number(v);
  return { city:String(cf.city||""), region:String(cf.region||""), region_code:String(cf.regionCode||""), continent:String(cf.continent||""), latitude:num(cf.latitude), longitude:num(cf.longitude), timezone:String(cf.timezone||""), colo:String(cf.colo||""), verified_bot_category:String(cf.verifiedBotCategory||""), tls_version:String(cf.tlsVersion||""), bot_score:num(bm.score), ja4:String(bm.ja4||tlsFp(cf)||""), detection_ids:JSON.stringify(Array.isArray(bm.detectionIds)?bm.detectionIds:[]), verified_bot:(bm.verifiedBot === true || (bm.verifiedBot == null && !!cf.verifiedBotCategory)) ? 1 : 0, js_detection_passed:bm.jsDetection && typeof bm.jsDetection.passed === "boolean" ? (bm.jsDetection.passed ? 1 : 0) : null, bot_tags:JSON.stringify(Array.isArray(bm.tags)?bm.tags:[]) };
}
const SHADOW_MARKER = "shadow-policy-v1";
function routePolicyProfile(host, pathname, isAsset, isNav) {
  if (isAsset) return "asset";
  if (/^\/(?:api|webhook|webhooks)(?:\/|$)/i.test(pathname)) return "machine";
  if (isNav) return PRO_HOSTS.has(host) ? "public-play" : "browser";
  return "background";
}
function evaluateShadowPolicy(live, profile, sc, observed, behavior, manual, verified) {
  const action = live === "pass" ? "allow" : live;
  if (manual) return { action, reason:"manual-override" };
  if (sc.policyBlock) return { action:"block", reason:"automated-client-policy" };
  if (sc.hardBlock) return { action:"block", reason:"direct-or-confirmed" };
  const b=behavior||{}, direct=observed.probe||observed.suspiciousText;
  if (direct && (b.distinctProbes >= 2 || (sc.threatScore >= 75 && sc.score >= BLOCK_AT))) return {action:"block",reason:"corroborated-targets"};
  if (b.minute > 300 && !direct && sc.threatScore < 40) return {action:"rate-limit",reason:"rate-without-attack-evidence"};
  if (direct) {
    if(profile==="machine" || profile==="background") return {action:sc.threatScore>=65?"block":"rate-limit",reason:"machine-direct-indicator"};
    if (verified && sc.threatScore < 45) return {action:"allow",reason:"verified-session"};
    return {action:"challenge",reason:"direct-indicator"};
  }
  if (sc.threatScore>=55 && b.distinctMissing>=6) return {action:profile==="machine"?"rate-limit":"challenge",reason:"distinct-missing-targets"};
  if ((profile==="public-play" || profile==="machine" || profile==="background") && action!=="allow") return {action:"allow",reason:"weak-evidence-only"};
  return {action,reason:"unchanged"};
}
function recordShadowPolicy(env, host, profile, live, result) {
  if (!env.REQ || !result) return;
  const act=live==="pass"?"allow":live;
  try { env.REQ.writeDataPoint({
    indexes:[host+"|"+profile],
    blobs:[host,profile,act,result.action,result.reason,"","","","","","","","","","","","","",SHADOW_MARKER],
    doubles:[1]
  }); } catch {}
}
async function shadowPolicySummary(env) {
  if (!env.REQ || !env.CF_OPS_TOKEN) return {available:false};
  try {
    const rows=await aeSql(env,"SELECT blob2 AS profile, blob3 AS live, blob4 AS proposed, blob5 AS reason, SUM(_sample_interval) AS n FROM " + AE_DATASET + " WHERE timestamp > NOW() - INTERVAL '1' DAY AND blob19 = 'shadow-policy-v1' GROUP BY profile, live, proposed, reason ORDER BY n DESC LIMIT 160");
    return {available:true,kind:"sampled-worker-decisions",rows,capped:rows.length>=160};
  } catch { return {available:false}; }
}

const GATEWAY_POLICY_VERSION = "2026-12-12-gateway-security-v15";
function securityIncident(ev) {
  return ev.suspicious === true || ev.suspicious === 1 ||
    ["block", "challenge", "rate-limit", "reject", "error"].includes(ev.action) ||
    ["block", "challenge", "rate-limit", "reject", "error"].includes(ev.detector_decision);
}
function normalizeTelemetry(ev) {
  const localActions = ["block", "challenge", "rate-limit", "reject", "error", "verified", "flag", "decoy"];
  const knownOrigin = ev.origin_contacted === 0 || ev.origin_contacted === 1 ? ev.origin_contacted :
    ev.origin_contacted === false ? 0 : ev.origin_contacted === true ? 1 : localActions.includes(ev.action) ? 0 : null;
  return { ...ev,
    ts: typeof ev.ts === "number" && Number.isFinite(ev.ts) ? ev.ts : Date.now(),
    detector_decision: String(ev.detector_decision || (ev.action === "decoy" ? "unknown" : ev.action) || "unknown").slice(0, 24),
    delivery: String(ev.delivery || ({ block:"blocked", challenge:"challenged", "rate-limit":"rate-limited", reject:"rejected", error:"error", decoy:"decoy", verified:"local", flag:"local" })[ev.action] || (knownOrigin === 1 ? "origin" : "unknown")).slice(0, 24),
    origin_contacted: knownOrigin,
    suspicious: ev.suspicious === true || ev.suspicious === 1 ? 1 : 0,
    coverage_code: String(ev.coverage_code || ev.coverageCode || "unknown").slice(0, 100),
    policy_version: String(ev.policy_version || GATEWAY_POLICY_VERSION).slice(0, 64),
    ray_id: String(ev.ray_id || "").slice(0, 80)
  };
}
function writeAE(env, input) {
  if (!env.REQ) return;
  try {
    const ev = normalizeTelemetry(input);
    const t = (v, n = 200) => String(v == null ? "" : v).slice(0, n);
    const d = (v) => (v == null || Number.isNaN(Number(v)) ? 0 : Number(v));
    // blob19 remains reserved for shadow/error markers. Schema 2 makes unknown origins explicit.
    const outcome = JSON.stringify({ decision:ev.detector_decision, delivery:ev.delivery,
      coverage:ev.coverage_code, policy:ev.policy_version, ray:ev.ray_id });
    env.REQ.writeDataPoint({
      indexes: [t(ev.ip, 64)],
      blobs: [t(ev.host, 120), t(ev.path), t(ev.action, 16), t(ev.country, 4), t(ev.asorg, 120), t(ev.ip, 64), t(ev.reasons, 300), t(ev.city, 80), t(ev.region_code, 16), t(ev.colo, 8), t(ev.method, 12), t(ev.verified_bot_category, 60), t(ev.tls_version, 16), t(ev.region, 80), t(ev.continent, 4), t(ev.timezone, 64), t(ev.mitigationSource, 80), t(ev.drill, 40), "", outcome],
      doubles: [d(ev.score), d(ev.threat_score), d(ev.automation_score), d(ev.behavior_score), d(ev.confidence), d(ev.asn), d(ev.status), d(ev.latitude), d(ev.longitude), ev.origin_contacted == null ? -1 : ev.origin_contacted, ev.suspicious, 2],
    });
  } catch (e) { console.error("ae write failed", e && e.message); }
}
function decodeTelemetryRows(rows) {
  return rows.map((row) => {
    if (Number(row.event_schema) !== 2) return classifyLegacyTelemetry({ ...row, origin_contacted:null, delivery:"unknown", detector_decision:row.action || "unknown" });
    let m = {}; try { m = JSON.parse(row.outcome_meta || "{}"); } catch {}
    return { ...row, detector_decision:m.decision || "unknown", delivery:m.delivery || "unknown",
      origin_contacted: Number(row.origin_state) === 1 ? 1 : Number(row.origin_state) === 0 ? 0 : null,
      suspicious:Number(row.suspicious_state) === 1 ? 1 : 0, coverage_code:m.coverage || "unknown",
      policy_version:m.policy || "", ray_id:m.ray || "" };
  });
}
function classifyLegacyTelemetry(row) {
  if (!["allow", "pass"].includes(row.action)) return row;
  const historical = row.event_schema == null ? !row.policy_version : Number(row.event_schema) !== 2;
  if (!historical) return row;
  return { ...row, recorded_action: row.action, action: "legacy-allow",
    detector_decision: row.detector_decision || row.action, origin_contacted: null, delivery: "unknown" };
}
const ALLOW_SAMPLE_EVERY = 10;
// Historical Cloudflare monitor requests to the public app were blocked by the
// old verified-bot policy. Keep the raw evidence, but exclude this exact event
// signature from visitor and offender statistics. Other crawlers still count.
const MONITOR_D1 = "NOT (COALESCE(host,'')='play.scotthome.xyz' AND COALESCE(path,'')='GET /' AND COALESCE(action,'')='block' AND COALESCE(status,0)=403 AND COALESCE(asorg,'')='Cloudflare, Inc.' AND COALESCE(reasons,'')='verified bot prohibited by site policy')";
const MONITOR_AE = "NOT (blob1='play.scotthome.xyz' AND blob2='GET /' AND blob3='block' AND double7=403 AND blob5='Cloudflare, Inc.' AND blob7='verified bot prohibited by site policy')";
// Security evidence is never thinned in D1. Benign rows remain weighted estimates.
function d1Weight(ev) {
  if (securityIncident(ev)) return 1;
  if (ev.action === "allow" || ev.action === "pass" || ev.action === "decoy") return Math.random() < 1 / ALLOW_SAMPLE_EVERY ? ALLOW_SAMPLE_EVERY : 0;
  return 1;
}
// D1 keeps detailed rows; Analytics Engine already counts every request. A flood of blocked requests from one
// network (or from many at once) is thinned to a weighted sample so it cannot exhaust D1 writes or storage.
// Each kept row carries the weight of the rows it stands for, so totals stay approximately right.
const D1_NET_PER_MIN = 30, D1_GLOBAL_PER_MIN = 400;
const d1Budget = { minute: 0, global: 0, nets: new Map(), dropped: 0, sampled: 0, warned: 0 };
function d1Admit(ip, now = Date.now(), rand = Math.random) {
  const m = Math.floor(now / 60000);
  if (d1Budget.minute !== m) {
    if (d1Budget.dropped && d1Budget.warned !== d1Budget.minute) { d1Budget.warned = d1Budget.minute; console.warn("D1 telemetry thinned: " + d1Budget.dropped + " rows dropped, " + d1Budget.sampled + " weighted rows kept in one minute"); }
    d1Budget.minute = m; d1Budget.global = 0; d1Budget.nets.clear(); d1Budget.dropped = 0; d1Budget.sampled = 0;
  }
  const key = autoKey(String(ip || "")) || "unknown";
  const n = d1Budget.nets.size >= 5000 && !d1Budget.nets.has(key) ? D1_NET_PER_MIN * 10 + 1 : (d1Budget.nets.get(key) || 0) + 1;
  if (d1Budget.nets.size < 5000 || d1Budget.nets.has(key)) d1Budget.nets.set(key, n);
  const g = ++d1Budget.global;
  let every = n > D1_NET_PER_MIN * 10 ? 100 : n > D1_NET_PER_MIN ? 10 : 1;
  if (g > D1_GLOBAL_PER_MIN * 5) every = Math.max(every, 100); else if (g > D1_GLOBAL_PER_MIN) every = Math.max(every, 10);
  if (every === 1) return 1;
  if (rand() < 1 / every) { d1Budget.sampled++; return every; }
  d1Budget.dropped++; return 0;
}
function logEvent(ctx, env, input) {
  let ev = normalizeTelemetry(input);
  if (ev.host === "play.scotthome.xyz") {
    if (!securityIncident(ev)) {
      // Public app: keep routine totals, never identifying allowed-visitor details.
      writeAE(env, { host:ev.host, action:ev.action, status:ev.status, mitigationSource:ev.mitigationSource,
        drill:ev.drill, detector_decision:ev.detector_decision, delivery:ev.delivery,
        origin_contacted:ev.origin_contacted, suspicious:0, coverage_code:ev.coverage_code, policy_version:ev.policy_version });
      return;
    }
    // Short-lived security evidence only. No precise location, UA, fingerprints or headers.
    ev = { ...ev, city:"", region:"", region_code:"", latitude:null, longitude:null,
      timezone:"", ua:"", fingerprint:"", ja4:"", detection_ids:"", hdrs:"" };
  }
  writeAE(env, ev);
  if (!env.DB) return;
  const w = d1Weight(ev);
  if (!w) return;
  const admitted = d1Admit(ev.ip);
  if (!admitted) return;
  ev = { ...ev, weight:w * admitted * (Number(ev.weight) || 1) };
  try {
    const columns = ["ts","ip","country","asn","asorg","host","path","ua","score","action","reasons","weight","city","region","region_code","continent","latitude","longitude","timezone","colo","verified_bot_category","tls_version","mitigation_source","method","status","threat_score","automation_score","behavior_score","confidence","fingerprint","bot_score","ja4","detection_ids","verified_bot","js_detection_passed","bot_tags","hdrs","detector_decision","delivery","origin_contacted","suspicious","coverage_code","policy_version","ray_id"];
    const values = columns.map((key) => { const v = key === "mitigation_source" ? ev.mitigationSource : ev[key]; return v === undefined ? null : v; });
    ctx.waitUntil(env.DB.prepare("INSERT INTO events (" + columns.join(",") + ") VALUES (" + columns.map(() => "?").join(",") + ")")
      .bind(...values).run().catch((e) => console.error("d1 insert failed", e && e.message)));
  } catch (e) { console.error("d1 insert failed", e && e.message); }
}

/* ---------- Analytics Engine queries ---------- */
async function aeSql(env, sql) {
  const r = await fetch("https://api.cloudflare.com/client/v4/accounts/" + ACCOUNT_ID + "/analytics_engine/sql", { method: "POST", headers: { authorization: "Bearer " + env.CF_OPS_TOKEN }, body: sql, signal: AbortSignal.timeout(2600) });
  const text = await r.text();
  if (!r.ok) throw new Error("AE " + r.status + " " + text.slice(0, 160));
  const j = JSON.parse(text);
  return (j.data || []).map((row) => { const o = {}; for (const [k, v] of Object.entries(row)) o[k] = typeof v === "string" && v !== "" && /^-?\d+(\.\d+)?$/.test(v) && !/^(ip|k|asorg|country|host|path|action|reasons|city|region|region_code|colo|tls_version|verified_bot_category|continent|timezone|mitigation_source)$/.test(k) ? Number(v) : v; return o; });
}
async function aeStats(env, days, bucket) {
  const removed = ((await env.INTEL.get("drill:removed", "json").catch(() => null)) || []).filter((x) => /^[a-z0-9]{6,20}$/.test(x));
  const W = "FROM " + AE_DATASET + " WHERE timestamp > NOW() - INTERVAL '" + days + "' DAY AND blob19 NOT IN ('shadow-policy-v1','gateway-error-v1') AND " + MONITOR_AE + (removed.length ? " AND blob18 NOT IN (" + removed.map((x) => "'" + x + "'").join(",") + ")" : "");
  const BAD = "blob3 IN ('block','challenge')";
  const hours = bucket / 3600000;
  const N = "SUM(_sample_interval)";
  const A = "if(blob3 IN ('allow','pass') AND double12 != 2, 'legacy-allow', blob3)";
  const [byAction, series, hist, countries, networks, hosts, totals, recent, ipProfiles, reasonRows] = await Promise.all([
    aeSql(env, "SELECT " + A + " AS action, " + N + " AS n " + W + " GROUP BY action"),
    aeSql(env, "SELECT toUnixTimestamp(toStartOfInterval(timestamp, INTERVAL '" + hours + "' HOUR)) * 1000 AS b, " + A + " AS action, " + N + " AS n " + W + " GROUP BY b, action ORDER BY b"),
    aeSql(env, "SELECT if(double1 = 0 AND blob3 NOT IN ('allow','pass'), 100, if(double1 >= 90, 90, intDiv(toUInt32(double1), 10) * 10)) AS b, " + N + " AS n " + W + " GROUP BY b ORDER BY b"),
    aeSql(env, "SELECT blob4 AS k, " + N + " AS n, SUM(if(" + BAD + ", _sample_interval, 0)) AS bad " + W + " GROUP BY k ORDER BY n DESC LIMIT 10"),
    aeSql(env, "SELECT blob5 AS k, " + N + " AS n, SUM(if(" + BAD + ", _sample_interval, 0)) AS bad " + W + " GROUP BY k ORDER BY bad DESC, n DESC LIMIT 10"),
    aeSql(env, "SELECT blob1 AS k, " + N + " AS n, SUM(if(" + BAD + ", _sample_interval, 0)) AS bad " + W + " GROUP BY k ORDER BY n DESC LIMIT 10"),
    aeSql(env, "SELECT COUNT(DISTINCT blob6) AS ips, SUM(double1 * _sample_interval) / SUM(_sample_interval) AS avg, toUnixTimestamp(MAX(timestamp)) * 1000 AS last " + W),
    aeSql(env, "SELECT toUnixTimestamp(timestamp) * 1000 AS ts, blob6 AS ip, blob4 AS country, blob8 AS city, blob14 AS region, blob9 AS region_code, blob15 AS continent, double6 AS asn, blob5 AS asorg, blob10 AS colo, double8 AS latitude, double9 AS longitude, blob16 AS timezone, blob12 AS verified_bot_category, blob13 AS tls_version, blob17 AS mitigation_source, blob1 AS host, blob2 AS path, double1 AS score, double2 AS threat_score, double3 AS automation_score, double4 AS behavior_score, double5 AS confidence, blob3 AS action, blob7 AS reasons, blob20 AS outcome_meta, double10 AS origin_state, double11 AS suspicious_state, double12 AS event_schema " + W + " ORDER BY ts DESC LIMIT 150"),
    aeSql(env, "SELECT blob6 AS ip, argMax(blob4, timestamp) AS country, argMax(blob8, timestamp) AS city, argMax(blob14, timestamp) AS region, argMax(blob9, timestamp) AS region_code, argMax(blob15, timestamp) AS continent, argMax(double6, timestamp) AS asn, argMax(blob5, timestamp) AS asorg, argMax(blob10, timestamp) AS colo, argMax(double8, timestamp) AS latitude, argMax(double9, timestamp) AS longitude, argMax(blob16, timestamp) AS timezone, argMax(blob12, timestamp) AS verified_bot_category, argMax(blob13, timestamp) AS tls_version, " + N + " AS n, SUM(if(" + BAD + ", _sample_interval, 0)) AS bad, MAX(double1) AS max_score, toUnixTimestamp(MAX(timestamp)) * 1000 AS last, argMax(blob17, timestamp) AS mitigations " + W + " GROUP BY ip ORDER BY bad DESC, n DESC LIMIT 50"),
    aeSql(env, "SELECT blob3 AS action, blob7 AS reasons, " + N + " AS n " + W + " AND blob7 != '' AND blob3 IN ('block','challenge','reject','decoy','rate-limit') GROUP BY action,reasons ORDER BY n DESC LIMIT 400"),
  ]);
  return { byAction, series, hist, countries, networks, hosts, totals: totals[0] || {}, recent:decodeTelemetryRows(recent), ipProfiles, reasonRows };
}

/* ---------- WAF list sync ---------- */
function rangeToCidrs(start, end) {
  const out = [];
  while (start <= end) {
    let size = 32;
    while (size > 0) {
      const block = 2 ** (32 - (size - 1));
      if (start % block !== 0 || start + block - 1 > end) break;
      size--;
    }
    const n = start >>> 0;
    out.push(((n >>> 24) & 255) + "." + ((n >>> 16) & 255) + "." + ((n >>> 8) & 255) + "." + (n & 255) + (size === 32 ? "" : "/" + size));
    start += 2 ** (32 - size);
  }
  return out;
}
function listGuardKey(raw) {
  const s = String(raw || "").trim().toLowerCase(), [ip,bits] = s.split("/");
  if (!ip || s.split("/").length > 2) return "";
  if (!ip.includes(":")) {
    const n = ip4ToInt(ip), prefix = bits==null?32:Number(bits);
    if (n===null || !Number.isInteger(prefix) || prefix<0 || prefix>32) return "";
    return "4:" + (prefix===0?0:((n & (0xffffffff << (32-prefix)))>>>0)) + "/" + prefix;
  }
  const w = ipv6Words(ip), prefix = bits==null?128:Number(bits);
  return w && Number.isInteger(prefix) && prefix>=0 && prefix<=128 ? "6:"+v6Key(w,prefix)+"/"+prefix : "";
}
function listChangeGuard(old,newItems,approved=new Set()) {
  const before = new Set(old.map(x=>listGuardKey(x.ip)).filter(Boolean));
  const after = new Set(newItems.map(x=>listGuardKey(x.ip)).filter(Boolean));
  const additions = [...after].filter(x=>!before.has(x)), removals = [...before].filter(x=>!after.has(x));
  const wideAdds = additions.filter(k => !approved.has(k) && Number(k.split("/").at(-1)) < (k.startsWith("4:") ? 24 : 64)).length;
  const limit = Math.max(30, Math.min(200, Math.floor(before.size * .08)));
  return { additions:additions.length, removals:removals.length, wideAdds, limit, allowed: before.size>0 && after.size>0 && wideAdds===0 && additions.length+removals.length<=limit };
}
async function syncWafList(env) {
  if (!env.CF_OPS_TOKEN || !env.WAF_LIST_ID) return { skipped:"not configured" };
  const root = "https://api.cloudflare.com/client/v4/accounts/" + ACCOUNT_ID + "/rules/lists/";
  const endpoint = root + env.WAF_LIST_ID + "/items";
  const headers = { authorization:"Bearer "+env.CF_OPS_TOKEN, "content-type":"application/json" };
  async function api(url, init={}) {
    const r = await fetch(url,{...init,headers,signal:AbortSignal.timeout(5000)});
    const json = await r.json();
    if (!r.ok || json.success!==true) throw Error("Cloudflare list request failed ("+r.status+")");
    return json;
  }
  const publish = async result => { await env.INTEL.put("waf_sync",JSON.stringify(result));return result; };
  const prev = await kvJson(env,"waf_sync",{}), at = Date.now();
  const common = { at, items:prev.items??null, digest:prev.digest||"", learned:0, nets:0, offenders:0 };
  if (prev.state==="submitted" && prev.operationId) {
    try {
      const {result:op}=await api(root+"bulk_operations/"+encodeURIComponent(prev.operationId));
      if (op.status==="completed") return publish({...common,ok:true,state:"applied",items:prev.targetItems,digest:prev.targetDigest,verifiedAt:at});
      if (op.status==="failed") return publish({...common,ok:false,state:"failed",error:"Cloudflare rejected the submitted list."});
      return publish({...prev,at,ok:null});
    } catch { return publish({...prev,at,ok:null,detail:"Unable to verify pending operation; no replacement sent."}); }
  }
  try {
    const states = await kvJson(env,"status",{});
    if (!WAF_FEEDS.every(id=>states[id]?.ok===true && at-Number(states[id].fetchedAt)<75*60000)) {
      return publish({...common,ok:false,state:"held",error:"One or more WAF feeds are missing or stale; active list unchanged."});
    }
    const live=[]; let cursor="";
    for (let step=0;step<24;step++) {
      const pg=await api(endpoint+"?per_page=500"+(cursor?"&cursor="+encodeURIComponent(cursor):""));
      if (!Array.isArray(pg.result)) throw Error("Unexpected list page.");
      live.push(...pg.result);
      cursor=pg.result_info?.cursors?.after||"";
      if (!cursor) break;
    }
    if (cursor || !live.length) return publish({...common,ok:false,state:"held",error:"Could not verify the complete active list."});
    const items=[], seen=new Set(), feedCounts={};
    const add=(ip,comment)=>{const key=listGuardKey(ip);if(key && !seen.has(key) && items.length<WAF_LIST_MAX){seen.add(key);items.push({ip,comment});return 1;}return 0;};
    // Preserve directly maintained entries. Dashboard overrides now stay Worker-only with expiry.
    for (const x of live) if (x.ip && !/^feed: (spamhaus_drop|feodo|threatfox)$|^manual block override$/.test(x.comment||"")) add(x.ip,x.comment||"");
    for (const id of WAF_FEEDS) {
      const buf=await env.INTEL.get("feed:"+id,"arrayBuffer");
      if (!buf || buf.byteLength===0 || buf.byteLength%8) return publish({...common,ok:false,state:"held",error:"Invalid feed data; active list unchanged."});
      const arr=new Uint32Array(buf);let added=0;
      for(let k=0;k<arr.length && items.length<WAF_LIST_MAX;k+=2) for(const ip of rangeToCidrs(arr[k],arr[k+1])) added+=add(ip,"feed: "+id);
      feedCounts[id]=added;
    }
    // Staging: a feed address joins the live list only after two consecutive runs propose it, and leaves only after
    // two consecutive runs drop it, so one bad or tampered download cannot change the enforced list by itself.
    const feedOwned=x=>/^feed: (spamhaus_drop|feodo|threatfox)$/.test(x.comment||"");
    const L=new Map(live.filter(feedOwned).map(x=>[listGuardKey(x.ip),x]).filter(([k])=>k));
    const C=new Map(items.filter(x=>/^feed: /.test(x.comment)).map(x=>[listGuardKey(x.ip),x]));
    const prevProposal=await kvJson(env,"waf_sync:proposal",null);
    // Broad ranges the operator approved on the dashboard (see /api/waf/approve-wide) may be added like any other entry.
    const approved=new Set(Object.keys((await kvJson(env,WIDE_APPROVALS_KEY,{})).ranges||{}));
    const P=new Set(Array.isArray(prevProposal?.keys)?prevProposal.keys:[...L.keys()]);
    const target=items.filter(x=>!/^feed: /.test(x.comment)); let heldAdds=0, heldRemovals=0;
    for (const [k,x] of C) { if (L.has(k)||P.has(k)) target.push(x); else heldAdds++; }
    for (const [k,x] of L) if (!C.has(k)&&P.has(k)&&target.length<WAF_LIST_MAX) { target.push({ip:x.ip,comment:x.comment}); heldRemovals++; }
    await env.INTEL.put("waf_sync:proposal",JSON.stringify({at,keys:[...C.keys()]}));
    let d={...listChangeGuard(live,target,approved),heldAdds,heldRemovals};
    // Over budget but with no broad range: move towards the target by at most the budget per run instead of holding
    // forever while the feeds keep moving. Stale entries leave first so a full list has room for new ones.
    // A new broad range (wider than IPv4 /24 or IPv6 /64) is never added automatically; it waits for review while the
    // rest of the list keeps moving, so one broad entry cannot freeze every other change.
    if (!d.allowed && live.length && target.length) {
      const liveKeys=new Set(live.map(x=>listGuardKey(x.ip)).filter(Boolean)), targetKeys=new Set(target.map(x=>listGuardKey(x.ip)).filter(Boolean));
      const wideKey=k=>!approved.has(k)&&Number(k.split("/").at(-1))<(k.startsWith("4:")?24:64);
      const newAdds=target.filter(x=>{const k=listGuardKey(x.ip);return k&&!liveKeys.has(k);});
      const wideWaiting=newAdds.filter(x=>wideKey(listGuardKey(x.ip))), heldWide=wideWaiting.length;
      // Approved broad ranges go first, so an approval takes effect at the next list update rather than in a day.
      const pendingDrops=[...liveKeys].filter(k=>!targetKeys.has(k)), pendingAdds=newAdds.filter(x=>!wideKey(listGuardKey(x.ip))).sort((a,b)=>approved.has(listGuardKey(b.ip))-approved.has(listGuardKey(a.ip)));
      // Share the budget between both directions, giving any unused share to the other.
      let nDrop=Math.min(pendingDrops.length,Math.ceil(d.limit/2));
      const nAdd=Math.min(pendingAdds.length,d.limit-nDrop,Math.max(0,WAF_LIST_MAX-(live.length-nDrop)));
      nDrop=Math.min(pendingDrops.length,d.limit-nAdd);
      const dropKeys=new Set(pendingDrops.slice(0,nDrop)), adds=pendingAdds.slice(0,nAdd);
      const step=live.filter(x=>!dropKeys.has(listGuardKey(x.ip))).map(x=>({ip:x.ip,comment:x.comment||""})).concat(adds).slice(0,WAF_LIST_MAX);
      target.length=0; target.push(...step);
      d={...listChangeGuard(live,target,approved),heldAdds,heldRemovals,heldWide,wideRanges:wideWaiting.slice(0,WIDE_REVIEW_MAX).map(x=>({ip:String(x.ip),feed:String(x.comment||"").replace(/^feed: /,"").slice(0,40)})),budgeted:true};
    }
    const digest=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",new TextEncoder().encode(target.map(x=>listGuardKey(x.ip)).sort().join(","))))).map(x=>x.toString(16).padStart(2,"0")).join("").slice(0,16);
    const result={...common,items:live.length,feeds:feedCounts,delta:d};
    if (!d.additions && !d.removals) return publish({...result,ok:true,state:"verified-unchanged",digest,verifiedAt:at});
    if (!d.allowed) return publish({...result,ok:false,state:"held",error:"Proposed WAF change exceeds its budget or contains a new broad range."});
    // Keep the list as it stood before this change, so it can be put back exactly (see the runbook).
    await env.INTEL.put("waf_sync:rollback",JSON.stringify({at,items:live.map(x=>({ip:x.ip,comment:x.comment||""}))}));
    const {result:op}=await api(endpoint,{method:"PUT",body:JSON.stringify(target)});
    if (!op?.operation_id) return publish({...result,ok:false,state:"failed",error:"Cloudflare did not return a bulk operation ID."});
    return publish({...result,ok:null,state:"submitted",operationId:op.operation_id,targetDigest:digest,targetItems:target.length,rollbackAt:at});
  } catch { return publish({...common,ok:false,state:"failed",error:"List read or update failed; check Cloudflare operation history."}); }
}

/* ---------- Dashboard ---------- */
// Read-only investigation of already logged Worker incidents. No classification result
// participates in scoring, WAF sync, auto-blocking or the existing attack mode.
function classifyAttackEvent(row) {
  const raw = String(row.path || "");
  const match = /^([A-Z]+)\s+(\/\S*)/.exec(raw);
  const path = (match ? match[2] : raw.startsWith("/") ? raw : "").toLowerCase();
  const reasons = String(row.reasons || "").toLowerCase();
  if (DISCOVERY_PROBE_RE.test(path) && !/exploit-like path|tripwire|honeypot/.test(reasons)) return null;
  const direct = Number(row.suspicious) === 1 || /probe path|exploit-like path|tripwire|honeypot|trap host|decoy/.test(reasons) || row.action === "decoy";
  if (!direct || !path || String(row.fingerprint || "").startsWith("drill:")) return null;
  // Path and reason strings are observations, not evidence that the target runs the software.
  if (/^\/(?:\.env(?:\.|\/|$)|\.git(?:\/|$)|\.aws(?:\/|$)|\.ssh(?:\/|$)|.*(?:backup|credential|secret|db-dump))/i.test(path)) return { type:"secret-file probe", target:"secret or backup paths", evidence:"A request targeted a secret or backup path." };
  if (/^\/(?:wp-login\.php|xmlrpc\.php|login(?:\/|$)|signin(?:\/|$)|api\/(?:v\d+\/)?(?:login|auth)(?:\/|$))/.test(path)) return { type:"login probing", target:"login routes", evidence:"A request targeted a login route or local login decoy." };
  if (/^\/(?:wp-admin|wp-content|phpmyadmin|administrator|actuator|vendor\/phpunit|cgi-bin)(?:\/|$)/.test(path)) return { type:"software probing", target:"software-specific paths", evidence:"A request targeted a known software or administration path." };
  if (/\.\.|%2e%2e|\/etc\/passwd|\/proc\/self\//i.test(path)) return { type:"traversal attempt", target:"file paths", evidence:"The recorded path contains traversal or local-file markers." };
  if (/exploit-like path|request inspection: unsafe content/.test(reasons)) return { type:"possible exploit", target:"other routes", evidence:"The gateway recorded an exploit-like URL or inspection signal; the exact technique is unknown." };
  if (/tripwire|trap host|honeypot/.test(reasons)) return { type:"trap interaction", target:"decoy routes", evidence:"The request interacted with a configured trap or decoy." };
  if (/suspicious method/.test(reasons)) return { type:"unusual method", target:"other routes", evidence:"The gateway recorded an unusual HTTP method." };
  return { type:"path scanning", target:"other routes", evidence:"The gateway recorded a suspicious path or request." };
}

function incidentId(key, first) {
  let hash = 2166136261;
  for (const char of key) hash = Math.imul(hash ^ char.charCodeAt(0), 16777619);
  return "inc-" + first.toString(36) + "-" + (hash >>> 0).toString(36);
}

// Fixed labels derived from paths. Only these labels, never attacker supplied URLs,
// are sent to Workers AI for incident explanation.
function attackTargetHint(raw) {
  const path = String(raw || "").replace(/^[A-Z]+\s+/, "").split("?", 1)[0].toLowerCase();
  if (/^\/(?:\.env(?:\b|[.~_-])|\.aws\/|\.ssh\/)/.test(path)) return "environment or credential file names";
  if (/^\/\.git(?:\/|$)/.test(path)) return "repository metadata paths";
  if (/^\/(?:wp-|wordpress(?:\/|$))/.test(path)) return "WordPress-style paths";
  if (/^\/(?:phpmyadmin|administrator|admin)(?:\/|$)/.test(path)) return "administration paths";
  if (/^\/(?:cgi-bin|vendor\/phpunit|actuator)(?:\/|$)/.test(path)) return "software or server component paths";
  if (/(?:\.bak|\.old|\.save|\.zip|\.sql|~)$/.test(path)) return "backup or archive file names";
  if (/\.php(?:\/|$)/.test(path)) return "PHP-style endpoints";
  if (/^\/\./.test(path)) return "hidden file names";
  return "other routes";
}

function summarizeAttackIncidents(rows, { now = Date.now(), capped = false } = {}) {
  const byTarget = new Map(), all = [];
  const sorted = [...rows].sort((a,b) => Number(a.ts) - Number(b.ts));
  for (const row of sorted) {
    const ts = Number(row.ts);
    if (!Number.isFinite(ts) || ts < now - 86400e3 || ts > now + 60000) continue;
    const category = classifyAttackEvent(row);
    if (!category) continue;
    const host = String(row.host || "").toLowerCase().slice(0, 120);
    if (!/^[a-z0-9.-]{3,120}$/.test(host)) continue;
    const key = host + "|" + category.type + "|" + category.target;
    let current = byTarget.get(key);
    // A quiet interval starts a new episode, rather than merging unrelated days.
    if (!current || ts - current.last > 30 * 60000) {
      current = { id:incidentId(key, ts), host, type:category.type, target:category.target,
        evidence:category.evidence, first:ts, last:ts, requests:0, blocked:0, challenged:0,
        other:0, originContacted:0, originNotContacted:0, originUnknown:0,
        originStatuses:{}, sources:new Set(), fingerprints:new Set(), samplePaths:new Set(), paths:new Set(), targetHints:new Map() };
      byTarget.set(key,current); all.push(current);
    }
    current.last = ts; current.requests++;
    if (row.action === "block") current.blocked++;
    else if (row.action === "challenge") current.challenged++;
    else current.other++;
    if (row.origin_contacted === 1 || row.origin_contacted === "1") {
      current.originContacted++;
      const status = Number(row.status);
      if (Number.isInteger(status) && status >= 100 && status <= 599) current.originStatuses[status] = (current.originStatuses[status] || 0) + 1;
    } else if (row.origin_contacted === 0 || row.origin_contacted === "0") current.originNotContacted++;
    else current.originUnknown++;
    if (row.ip && current.sources.size < 3001) current.sources.add(String(row.ip));
    if (row.fingerprint && current.fingerprints.size < 3001) current.fingerprints.add(String(row.fingerprint));
    if (current.paths.size < 3001) current.paths.add(String(row.path || "").replace(/^[A-Z]+\s+/, "").split("?",1)[0].slice(0,160));
    const hint = attackTargetHint(row.path);
    current.targetHints.set(hint, (current.targetHints.get(hint) || 0) + 1);
    if (current.samplePaths.size < 4) current.samplePaths.add(String(row.path || "").split("?",1)[0].slice(0,160));
  }
  const bySource = new Map();
  for (const incident of all) for (const ip of incident.sources) {
    if (!bySource.has(ip)) bySource.set(ip, []);
    bySource.get(ip).push(incident);
  }
  const related = (incident) => {
    const techniques = new Set();
    for (const ip of incident.sources) for (const other of bySource.get(ip) || []) {
      if (other.id !== incident.id && other.host === incident.host && other.type !== incident.type &&
          other.first <= incident.last + 30 * 60000 && other.last >= incident.first - 30 * 60000) techniques.add(other.type);
    }
    return [...techniques].sort().slice(0, 4);
  };
  return { available:true, kind:"worker-incident-observations-v1", window:"24h", capped, truncatedGroups:Math.max(0,all.length-40),
    note:"Worker-recorded suspicious requests only. Cloudflare edge events and sampled ordinary traffic are excluded. A request reaching the origin does not prove an exploit succeeded.",
    incidents:all.sort((a,b) => b.last - a.last).slice(0,40).map(({sources,fingerprints,samplePaths,paths,targetHints,...r}) => ({ ...r, distinctIps:sources.size, distinctPaths:paths.size, durationMs:Math.max(0,r.last-r.first),
      relatedTechniques:related({ ...r, sources }),
      fingerprints:fingerprints.size, samplePaths:[...samplePaths], targetHints:[...targetHints].sort((a,b) => b[1]-a[1]).slice(0,4).map(([name,count]) => ({name,count})), partial:capped, priority:r.originContacted>0?"review origin":r.requests>=5&&sources.size>=2?"multi-IP probes":"observed",
      suggestion:r.originContacted>0?"Check the matching origin logs and route; the status does not prove exploitation.":sources.size>1?"Compare these IPs across your sites and watch for repeat attempts."+(r.originNotContacted===r.requests&&r.blocked+r.challenged===r.requests?" Current rules stopped the recorded requests before origin.":""):"Watch for repeats from this IP and check origin logs if a later request reaches the site." })) };
}

async function readAttackIncidents(env) {
  if (!env.DB) return { available:false, reason:"Incident database unavailable." };
  const result = await env.DB.prepare(`SELECT ts,ip,host,path,action,status,reasons,origin_contacted,suspicious,fingerprint
    FROM events WHERE ts > ? AND ${MONITOR_D1} AND (suspicious=1 OR reasons LIKE '%probe%' OR reasons LIKE '%exploit%' OR reasons LIKE '%tripwire%' OR reasons LIKE '%honeypot%' OR action='decoy')
    AND COALESCE(fingerprint,'') NOT LIKE 'drill:%' ORDER BY ts DESC LIMIT 3001`).bind(Date.now()-86400e3).all();
  const rows = result.results || [];
  return summarizeAttackIncidents(rows.slice(0,3000), { capped:rows.length>3000 });
}

async function explainAttackIncident(env, incident) {
  const facts = { type:incident.type, target:incident.target, host:incident.host, first:incident.first,
    last:incident.last, requests:incident.requests, distinctIps:incident.distinctIps,
    distinctPaths:incident.distinctPaths, durationMs:incident.durationMs,
    blocked:incident.blocked, challenged:incident.challenged, originContacted:incident.originContacted,
    originUnknown:incident.originUnknown, originStatuses:incident.originStatuses,
    evidence:incident.evidence, targetHints:incident.targetHints, relatedTechniques:incident.relatedTechniques, partial:incident.partial === true };
  const fallback = `${incident.requests} ${incident.type} request(s) against ${incident.host}. ${incident.blocked} blocked, ${incident.challenged} challenged; ${incident.originContacted} reached the origin. The observed requests do not establish intent or a successful exploit.`;
  if (!env.AI) return { text:fallback, source:"recorded signals" };
  try {
    // Only fixed categories and bounded numerical facts go to the model. Never pass
    // attacker-controlled paths, query strings, headers or request bodies as instructions.
    const response = await meteredAI(env, "dashboard", { messages:[
      {role:"system",content:"Write one short plain-English sentence about the observed URL target categories and the breadth or timing of this pattern. Say what they are consistent with, not what the actor intended. Name at most two of the most frequent specific targetHints; skip 'other routes'. Example style: 'Requests for PHP-style and backup URLs across many different paths in minutes look consistent with automated scanning.' Do not say 'as URL names', quote the labels, refer to JSON fields, list all counts, or discuss origin, HTTP responses, next steps or vulnerabilities. URL names do not prove software is installed; overlapping IPs do not prove one actor. Do not claim intent, a vulnerability, attribution, or complete coverage."},
      {role:"user",content:JSON.stringify(facts)}], max_tokens:150, temperature:0.1 });
    const text = String(response?.response || "").trim().slice(0,1000);
    if (text && !/\b(?:no(?:ne)?|without|never|did not)\b.{0,40}\b(?:HTTP\s+response|response)\b/i.test(text)) return { text, source:"Workers AI" };
  } catch {}
  return { text:fallback, source:"recorded signals" };
}

/* ---------- Persistent threat memory ---------- */
// Observe-only. Remembers campaigns after the 7-day event log is gone. Nothing here feeds
// scoring, WAF sync, auto-blocking or attack mode.
const TM_BATCH = 1000;
const TM_DAY = 86400e3;
const TM_EPISODE_GAP = 30 * 60000;
const TM_HALF_LIFE = 7 * TM_DAY;
const TM_CAMPAIGN_TTL = 90 * TM_DAY;
const TM_MAX_CAMPAIGNS = 2000;
const TM_MAX_NEW_PER_RUN = 500;
// How long each kind of evidence can still link new traffic. Addresses get reassigned, so they age out first.
const TM_TTL = { ip:7 * TM_DAY, net:7 * TM_DAY, device:30 * TM_DAY, fp:30 * TM_DAY, path:90 * TM_DAY };

// One actor per source IP in this batch.
function tmActors(rows) {
  const actors = new Map();
  for (const row of [...rows].sort((a,b) => Number(a.ts) - Number(b.ts))) {
    const category = classifyAttackEvent(row);
    const ts = Number(row.ts), ip = String(row.ip || "").slice(0, 64), host = String(row.host || "").toLowerCase().slice(0, 120);
    if (!category || !Number.isFinite(ts) || !ip || !/^[a-z0-9.-]{3,120}$/.test(host)) continue;
    let actor = actors.get(ip);
    if (!actor) { actor = { first:ts, last:ts, times:[], indicators:new Map(), stages:new Map() }; actors.set(ip, actor); }
    actor.last = ts; actor.times.push(ts);
    const see = (kind, value) => {
      if (!value) return;
      // The public app keeps identifying evidence only as long as its raw events (7 days).
      const ttl = PRO_HOSTS.has(host) && kind !== "path" ? Math.min(TM_TTL[kind], 7 * TM_DAY) : TM_TTL[kind];
      const key = kind + "\n" + value, old = actor.indicators.get(key);
      if (old) { old.last = ts; old.hits++; old.expires = Math.max(old.expires, ts + ttl); return; }
      if (actor.indicators.size < 60) actor.indicators.set(key, { kind, value, first:ts, last:ts, hits:1, expires:ts + ttl });
    };
    see("ip", ip);
    see("net", netKey(ip));
    see("fp", String(row.ja4 || "").slice(0, 100));
    see("device", String(row.fingerprint || "").slice(0, 64));
    const path = String(row.path || "").replace(/^[A-Z]+\s+/, "").split("?", 1)[0].toLowerCase().slice(0, 160);
    if (path.length > 1) see("path", path);
    const key = host + "\n" + category.type;
    const stage = actor.stages.get(key) || { host, type:category.type, first:ts, last:ts, requests:0, blocked:0, challenged:0, origin:0 };
    stage.last = ts; stage.requests++;
    if (row.action === "block") stage.blocked++;
    if (row.action === "challenge") stage.challenged++;
    if (Number(row.origin_contacted) === 1) stage.origin++;
    actor.stages.set(key, stage);
  }
  return [...actors.values()];
}

// A shared address or device is enough. A shared client fingerprint or network is not:
// popular libraries and hosting ranges are used by unrelated people, so each needs corroboration.
function tmMatch(actor, index) {
  const shared = new Map();
  for (const [key, ind] of actor.indicators) for (const [id, expires] of index.get(key) || []) {
    if (expires <= actor.first) continue;
    const seen = shared.get(id) || { ip:0, net:0, fp:0, device:0, path:0 };
    seen[ind.kind]++; shared.set(id, seen);
  }
  let best = null, bestScore = 0;
  for (const [id, s] of shared) {
    const linked = s.ip || s.device || (s.fp && s.path >= 2) || (s.net && (s.fp || s.path));
    if (!linked) continue;
    const score = s.device * 100 + s.ip * 80 + s.fp * 20 + s.net * 10 + Math.min(s.path, 9);
    if (score > bestScore || (score === bestScore && id < best)) { best = id; bestScore = score; }
  }
  return best;
}

// known: indicator rows { campaign_id, kind, value, expires_at }. Returns the campaign id chosen for each actor.
function correlateThreatActors(actors, known, newId = () => "cmp-" + crypto.randomUUID()) {
  const index = new Map();
  const remember = (key, id, expires) => {
    if (!index.has(key)) index.set(key, new Map());
    index.get(key).set(id, Math.max(index.get(key).get(id) || 0, expires));
  };
  for (const row of known) remember(row.kind + "\n" + row.value, row.campaign_id, Number(row.expires_at));
  const assigned = [];
  let created = 0, dropped = 0;
  for (const actor of actors) {
    let id = tmMatch(actor, index);
    if (!id) {
      if (created >= TM_MAX_NEW_PER_RUN) { dropped++; continue; }
      id = newId(); created++;
    }
    for (const [key, ind] of actor.indicators) remember(key, id, ind.expires);
    assigned.push({ id, actor });
  }
  return { assigned, created, dropped };
}

// Confidence that this is a real, current campaign. Computed on read so it decays without writes.
function campaignConfidence(c, now = Date.now()) {
  const base = Math.min(95, 20 + Math.min(25, 5 * Math.max(0, c.sources - 1)) + Math.min(20, 10 * Math.max(0, c.episodes - 1)) +
    Math.min(15, 5 * Math.max(0, c.techniques - 1)) + Math.min(15, Math.floor(Math.log2(Math.max(1, c.requests))) * 3));
  return Math.round(base * Math.pow(0.5, Math.max(0, now - c.last_seen) / TM_HALF_LIFE));
}

async function updateThreatMemory(env, now = Date.now()) {
  if (!env.DB) return { processed:0 };
  const state = await env.DB.prepare("SELECT (SELECT value FROM tm_state WHERE key='cursor') AS cursor, (SELECT MAX(rowid) FROM events) AS newest").first();
  let cursor = Number(state?.cursor) || 0;
  // Row ids restart if the event log was emptied.
  if (cursor > (Number(state?.newest) || 0)) cursor = 0;
  const rows = (await env.DB.prepare(`SELECT rowid AS seq,ts,ip,host,path,action,reasons,origin_contacted,suspicious,fingerprint,ja4
    FROM events WHERE rowid > ? ORDER BY rowid LIMIT ?`).bind(cursor, TM_BATCH).all()).results || [];
  const actors = tmActors(rows);
  const writes = [];
  let result = { created:0, dropped:0 };
  if (actors.length) {
    const wanted = new Map();
    for (const a of actors) for (const [key, i] of a.indicators) wanted.set(key, [i.kind, i.value]);
    const known = (await env.DB.prepare(`SELECT i.campaign_id,i.kind,i.value,i.expires_at FROM json_each(?) j
      JOIN tm_indicators i ON i.kind=json_extract(j.value,'$[0]') AND i.value=json_extract(j.value,'$[1]')
      WHERE i.expires_at > ? ORDER BY i.last_seen DESC LIMIT 20000`)
      .bind(JSON.stringify([...wanted.values()]), Math.min(...actors.map(a => a.first))).all()).results || [];
    result = correlateThreatActors(actors, known);
    const ids = [...new Set(result.assigned.map(x => x.id))];
    const previous = new Map(((await env.DB.prepare("SELECT id,last_seen,episodes FROM tm_campaigns WHERE id IN (SELECT value FROM json_each(?))")
      .bind(JSON.stringify(ids)).all()).results || []).map(r => [r.id, r]));
    const campaigns = new Map(), indicators = new Map(), stages = new Map();
    for (const { id, actor } of result.assigned) {
      const c = campaigns.get(id) || { id, times:[] };
      for (const t of actor.times) c.times.push(t);
      campaigns.set(id, c);
      for (const [key, i] of actor.indicators) {
        const k = id + "\n" + key, o = indicators.get(k);
        if (!o) indicators.set(k, { id, ...i });
        else { o.first = Math.min(o.first, i.first); o.last = Math.max(o.last, i.last); o.hits += i.hits; o.expires = Math.max(o.expires, i.expires); }
      }
      for (const [key, s] of actor.stages) {
        const k = id + "\n" + key, o = stages.get(k);
        if (!o) stages.set(k, { id, ...s });
        else { o.first = Math.min(o.first, s.first); o.last = Math.max(o.last, s.last); for (const f of ["requests","blocked","challenged","origin"]) o[f] += s[f]; }
      }
    }
    // A new episode starts after 30 quiet minutes.
    const campaignRows = [...campaigns.values()].map(({ id, times }) => {
      times.sort((a,b) => a - b);
      let last = previous.has(id) ? Number(previous.get(id).last_seen) : null, episodes = Number(previous.get(id)?.episodes) || 0;
      for (const t of times) { if (last === null || t - last > TM_EPISODE_GAP) episodes++; last = Math.max(last ?? t, t); }
      return { id, first:times[0], last, episodes, requests:times.length };
    });
    writes.push(
      env.DB.prepare(`INSERT INTO tm_campaigns (id,first_seen,last_seen,episodes,requests)
        SELECT value->>'id',value->>'first',value->>'last',value->>'episodes',value->>'requests' FROM json_each(?) WHERE true
        ON CONFLICT(id) DO UPDATE SET first_seen=MIN(first_seen,excluded.first_seen),last_seen=MAX(last_seen,excluded.last_seen),episodes=excluded.episodes,requests=requests+excluded.requests`)
        .bind(JSON.stringify(campaignRows)),
      env.DB.prepare(`INSERT INTO tm_indicators (campaign_id,kind,value,first_seen,last_seen,hits,expires_at)
        SELECT value->>'id',value->>'kind',value->>'value',value->>'first',value->>'last',value->>'hits',value->>'expires' FROM json_each(?) WHERE true
        ON CONFLICT(campaign_id,kind,value) DO UPDATE SET last_seen=MAX(last_seen,excluded.last_seen),hits=hits+excluded.hits,expires_at=MAX(expires_at,excluded.expires_at)`)
        .bind(JSON.stringify([...indicators.values()])),
      env.DB.prepare(`INSERT INTO tm_stages (campaign_id,host,type,first_seen,last_seen,requests,blocked,challenged,origin_contacted)
        SELECT value->>'id',value->>'host',value->>'type',value->>'first',value->>'last',value->>'requests',value->>'blocked',value->>'challenged',value->>'origin' FROM json_each(?) WHERE true
        ON CONFLICT(campaign_id,host,type) DO UPDATE SET last_seen=MAX(last_seen,excluded.last_seen),requests=requests+excluded.requests,blocked=blocked+excluded.blocked,challenged=challenged+excluded.challenged,origin_contacted=origin_contacted+excluded.origin_contacted`)
        .bind(JSON.stringify([...stages.values()])));
  }
  if (rows.length) writes.push(env.DB.prepare("INSERT INTO tm_state (key,value) VALUES ('cursor',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").bind(Number(rows[rows.length - 1].seq)));
  writes.push(
    env.DB.prepare("DELETE FROM tm_indicators WHERE expires_at <= ?").bind(now),
    env.DB.prepare("DELETE FROM tm_campaigns WHERE last_seen < ? OR id NOT IN (SELECT id FROM tm_campaigns ORDER BY last_seen + (CASE WHEN episodes > 1 THEN ? ELSE 0 END) DESC LIMIT ?)").bind(now - TM_CAMPAIGN_TTL, 30 * TM_DAY, TM_MAX_CAMPAIGNS),
    env.DB.prepare("DELETE FROM tm_indicators WHERE campaign_id NOT IN (SELECT id FROM tm_campaigns)"),
    env.DB.prepare("DELETE FROM tm_stages WHERE campaign_id NOT IN (SELECT id FROM tm_campaigns)"));
  // One transaction: evidence and cursor move together, so a failed run is simply retried.
  await env.DB.batch(writes);
  if (result.dropped) console.warn("threat memory: new-campaign limit reached, sources skipped", result.dropped);
  return { processed:rows.length, created:result.created, dropped:result.dropped, backlog:rows.length === TM_BATCH };
}

async function readThreatMemory(env, now = Date.now()) {
  if (!env.DB) return { available:false, reason:"Threat memory database unavailable." };
  const campaigns = (await env.DB.prepare(`SELECT c.id,c.first_seen,c.last_seen,c.episodes,c.requests,
      (SELECT COUNT(*) FROM tm_indicators i WHERE i.campaign_id=c.id AND i.kind='ip') AS sources,
      (SELECT COUNT(DISTINCT type) FROM tm_stages s WHERE s.campaign_id=c.id) AS techniques
    FROM tm_campaigns c ORDER BY c.last_seen DESC LIMIT 40`).all()).results || [];
  const ids = JSON.stringify(campaigns.map(c => c.id));
  const [stages, indicators] = (await env.DB.batch([
    env.DB.prepare("SELECT * FROM tm_stages WHERE campaign_id IN (SELECT value FROM json_each(?)) ORDER BY first_seen").bind(ids),
    env.DB.prepare(`SELECT campaign_id,kind,value,hits FROM (SELECT campaign_id,kind,value,hits,
        ROW_NUMBER() OVER (PARTITION BY campaign_id,kind ORDER BY hits DESC,last_seen DESC) AS n
      FROM tm_indicators WHERE campaign_id IN (SELECT value FROM json_each(?)) AND kind <> 'device' AND expires_at > ?) WHERE n <= 10`).bind(ids, now),
  ])).map(r => r.results || []);
  return { available:true, kind:"threat-memory-v1",
    note:"Correlation of Worker-recorded suspicious requests. Shared evidence does not prove a single actor. Source counts include only addresses still retained.",
    campaigns:campaigns.map(c => ({ ...c, recurring:c.episodes > 1, confidence:campaignConfidence(c, now),
      hosts:[...new Set(stages.filter(s => s.campaign_id === c.id).map(s => s.host))],
      progression:stages.filter(s => s.campaign_id === c.id).map(({ campaign_id, ...s }) => s),
      evidence:indicators.filter(i => i.campaign_id === c.id).map(({ campaign_id, ...i }) => i) })) };
}

/* ---------- Adaptive intelligence ---------- */
// Everything here runs on the schedule, outside the request path, except matchAdaptivePolicy.
// Existing rules never depend on it. Enforcement is off until the operator turns it on.
const IT_HOUR = 3600e3, IT_DAY = 86400e3;
// Adaptive enforcement is deliberately conservative. AI may veto a candidate, but never bypasses
// replay/shadow testing or operator activation. This is a protective system: no retaliation,
// attribution, surveillance expansion, or action beyond the narrow temporary rule being reviewed.
const IT_DEFAULTS = Object.freeze({ adaptiveMode:"off", autoActivate:false, aiEnabled:true, alerts:false, killSwitch:false, technologies:[] });
const IT_SETTINGS_KEY = "intel:settings", IT_POLICY_KEY = "intel:policies";
const itParse = (text, fallback) => { try { return JSON.parse(text) ?? fallback; } catch { return fallback; } };
const itAll = async (env, sql, ...args) => (await env.DB.prepare(sql).bind(...args).all()).results || [];
const itClamp = (n) => Math.max(0, Math.min(100, Math.round(n)));

function normalizeSettings(input) {
  const s = { ...IT_DEFAULTS, ...(input && typeof input === "object" ? input : {}) };
  return {
    adaptiveMode:["off","shadow","enforce"].includes(s.adaptiveMode) ? s.adaptiveMode : "off",
    // No setting can make an adaptive rule self-activate.
    autoActivate:false, aiEnabled:s.aiEnabled !== false, alerts:s.alerts === true, killSwitch:s.killSwitch === true,
    technologies:(Array.isArray(s.technologies) ? s.technologies : []).map(t => String(t).trim().toLowerCase()).filter(t => /^[a-z0-9 ._-]{3,40}$/.test(t)).slice(0, 20),
  };
}
async function readSettings(env) { return normalizeSettings(await env.INTEL.get(IT_SETTINGS_KEY, "json").catch(() => null)); }

/* Phase 2: statistics only, no model calls. */
function robustZ(value, samples) {
  const median = (list) => { const s = [...list].sort((a,b) => a - b), m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
  const mid = median(samples), mad = median(samples.map(x => Math.abs(x - mid)));
  return 0.6745 * (value - mid) / (mad || Math.max(1, Math.sqrt(mid)));
}
// Anomalous hours are left out of later baselines so an attack cannot teach the gateway that it is normal.
function scoreHour(row, history) {
  const clean = history.filter(h => !h.anomalous);
  const learning = clean.length < 48;
  const z = learning ? 0 : Math.max(...["requests","suspicious","sources","paths","origin_4xx","origin_5xx"].map(k => robustZ(row[k], clean.map(h => h[k]))));
  const behavior_score = itClamp(z * 12);
  const exploit_score = row.exploit ? itClamp(30 + 10 * Math.log2(1 + row.exploit) + 40 * Math.min(1, row.exploit / Math.max(1, row.requests))) : 0;
  return { behavior_score, exploit_score, anomalous:!learning && z >= 5 && row.requests >= 20 ? 1 : 0 };
}
async function rollupHours(env, now) {
  const end = Math.floor(now / IT_HOUR);
  const last = Number((await itAll(env, "SELECT value FROM it_state WHERE key='hour'"))[0]?.value) || end - 168;
  const from = Math.max(last, end - 168), to = Math.min(end, from + 48);
  if (to <= from) return 0;
  const rows = await itAll(env, `SELECT host, CAST(ts/3600000 AS INTEGER) AS hour, SUM(weight) AS requests,
      SUM(CASE WHEN suspicious=1 THEN weight ELSE 0 END) AS suspicious,
      SUM(CASE WHEN action IN ('block','challenge','rate-limit','reject') THEN weight ELSE 0 END) AS mitigated,
      COUNT(DISTINCT ip) AS sources, COUNT(DISTINCT path) AS paths,
      SUM(CASE WHEN reasons LIKE '%exploit%' OR reasons LIKE '%unsafe content%' THEN weight ELSE 0 END) AS exploit,
      SUM(CASE WHEN origin_contacted=1 AND status BETWEEN 200 AND 399 THEN weight ELSE 0 END) AS origin_ok,
      SUM(CASE WHEN origin_contacted=1 AND status BETWEEN 400 AND 499 THEN weight ELSE 0 END) AS origin_4xx,
      SUM(CASE WHEN origin_contacted=1 AND status >= 500 THEN weight ELSE 0 END) AS origin_5xx
    FROM events WHERE ts >= ? AND ts < ? AND host <> '' AND COALESCE(fingerprint,'') NOT LIKE 'drill:%' AND ${MONITOR_D1} GROUP BY host, hour`, from * IT_HOUR, to * IT_HOUR);
  const history = await itAll(env, "SELECT * FROM it_hourly WHERE hour >= ? AND hour < ? ORDER BY hour", from - 336, from);
  const hosts = [...new Set([...history, ...rows].map(r => r.host))].slice(0, 40);
  const byKey = new Map(rows.map(r => [r.host + "|" + r.hour, r])), byHost = new Map(hosts.map(h => [h, history.filter(r => r.host === h)])), out = [];
  const zero = { requests:0, suspicious:0, mitigated:0, sources:0, paths:0, exploit:0, origin_ok:0, origin_4xx:0, origin_5xx:0 };
  for (let hour = from; hour < to; hour++) for (const host of hosts) {
    const seen = byKey.get(host + "|" + hour), past = byHost.get(host);
    if (!seen && !past.length) continue; // Not observed yet: unknown, not zero.
    const row = { ...zero, ...seen, host, hour };
    Object.assign(row, scoreHour(row, past.filter(r => r.hour >= hour - 336)));
    past.push(row); out.push(row);
  }
  const columns = ["host","hour",...Object.keys(zero),"behavior_score","exploit_score","anomalous"];
  await env.DB.batch([
    env.DB.prepare(`INSERT OR REPLACE INTO it_hourly (${columns}) SELECT ${columns.map(c => "value->>'" + c + "'")} FROM json_each(?)`).bind(JSON.stringify(out)),
    env.DB.prepare("INSERT OR REPLACE INTO it_state (key,value) VALUES ('hour',?)").bind(String(to)),
    env.DB.prepare("DELETE FROM it_hourly WHERE hour < ?").bind(end - 720),
  ]);
  return out.length;
}

// Distributed, low-and-slow, origin-reaching and escalating patterns in the last 24 hours of suspicious events.
function detectPatterns(rows) {
  const paths = new Map(), sources = new Map(), found = [];
  const pathOf = (r) => String(r.path || "").replace(/^[A-Z]+\s+/, "").split("?", 1)[0].slice(0, 160);
  for (const r of [...rows].sort((a,b) => a.ts - b.ts)) {
    const category = classifyAttackEvent(r); if (!category) continue;
    const pk = r.host + "|" + pathOf(r), p = paths.get(pk) || { host:r.host, path:pathOf(r), ips:new Set(), n:0, first:r.ts, last:r.ts };
    p.ips.add(r.ip); p.n++; p.last = r.ts; paths.set(pk, p);
    const sk = r.host + "|" + r.ip, s = sources.get(sk) || { host:r.host, ip:r.ip, hours:new Map(), types:[], times:[], n:0, ok:0, first:r.ts, last:r.ts };
    const hour = Math.floor(r.ts / IT_HOUR); s.hours.set(hour, (s.hours.get(hour) || 0) + 1); s.n++; s.last = r.ts;
    if (s.types[s.types.length - 1] !== category.type && s.types.length < 8) { s.types.push(category.type); s.times.push(r.ts); }
    sources.set(sk, s);
    if (Number(r.origin_contacted) === 1 && Number(r.status) >= 200 && Number(r.status) < 300) found.push({ kind:"origin-success", host:r.host, key:pathOf(r), first:r.ts, last:r.ts, detail:{ path:pathOf(r), status:Number(r.status), note:"A suspicious request received a success status. Check the origin; this does not prove an exploit." } });
  }
  for (const p of paths.values()) if (p.ips.size >= 5 && p.n / p.ips.size <= 3) found.push({ kind:"distributed", host:p.host, key:p.path, first:p.first, last:p.last, detail:{ path:p.path, sources:p.ips.size, requests:p.n } });
  for (const s of sources.values()) {
    if (s.hours.size >= 4 && Math.max(...s.hours.values()) <= 3) found.push({ kind:"low-and-slow", host:s.host, key:s.ip, first:s.first, last:s.last, detail:{ ip:s.ip, activeHours:s.hours.size, requests:s.n } });
    const recon = s.types.findIndex(t => t === "path scanning" || t === "software probing");
    const attack = s.types.findIndex((t,i) => i > recon && (t === "possible exploit" || t === "traversal attempt" || t === "login probing"));
    if (recon >= 0 && attack > recon && s.times[attack] - s.times[recon] <= IT_HOUR) found.push({ kind:"escalating-sequence", host:s.host, key:s.ip, first:s.first, last:s.last, detail:{ ip:s.ip, sequence:s.types } });
  }
  const unique = new Map();
  for (const f of found) unique.set(f.kind + "|" + f.host + "|" + f.key, f);
  return [...unique.entries()].slice(0, 100).map(([id, { key, ...f }]) => ({ id:id.slice(0, 250), ...f, detail:JSON.stringify(f.detail) }));
}

/* Phase 6: what the sites actually expose. Request bodies are not logged, so schemas are not learned. */
const endpointPath = (path) => String(path).split("?", 1)[0].split("/").map(part => /^\d+$|^[0-9a-f]{8,}(-[0-9a-f]{4,})*$/i.test(part) ? ":id" : part).join("/").slice(0, 160);
async function updatePatternsAndEndpoints(env, now) {
  const rows = await itAll(env, `SELECT ts,ip,host,path,action,status,reasons,origin_contacted,suspicious,fingerprint FROM events
    WHERE ts > ? AND (suspicious=1 OR action='decoy' OR reasons LIKE '%probe%' OR reasons LIKE '%exploit%') AND ${MONITOR_D1} ORDER BY ts DESC LIMIT 3000`, now - IT_DAY);
  const findings = detectPatterns(rows);
  const cursor = Number((await itAll(env, "SELECT value FROM it_state WHERE key='endpoint_ts'"))[0]?.value) || 0;
  const good = await itAll(env, `SELECT ts,host,path,weight FROM events WHERE ts > ? AND origin_contacted=1 AND COALESCE(suspicious,0)=0 AND status BETWEEN 200 AND 399 ORDER BY ts LIMIT 2000`, cursor);
  const endpoints = new Map();
  for (const r of good) {
    const m = /^([A-Z]{3,10})\s+(\/\S*)/.exec(String(r.path || "")); if (!m) continue;
    const path = endpointPath(m[2]), key = r.host + "|" + path + "|" + m[1], e = endpoints.get(key) || { host:r.host, path, method:m[1], first:r.ts, last:r.ts, hits:0 };
    e.last = r.ts; e.hits += Number(r.weight) || 1; endpoints.set(key, e);
  }
  // Methods never seen on a well-established endpoint.
  const known = await itAll(env, "SELECT host,path,method,hits FROM it_endpoints");
  for (const r of rows) {
    const m = /^([A-Z]{3,10})\s+(\/\S*)/.exec(String(r.path || "")); if (!m || ["GET","HEAD","OPTIONS"].includes(m[1])) continue;
    const same = known.filter(e => e.host === r.host && e.path === endpointPath(m[2]));
    if (same.reduce((n,e) => n + e.hits, 0) >= 50 && !same.some(e => e.method === m[1])) findings.push({ id:"unexpected-method|" + r.host + "|" + m[1] + " " + endpointPath(m[2]), kind:"unexpected-method", host:r.host, first:r.ts, last:r.ts, detail:JSON.stringify({ method:m[1], path:endpointPath(m[2]) }) });
  }
  const writes = [
    env.DB.prepare(`INSERT INTO it_findings (id,kind,host,first_seen,last_seen,detail) SELECT value->>'id',value->>'kind',value->>'host',value->>'first',value->>'last',value->>'detail' FROM json_each(?) WHERE true
      ON CONFLICT(id) DO UPDATE SET last_seen=MAX(last_seen,excluded.last_seen),detail=excluded.detail`).bind(JSON.stringify([...new Map(findings.map(f => [f.id, f])).values()])),
    env.DB.prepare("DELETE FROM it_findings WHERE last_seen < ?").bind(now - 7 * IT_DAY),
    env.DB.prepare(`INSERT INTO it_endpoints (host,path,method,first_seen,last_seen,hits) SELECT value->>'host',value->>'path',value->>'method',value->>'first',value->>'last',value->>'hits' FROM json_each(?) WHERE true
      ON CONFLICT(host,path,method) DO UPDATE SET last_seen=excluded.last_seen,hits=hits+excluded.hits`).bind(JSON.stringify([...endpoints.values()].slice(0, 500))),
    env.DB.prepare("DELETE FROM it_endpoints WHERE last_seen < ?").bind(now - 30 * IT_DAY),
  ];
  if (good.length) writes.push(env.DB.prepare("INSERT OR REPLACE INTO it_state (key,value) VALUES ('endpoint_ts',?)").bind(String(good[good.length - 1].ts)));
  await env.DB.batch(writes);
}

const IT_TECH_PATHS = [["wordpress", /\/(wp-|xmlrpc\.php)/], ["phpmyadmin", /phpmyadmin/], ["spring", /\/actuator/], ["phpunit", /phpunit/], ["apache", /\/cgi-bin/], ["git", /\/\.git/]];
function relevantTechnologies(paths, technologies) {
  return IT_TECH_PATHS.filter(([name, re]) => technologies.some(t => t.includes(name)) && paths.some(p => re.test(p))).map(([name]) => name);
}
// CISA KEV and FIRST EPSS, once a day, only for technologies the operator says are in use.
async function updateVulnerabilities(env, settings, now) {
  if (!settings.technologies.length) return;
  const last = (await itAll(env, "SELECT value FROM it_state WHERE key='kev'"))[0]?.value;
  const signature = new Date(now).toISOString().slice(0, 10) + "|" + settings.technologies.join(",");
  if (last === signature) return;
  const feed = await fetch("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", { signal:AbortSignal.timeout(15000) });
  if (!feed.ok) throw new Error("KEV " + feed.status);
  const word = (t, text) => (" " + text.toLowerCase().replace(/[^a-z0-9]+/g, " ") + " ").includes(" " + t + " ");
  const matches = [];
  for (const v of (await feed.json()).vulnerabilities || []) {
    const tech = settings.technologies.find(t => word(t, v.vendorProject + " " + v.product));
    if (tech && /^CVE-\d{4}-\d{4,}$/.test(v.cveID)) matches.push({ cve:v.cveID, tech, name:String(v.vulnerabilityName || "").slice(0, 160), added:String(v.dateAdded || "").slice(0, 10), ransomware:v.knownRansomwareCampaignUse === "Known" ? 1 : 0, epss:null });
  }
  const top = matches.sort((a,b) => b.added.localeCompare(a.added)).slice(0, 100);
  if (top.length) {
    const r = await fetch("https://api.first.org/data/v1/epss?cve=" + top.map(v => v.cve).join(","), { signal:AbortSignal.timeout(15000) }).catch(() => null);
    const scores = r?.ok ? new Map(((await r.json()).data || []).map(x => [x.cve, Number(x.epss)])) : new Map();
    for (const v of top) v.epss = scores.get(v.cve) ?? null;
  }
  await env.DB.batch([
    env.DB.prepare("DELETE FROM it_vulns"),
    env.DB.prepare("INSERT INTO it_vulns (cve,tech,name,added,ransomware,epss) SELECT value->>'cve',value->>'tech',value->>'name',value->>'added',value->>'ransomware',value->>'epss' FROM json_each(?)").bind(JSON.stringify(top)),
    env.DB.prepare("INSERT OR REPLACE INTO it_state (key,value) VALUES ('kev',?)").bind(signature),
  ]);
}

/* Phase 3: providers, budgets, redaction. Allocation of a 10,000 neuron day. Costs are deliberate over-estimates. */
const NEURON_BUDGET = Object.freeze({ critical:5000, emerging:2000, dashboard:1000, reserve:2000 });
const NEURON_COST = 100;
// Hard stop below the 10,000 included neurons: past that, Workers Paid bills instead of refusing.
const NEURON_DAILY_CAP = 9000;
const WORKERS_AI_MODEL = "@cf/meta/llama-3.3-70b-instruct-fp8-fast";
// Used for the older explanation calls so all Workers AI use is counted against one budget.
async function meteredAI(env, category, args) {
  // No budget counter means no AI call: every caller has a plain fallback.
  if (!env.RATE) throw new Error("AI budget unavailable");
  const gate = env.RATE.get(env.RATE.idFromName("inference-budget"));
  if (!await gate.reserveInference(category, NEURON_COST)) throw new Error("AI budget reached");
  // Bounded input and output keep one call inside the NEURON_COST estimate.
  return env.AI.run(WORKERS_AI_MODEL, { ...args, max_tokens:Math.min(args.max_tokens || 180, 200),
    messages:args.messages.map((m) => ({ ...m, content:String(m.content).slice(0, 4000) })) });
}
function redactForInference(text) {
  return String(text)
    .replace(/[\w.+-]+@[\w-]+\.[\w.-]+/g, "[email]")
    .replace(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g, "[ip]")
    .replace(/\b(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}\b/gi, "[ip]")
    .replace(/\b(?:bearer|token|key|secret|password)\b\s*[:=]\s*\S+/gi, "[secret]")
    .replace(/\b[A-Za-z0-9_-]{32,}\b/g, "[token]")
    .slice(0, 4000);
}
// Providers whose keys are stored on the AI Gateway (alias "default"), tried in order with a daily call limit each.
const AI_GATEWAY_ID = "default";
const STORED_PROVIDERS = Object.freeze([
  { name:"openrouter", label:"OpenRouter", endpoint:"v1/chat/completions", model:"openrouter/free", limit:800 },
  { name:"groq", label:"Groq", endpoint:"chat/completions", model:"openai/gpt-oss-120b", limit:200, extra:{ reasoning_effort:"low" } },
  { name:"google-ai-studio", label:"Google", endpoint:"v1beta/openai/chat/completions", model:"gemini-3.6-flash", limit:20 },
]);
async function askStoredProvider(env, p, messages) {
  let timer;
  const call = (async () => {
    // The binding authenticates to the gateway, which adds the stored key. No key passes through this Worker.
    const r = await env.AI.gateway(AI_GATEWAY_ID).run({ provider:p.name, endpoint:p.endpoint,
      headers:{ "content-type":"application/json" }, query:{ model:p.model, messages, max_tokens:600, temperature:0.1, ...p.extra } });
    return r.ok ? String((await r.json()).choices?.[0]?.message?.content || "").trim().slice(0, 800) : "";
  })();
  try { return await Promise.race([call, new Promise((_, no) => { timer = setTimeout(() => no(new Error("timeout")), 8000); })]); }
  finally { clearTimeout(timer); }
}
// Stored-key providers first, Workers AI as backup, recorded facts if none answers.
// The analyst explains; the gateway counts. Exact numbers are appended from current data, so the model is told not
// to write any, and answers that invent numbers, intent or installed software are discarded for the next provider.
const ANALYST_PROMPT = "You are the security analyst for one person's small set of websites. In at most 2 short sentences of everyday " +
  "English, say what this activity looks like and whether it put anything real at risk. In the JSON facts, decoyOnly means it only " +
  "reached decoy pages that run no software, contained means nothing reached a real app, and techniques describe what the " +
  "requests looked for. Write no numbers or digits: exact counts are shown separately. Say what the requests looked for, never " +
  "that the sites run that software. Do not claim intent, goals, who is behind it, a vulnerability, or a break-in.";
function acceptableSummary(text) {
  const t = String(text || "");
  // Whole, plain sentences only: a cut-off answer, a list, a quoted instruction or the model talking about the task is refused.
  if (t.length < 30 || t.length > 400 || /\d/.test(t) || /[\n*#"?`]/.test(t) || !/[.!]$/.test(t) || (t.match(/[.!](?:\s|$)/g) || []).length > 3) return false;
  if (/\b(?:digits?|numbers?|json|decoyonly|the facts|sentences?)\b/i.test(t)) return false;
  return !/\b(?:goal|intend|intent|aim(?:ed|s)? to|tried to (?:steal|gain|break)|attacker group|hackers? from|vulnerab|compromis|breach|break-?in|succeeded|wordpress (?:sites?|install)|running wordpress)/i.test(t);
}
async function investigateWithAI(env, category, facts, fallback, accept = () => true) {
  const gate = env.RATE?.get(env.RATE.idFromName("inference-budget"));
  if (!gate) return { text:fallback, source:"recorded signals" };
  const messages = [
    { role:"system", content:ANALYST_PROMPT },
    { role:"user", content:redactForInference(JSON.stringify(facts)) }];
  for (const p of env.AI?.gateway ? STORED_PROVIDERS : []) {
    if (!await gate.reserveProvider(p.name, p.limit).catch(() => false)) continue;
    const text = await askStoredProvider(env, p, messages).catch(() => "");
    await gate.recordProvider(p.name, !!text).catch(() => {});
    if (text && accept(text)) return { text, source:p.label };
  }
  if (env.AI && await gate.reserveInference(category, NEURON_COST).catch(() => false)) {
    try {
      const text = String((await env.AI.run(WORKERS_AI_MODEL, { messages, max_tokens:150, temperature:0.1 }))?.response || "").trim().slice(0, 800);
      await gate.recordProvider("workers-ai", !!text).catch(() => {});
      if (text && accept(text)) return { text, source:"Workers AI" };
    } catch { await gate.recordProvider("workers-ai", false).catch(() => {}); }
  }
  return { text:fallback, source:"recorded signals" };
}

/* Diagnostics: one small request per configured key. Reports status and any rate-limit headers, never a key. */
function safeDetail(text) {
  return redactForInference(String(text || "")).replace(/\b(?:sk|gsk|hf|AIza)[-_]?[\w*.-]{6,}/g, "[key]").replace(/\s+/g, " ").slice(0, 160);
}
function limitHeaders(headers) {
  return [...headers].filter(([k]) => /ratelimit|rate-limit|retry-after/i.test(k)).slice(0, 12)
    .map(([k, v]) => k.replace(/^x-/, "") + ": " + String(v).slice(0, 40));
}
async function checkResponse(response, judge) {
  const text = await response.text();
  const bad = judge ? judge(itParse(text, null), response) : response.ok ? "" : text;
  return { ok:!bad, detail:bad ? safeDetail("HTTP " + response.status + " " + bad) : "HTTP " + response.status, limits:limitHeaders(response.headers) };
}
async function testKeys(env) {
  const gate = env.RATE?.get(env.RATE.idFromName("inference-budget"));
  const get = (url, init) => fetch(url, { ...init, signal:AbortSignal.timeout(8000) });
  const ping = [{ role:"user", content:"Reply with OK" }];
  const stored = (name, endpoint, query) => async () => {
    let timer;
    const call = env.AI.gateway(AI_GATEWAY_ID).run({ provider:name, endpoint, headers:{ "content-type":"application/json" }, query });
    try { return await checkResponse(await Promise.race([call, new Promise((_, no) => { timer = setTimeout(() => no(new Error("timed out")), 8000); })])); }
    finally { clearTimeout(timer); }
  };
  const turnstile = (secret) => async () => {
    const body = new FormData(); body.append("secret", secret); body.append("response", "diagnostic");
    // A good secret rejects only the made-up response.
    return checkResponse(await get("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method:"POST", body }),
      (j) => !j ? "no answer" : (j["error-codes"] || []).some((c) => /secret/.test(c)) ? "secret rejected" : "");
  };
  const checks = [
    ...STORED_PROVIDERS.map((p) => ({ name:p.label, provider:p.name, limit:p.limit, set:!!env.AI?.gateway,
      run:stored(p.name, p.endpoint, { model:p.model, messages:ping, max_tokens:200, ...p.extra }) })),
    { name:"Hugging Face", set:!!env.AI?.gateway, run:stored("huggingface", "distilbert/distilbert-base-uncased-finetuned-sst-2-english", { inputs:"OK" }) },
    { name:"Jev (TypeSafe)", set:!!env.AI?.run, run:async () => { const r = await env.AI.run("typesafe/jev", { state:"A visitor requested /.env and /wp-login.php 40 times in a minute.", questions:{ attack:{ type:"noul", instructions:"Is this an attack?", criteria:{ true:"Probing", false:"Normal" } } } }, { gateway:{ id:AI_GATEWAY_ID } }); const v = Number((r?.answers || r?.result?.answers)?.attack?.noul); return Number.isFinite(v) ? { ok:true, detail:"answered (attack " + Math.round(v * 100) + "%)", limits:["billed per token on the stored key"] } : { ok:false, detail:"no answer", limits:[] }; } },
    { name:"Workers AI", set:!!env.AI, run:async () => { await meteredAI(env, "dashboard", { messages:ping, max_tokens:5 }); return { ok:true, detail:"answered", limits:["9,000 neurons a day (gateway cap)"] }; } },
    { name:"AbuseIPDB", set:!!env.ABUSEIPDB_KEY, run:async () => checkResponse(await get("https://api.abuseipdb.com/api/v2/check?ipAddress=8.8.8.8", { headers:{ Key:env.ABUSEIPDB_KEY, Accept:"application/json" } })) },
    { name:"ThreatFox", set:!!env.THREATFOX_AUTH_KEY, run:async () => checkResponse(await get("https://threatfox-api.abuse.ch/api/v1/", { method:"POST", headers:{ "content-type":"application/json", "Auth-Key":env.THREATFOX_AUTH_KEY }, body:JSON.stringify({ query:"search_ioc", search_term:"8.8.8.8" }) }),
      (j, r) => r.ok && /^(ok|no_result)$/.test(j?.query_status) ? "" : j?.query_status || "rejected") },
    { name:"Cloudflare read token", set:!!env.CF_API_TOKEN, run:async () => checkResponse(await get("https://api.cloudflare.com/client/v4/graphql", { method:"POST", headers:{ authorization:"Bearer " + env.CF_API_TOKEN, "content-type":"application/json" }, body:JSON.stringify({ query:"query($zone:String!){viewer{zones(filter:{zoneTag:$zone}){zoneTag}}}", variables:{ zone:CF_ZONE_IDS[0] } }) }),
      (j, r) => r.ok && !j?.errors?.length && j?.data?.viewer?.zones?.length ? "" : j?.errors?.[0]?.message || "no zone access") },
    { name:"Cloudflare list token", set:!!(env.CF_OPS_TOKEN && env.WAF_LIST_ID), run:async () => checkResponse(await get("https://api.cloudflare.com/client/v4/accounts/" + ACCOUNT_ID + "/rules/lists/" + env.WAF_LIST_ID, { headers:{ authorization:"Bearer " + env.CF_OPS_TOKEN } }),
      (j, r) => r.ok && j?.success ? "" : j?.errors?.[0]?.message || "rejected") },
    { name:"Turnstile (challenge)", set:!!env.TURNSTILE_SECRET, run:turnstile(env.TURNSTILE_SECRET) },
    { name:"Turnstile (invisible)", set:!!env.TURNSTILE_INVISIBLE_SECRET, run:turnstile(env.TURNSTILE_INVISIBLE_SECRET) },
  ];
  const results = await Promise.all(checks.map(async (c) => {
    if (!c.set) return { name:c.name, ok:null, detail:"not set up", limits:[] };
    if (c.provider && !await gate?.reserveProvider(c.provider, c.limit).catch(() => false)) return { name:c.name, ok:null, detail:"skipped: today's call cap is used up", limits:[] };
    const result = await c.run().catch((error) => ({ ok:false, detail:safeDetail(error?.message || "failed"), limits:[] }));
    if (c.provider) await gate.recordProvider(c.provider, result.ok).catch(() => {});
    return { name:c.name, ...result };
  }));
  results.push({ name:"Bark (encrypted push)", ok:null, detail:"not tested: a test would send a real push", limits:[] });
  return { at:Date.now(), results };
}
const KEY_TEST_PANEL = "<script>(" + function keyTest() {
  const home = document.querySelector(".tg .wrap > details") || document.body;
  const box = document.createElement("section"); box.id = "gwKeys"; box.style.cssText = "margin:12px 0;padding:12px;border:1px solid currentColor;border-radius:8px";
  const make = (parent, tag, text) => { const n = document.createElement(tag); if (text != null) n.textContent = text; parent.append(n); return n; };
  make(box, "strong", "Key check");
  make(box, "p", "Sends one small request with each key. Limits appear when the service reports them.");
  const button = make(box, "button", "Test all keys"); button.type = "button"; button.className = "btn";
  const status = make(box, "p"); status.setAttribute("role", "status");
  const list = make(box, "div"); list.style.cssText = "display:grid;gap:8px;overflow-wrap:anywhere";
  button.onclick = async () => {
    button.disabled = true; status.textContent = "Testing…"; list.textContent = "";
    try {
      const r = await fetch("/api/key-test", { method:"POST", credentials:"same-origin" }), d = await r.json();
      if (!r.ok) throw new Error(d.error || "HTTP " + r.status);
      status.textContent = "Tested " + new Date(d.at).toLocaleTimeString() + ".";
      for (const row of d.results) {
        const item = make(list, "div");
        make(item, "strong", row.name + ": " + (row.ok === true ? "working" : row.ok === false ? "failing" : "skipped"));
        make(item, "div", row.detail);
        if (row.ok !== null) make(item, "div", row.limits.length ? row.limits.join(" · ") : "No limits reported.");
      }
    } catch (error) { status.textContent = "Test failed: " + error.message; }
    button.disabled = false;
  };
  home.append(box);
} + ")();</" + "script>";

// Second opinion from TypeSafe Jev (a classifier, key stored on the AI Gateway). Practice only: it labels and checks the
// written summary, and never changes a decision. Costs about $0.04 per million input tokens.
async function jevCheck(env, facts, summary) {
  const gate = env.RATE?.get(env.RATE.idFromName("inference-budget"));
  if (!env.AI?.run || !gate || !await gate.reserveProvider("jev", 300).catch(() => false)) return null;
  let out = null, timer;
  try {
    const call = env.AI.run("typesafe/jev", {
      state:{ facts:redactForInference(JSON.stringify(facts)), summary:String(summary).slice(0, 800) },
      questions:{
        attack:{ type:"noul", instructions:"Do the facts describe an attack on a website, such as probing for secrets, exploits, login guessing or scanning for weak software?",
          criteria:{ true:"Repeated probing, exploit attempts or scanning for vulnerable software", false:"Ordinary visitors, search engines or a normal integration" } },
        faithful:{ type:"noul", instructions:"Does the summary say only what the facts support? It must not claim intent, who is behind it, a vulnerability, or a successful break-in unless the facts show it.",
          criteria:{ true:"Every claim in the summary matches the facts", false:"The summary adds or exaggerates something" } } } },
      { gateway:{ id:AI_GATEWAY_ID } });
    const r = await Promise.race([call, new Promise((_, no) => { timer = setTimeout(() => no(new Error("timeout")), 8000); })]);
    const a = r?.answers || r?.result?.answers, p = (q) => { const v = Number(a?.[q]?.noul); return Number.isFinite(v) ? Math.round(Math.max(0, Math.min(1, v)) * 100) / 100 : null; };
    if (p("attack") !== null && p("faithful") !== null) out = { attack:p("attack"), faithful:p("faithful") };
  } catch {} finally { clearTimeout(timer); }
  await gate.recordProvider("jev", !!out).catch(() => {});
  return out;
}

/* Phase 4: investigate campaigns, not single addresses. */
function assessCampaign(c, stages, relevant = [], now = Date.now(), decoyHosts = new Set()) {
  const types = [...new Set(stages.map(s => s.type))], hosts = [...new Set(stages.map(s => s.host))];
  const sum = (k) => stages.reduce((n,s) => n + s[k], 0);
  const exploit = types.some(t => t === "possible exploit" || t === "traversal attempt");
  const objective = types.includes("secret-file probe") ? "credential or secret theft" : types.includes("login probing") ? "account access" : exploit || types.includes("software probing") ? "finding exploitable software" : "reconnaissance";
  const origin = sum("origin_contacted"), active = now - c.last_seen < IT_DAY;
  // Probes that only reached decoy pages, or that were all stopped before any real app, are noise to watch, not an
  // emergency: they stay below the alert line (70) so a blocked scanner never texts the operator.
  const decoyOnly = hosts.length > 0 && hosts.every((h) => decoyHosts.has(String(h).toLowerCase())), contained = origin === 0;
  const raw = itClamp((active ? 10 : 0) + 8 * types.length + 6 * (hosts.length - 1) + Math.min(20, 5 * (c.episodes - 1)) +
    Math.min(20, 3 * Math.log2(1 + c.requests)) + Math.min(10, 2 * (c.sources - 1)) + (exploit ? 10 : 0) + (origin ? 25 : 0) + (relevant.length && !decoyOnly ? 20 : 0));
  const risk = contained ? Math.min(raw, decoyOnly ? 45 : 65) : raw;
  return { objective, risk, confidence:campaignConfidence({ ...c, techniques:types.length }, now),
    facts:{ techniques:types, hosts:hosts.length, requests:c.requests, sources:c.sources, episodes:c.episodes, blocked:sum("blocked"), challenged:sum("challenged"), originContacted:origin, relevantTechnologies:relevant, contained, decoyOnly },
    // Changes only when something meaningful changes, so quiet repeats are not reinvestigated.
    signature:[types.sort().join(","), hosts.length, Math.floor(Math.log2(1 + c.requests)), Math.floor(Math.log2(1 + c.sources)), origin > 0, relevant.join(","), decoyOnly].join("|") };
}
async function huntThreats(env, settings, now) {
  const campaigns = await itAll(env, `SELECT c.*, (SELECT COUNT(*) FROM tm_indicators i WHERE i.campaign_id=c.id AND i.kind='ip') AS sources
    FROM tm_campaigns c WHERE c.last_seen > ? AND c.requests >= 5 ORDER BY c.requests DESC, c.last_seen DESC LIMIT 50`, now - IT_DAY);
  if (!campaigns.length) return [];
  const ids = JSON.stringify(campaigns.map(c => c.id));
  const [stages, paths, previous] = await Promise.all([
    itAll(env, "SELECT * FROM tm_stages WHERE campaign_id IN (SELECT value FROM json_each(?))", ids),
    itAll(env, "SELECT campaign_id,value FROM tm_indicators WHERE kind='path' AND campaign_id IN (SELECT value FROM json_each(?))", ids),
    itAll(env, "SELECT campaign_id,signature,summary,source,alerted,facts FROM it_investigations WHERE campaign_id IN (SELECT value FROM json_each(?))", ids)]);
  const decoyHosts = await trapHosts(env).catch(() => new Set());
  const before = new Map(previous.map(p => [p.campaign_id, p])), out = [];
  const [model] = await itAll(env, "SELECT version,weights FROM it_models WHERE status='active' LIMIT 1"), weights = model ? itParse(model.weights, null) : null;
  let calls = 0;
  const assessed = campaigns.map(c => ({ c, a:assessCampaign(c, stages.filter(s => s.campaign_id === c.id), relevantTechnologies(paths.filter(p => p.campaign_id === c.id).map(p => p.value), settings.technologies), now, decoyHosts) }))
    .sort((x,y) => y.a.risk - x.a.risk);
  for (const { c, a } of assessed) {
    // Advisory only: shown to the operator, never used to enforce.
    if (weights) a.facts.model = { version:model.version, malicious:Math.round(100 * predict(weights, campaignFeatures(c, stages.filter(s => s.campaign_id === c.id)))) };
    const old = before.get(c.id), changed = !old || old.signature !== a.signature;
    const many = (n, one, other) => n + " " + (n === 1 ? one : other);
    const fallback = `${many(c.requests, "suspicious request", "suspicious requests")} from ${many(c.sources, "address", "addresses")} on ${many(a.facts.hosts, "site", "sites")}. ${a.facts.originContacted ? many(a.facts.originContacted, "request", "requests") + " got through to your site." : a.facts.decoyOnly ? "It only reached decoy pages." : "None got through to your site."}`;
    // The analyst sentence is kept between runs; the counts after it are rebuilt every run so they never go stale.
    const oldFacts = old ? itParse(old.facts, {}) : {};
    let analyst = old && !changed && oldFacts.aiText && acceptableSummary(oldFacts.aiText) ? { text:oldFacts.aiText, source:oldFacts.aiSource || old.source } : null;
    const wantsAI = changed && settings.aiEnabled && a.risk >= 40, deferred = wantsAI && calls >= 5;
    if (wantsAI && !deferred) {
      calls++;
      const facts = { objective:a.objective, ...a.facts, model:undefined };
      const answer = await investigateWithAI(env, a.risk >= 70 ? "critical" : "emerging", facts, "", acceptableSummary);
      analyst = answer.text ? answer : null;
      const jev = analyst ? await jevCheck(env, facts, analyst.text) : null;
      if (jev) {
        // A summary the checker thinks is not supported by the facts is dropped; the recorded facts remain.
        if (jev.faithful < 0.5) { jev.replaced = true; analyst = null; }
        jev.disagree = (a.risk >= 70 && jev.attack < 0.3) || (a.risk < 40 && jev.attack > 0.7);
        a.facts.jev = jev;
      }
    } else if (deferred && old) analyst = oldFacts.aiText && acceptableSummary(oldFacts.aiText) ? { text:oldFacts.aiText, source:oldFacts.aiSource || old.source } : null;
    if (analyst) { a.facts.aiText = analyst.text; a.facts.aiSource = analyst.source; }
    const summary = analyst ? { text:analyst.text + " " + fallback, source:analyst.source } : { text:fallback, source:"recorded signals" };
    let alerted = Number(old?.alerted) || 0;
    if (settings.alerts && a.risk >= 70 && now - alerted > IT_DAY && env.RATE) {
      const gate = env.RATE.get(env.RATE.idFromName("alerts:global"));
      if (await gate.reserveIncident("campaign-intelligence", now).catch(() => false)) {
        if (await sendBark(env, "Gateway campaign, risk " + a.risk + "/100: " + fallback).then(() => true, () => false)) alerted = now;
      }
    }
    out.push({ id:c.id, signature:deferred ? "" : a.signature, updated:now, objective:a.objective, risk:a.risk, confidence:a.confidence, summary:summary.text, source:summary.source, facts:JSON.stringify(a.facts), alerted });
  }
  await env.DB.batch([
    env.DB.prepare(`INSERT OR REPLACE INTO it_investigations (campaign_id,signature,updated,objective,risk,confidence,summary,source,facts,alerted)
      SELECT value->>'id',value->>'signature',value->>'updated',value->>'objective',value->>'risk',value->>'confidence',value->>'summary',value->>'source',value->>'facts',value->>'alerted' FROM json_each(?)`).bind(JSON.stringify(out)),
    env.DB.prepare("DELETE FROM it_investigations WHERE campaign_id NOT IN (SELECT id FROM tm_campaigns)"),
  ]);
  return out;
}

/* Phase 5: temporary, narrow, validated, reversible. Policies can only tighten a decision. */
const IT_TTL = Object.freeze({ "rate-limit":IT_HOUR, block:6 * IT_HOUR });
const IT_RATE_LIMIT = 10;
function matchAdaptivePolicy(policies, { ip, host, path }, now = Date.now()) {
  return (policies || []).find(p => p.host === host && p.expires > now && (p.kind === "ip" ? p.value === ip : p.kind === "path" && p.value === path.toLowerCase())) || null;
}
const policyPathAllowed = (path) => path.length > 3 && path !== "/" && !path.startsWith("/__gw") && !path.startsWith("/.well-known/") && !/^\/(robots\.txt|favicon\.ico|sitemap\.xml|index\.html)$/.test(path);
// Legitimate evidence: solved challenges, passes, or clean requests the origin answered normally.
async function replayPolicy(env, p, since) {
  const target = p.kind === "ip" ? "ip = ?" : "LOWER(SUBSTR(path, INSTR(path,' ')+1)) = ?";
  const [row] = await itAll(env, `WITH hit AS (SELECT ip,weight,action FROM events WHERE ts > ? AND host = ? AND ${target})
    SELECT (SELECT COALESCE(SUM(weight),0) FROM hit) AS matched,
      (SELECT COALESCE(SUM(weight),0) FROM hit WHERE action NOT IN ('block','reject','decoy','rate-limit')) AS leaked,
      (SELECT COUNT(*) FROM events e WHERE e.ts > ? AND e.ip IN (SELECT ip FROM hit) AND (e.action IN ('verified','pass') OR (COALESCE(e.suspicious,0)=0 AND e.origin_contacted=1 AND e.status < 400))) AS legit`,
    since, p.host, p.value, since);
  return { matched:Number(row?.matched) || 0, legit:Number(row?.legit) || 0, leaked:Number(row?.leaked) || 0 };
}
// JEV AI is a required independent safety check for every proposed live rule. The input is
// deliberately aggregate and redacted: it can reject unsafe ideas, not invent new targets.
async function reviewPolicyWithJevAI(env, policy, replay, investigation) {
  const gate = env.RATE?.get(env.RATE.idFromName("inference-budget"));
  if (!env.AI?.run || !gate || !await gate.reserveProvider("jev-rule-review", 150).catch(() => false))
    return { approved:false, status:"unavailable", detail:"JEV AI review unavailable; rule was not approved" };
  let timer, completed = false;
  try {
    const facts = redactForInference(JSON.stringify({
      host:policy.host, targetType:policy.kind, action:policy.action, historicalMatches:replay.matched,
      legitimateMatches:replay.legit, campaignRisk:Number(investigation?.risk) || 0,
      campaignConfidence:Number(investigation?.confidence) || 0, techniques:itParse(investigation?.facts, {}).techniques || []
    }));
    const call = env.AI.run("typesafe/jev", {
      state:{ facts },
      questions:{
        malicious:{ type:"noul", instructions:"Does this aggregate evidence support treating this narrow web-security rule as malicious activity rather than normal visitors?", criteria:{ true:"Repeated security probes with no normal-visitor evidence", false:"Normal, ambiguous, or insufficient evidence" } },
        safe:{ type:"noul", instructions:"Is this exact temporary rule narrow, proportionate, and safe to use only after replay and shadow testing? Reject broad, retaliatory, privacy-invasive, or uncertain rules.", criteria:{ true:"Narrow temporary protection with no legitimate matches", false:"Broad, harmful, privacy-invasive, or uncertain action" } }
      }
    }, { gateway:{ id:AI_GATEWAY_ID } });
    const result = await Promise.race([call, new Promise((_, reject) => { timer=setTimeout(() => reject(new Error("timeout")), 8000); })]);
    const answers=result?.answers || result?.result?.answers;
    const value=(name) => { const n=Number(answers?.[name]?.noul); return Number.isFinite(n) ? Math.max(0, Math.min(1,n)) : null; };
    const malicious=value("malicious"), safe=value("safe");
    if (malicious === null || safe === null) return { approved:false, status:"unavailable", detail:"JEV AI returned an incomplete review; rule was not approved" };
    const approved=malicious >= .80 && safe >= .90 && replay.legit === 0 && replay.matched >= 5;
    completed = true;
    return { approved, status:approved ? "approved" : "rejected", detail:"JEV AI: malicious " + Math.round(malicious*100) + "%, safe " + Math.round(safe*100) + "%" };
  } catch {
    return { approved:false, status:"unavailable", detail:"JEV AI review failed; rule was not approved" };
  } finally {
    clearTimeout(timer);
    await gate.recordProvider("jev-rule-review", completed).catch(() => {});
  }
}
async function proposePolicies(env, investigations, now) {
  const candidates = investigations.filter(i => i.risk >= 50 && i.confidence >= 40).slice(0, 5);
  const decoyHosts = await trapHosts(env).catch(() => new Set());
  let replays = 0; // Each replay scans the event log, so one run does a bounded amount.
  for (const inv of candidates) {
    const evidence = await itAll(env, "SELECT kind,value,hits FROM tm_indicators WHERE campaign_id=? AND kind IN ('ip','path') AND expires_at > ? ORDER BY hits DESC LIMIT 20", inv.id, now);
    const hosts = (await itAll(env, "SELECT DISTINCT host FROM tm_stages WHERE campaign_id=?", inv.id)).map(r => r.host).slice(0, 4);
    const exploit = /possible exploit|traversal attempt/.test(inv.facts);
    for (const host of hosts) for (const e of evidence.slice(0, 8)) {
      // Decoy hosts serve nothing real, so a rule there protects nothing.
      if (e.hits < 5 || replays >= 20 || decoyHosts.has(String(host).toLowerCase())) continue;
      if (e.kind === "ip") {
        if (!isPublicLookupIp(e.value) || await env.INTEL.get("owner:" + e.value) || (await getOverride(env, e.value))?.action === "allow") continue;
      } else if (!policyPathAllowed(e.value) || (await itAll(env, "SELECT 1 FROM it_endpoints WHERE host=? AND LOWER(path)=? LIMIT 1", host, e.value)).length) continue;
      const id = "pol-" + await sha256Short(host + "|" + e.kind + "|" + e.value);
      if ((await itAll(env, "SELECT 1 FROM it_policies WHERE id=? AND (state IN ('shadow','active') OR changed > ?)", id, now - IT_DAY)).length) continue;
      // Blocking needs stronger evidence than slowing down.
      const action = exploit && inv.confidence >= 60 && e.hits >= 10 ? "block" : "rate-limit";
      replays++;
      const result = await replayPolicy(env, { host, kind:e.kind, value:e.value }, now - 7 * IT_DAY);
      if (!result.matched) continue;
      // Every matching request was already stopped: a rule would add nothing and the review would be wasted.
      if (!result.leaked && !result.legit) {
        await env.DB.prepare("INSERT OR REPLACE INTO it_policies (id,campaign_id,host,kind,value,action,state,created,changed,checked,expires,matched,legit,shadow_hits,reason,ai_review,ai_reviewed_at,ai_review_detail) VALUES (?,?,?,?,?,?,'rejected',?,?,?,0,?,0,0,'already stopped by the gateway','not-needed',0,'Every matching request was already blocked')")
          .bind(id, inv.id, host, e.kind, e.value, action, now, now, now, result.matched).run();
        continue;
      }
      const replayPassed = result.legit === 0 && result.matched >= 5;
      const review = replayPassed ? await reviewPolicyWithJevAI(env, { host, kind:e.kind, value:e.value, action }, result, inv) : { approved:false, status:"not-needed", detail:"Replay did not qualify for review" };
      const passed = replayPassed && review.approved;
      await env.DB.prepare("INSERT OR REPLACE INTO it_policies (id,campaign_id,host,kind,value,action,state,created,changed,checked,expires,matched,legit,shadow_hits,reason,ai_review,ai_reviewed_at,ai_review_detail) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,0,?,?,?,?)")
        .bind(id, inv.id, host, e.kind, e.value, action, passed ? "shadow" : "rejected", now, now, now, passed ? now + IT_DAY : 0, result.matched, result.legit,
          passed ? "replay and JEV AI review passed" : result.legit ? "replay matched sources with legitimate traffic" : !replayPassed ? "too little history" : "JEV AI did not approve rule", review.status, replayPassed ? now : 0, review.detail).run();
    }
  }
}
async function setPolicyState(env, id, state, reason, expires, now = Date.now()) {
  await env.DB.prepare("UPDATE it_policies SET state=?, reason=?, expires=?, changed=? WHERE id=?").bind(state, reason, expires, now, id).run();
}
// The request path reads only this list. Empty unless enforcement is on.
async function publishPolicies(env, settings, now = Date.now()) {
  const live = settings.adaptiveMode === "enforce" && !settings.killSwitch
    ? await itAll(env, "SELECT id,host,kind,value,action,expires FROM it_policies WHERE state='active' AND expires > ? ORDER BY changed DESC LIMIT 50", now) : [];
  const next = JSON.stringify(live), current = await env.INTEL.get(IT_POLICY_KEY);
  if (next !== (current ?? "[]")) await env.INTEL.put(IT_POLICY_KEY, next);
  adaptiveCache = { at:0, v:[] };
  return live;
}
async function managePolicies(env, settings, now) {
  await env.DB.prepare("UPDATE it_policies SET state='expired', changed=?, reason='time limit reached' WHERE state IN ('shadow','active') AND expires <= ?").bind(now, now).run();
  for (const p of await itAll(env, "SELECT * FROM it_policies WHERE state IN ('shadow','active') LIMIT 60")) {
    const fresh = await replayPolicy(env, p, p.checked);
    const history = await replayPolicy(env, p, now - IT_DAY);
    if (history.legit) { await setPolicyState(env, p.id, p.state === "active" ? "rolled_back" : "rejected", "legitimate traffic matched", 0, now); continue; }
    await env.DB.prepare("UPDATE it_policies SET shadow_hits=shadow_hits+?, checked=? WHERE id=?").bind(fresh.matched, now, p.id).run();
    // Rules never auto-activate. JEV AI is a required reviewer, not an autonomous enforcer.
  }
  await env.DB.prepare("DELETE FROM it_policies WHERE state NOT IN ('shadow','active') AND changed < ?").bind(now - 30 * IT_DAY).run();
  await publishPolicies(env, settings, now);
}
let adaptiveCache = { at:0, v:[] };
async function activePolicies(env) {
  const now = Date.now();
  if (now - adaptiveCache.at < 30000) return adaptiveCache.v;
  const v = await env.INTEL.get(IT_POLICY_KEY, "json").catch(() => null);
  adaptiveCache = { at:now, v:Array.isArray(v) ? v : [] };
  return adaptiveCache.v;
}

/* Phase 7: a small logistic model trained only on operator-reviewed labels. Advisory; never enforces. */
const IT_MIN_LABELS = 20;
function campaignFeatures(c, stages) {
  const sum = (k) => stages.reduce((n,s) => n + (s[k] || 0), 0), requests = Math.max(1, c.requests);
  const exploit = stages.filter(s => s.type === "possible exploit" || s.type === "traversal attempt").reduce((n,s) => n + s.requests, 0);
  return [Math.log2(1 + c.requests) / 10, Math.log2(1 + (c.sources || 0)) / 6, new Set(stages.map(s => s.type)).size / 6, new Set(stages.map(s => s.host)).size / 4,
    Math.min(1, c.episodes / 10), exploit / requests, Math.min(1, sum("origin_contacted") / requests), Math.min(1, sum("blocked") / requests)];
}
function predict(weights, x) { return 1 / (1 + Math.exp(-(weights[0] + x.reduce((n,v,i) => n + v * weights[i + 1], 0)))); }
function evaluateModel(weights, samples) {
  let tp = 0, fp = 0, tn = 0, fn = 0;
  for (const s of samples) { const hit = predict(weights, s.x) >= 0.5; if (s.y) hit ? tp++ : fn++; else hit ? fp++ : tn++; }
  return { samples:samples.length, accuracy:samples.length ? (tp + tn) / samples.length : 0, falsePositives:fp, falseNegatives:fn, precision:tp + fp ? tp / (tp + fp) : 0, recall:tp + fn ? tp / (tp + fn) : 0 };
}
function trainModel(samples) {
  const byClass = [samples.filter(s => !s.y), samples.filter(s => s.y)];
  if (byClass.some(c => c.length < IT_MIN_LABELS)) return null;
  // Every fourth sample of each class is held out and never trained on.
  const train = byClass.flatMap(c => c.filter((_,i) => i % 4)), holdout = byClass.flatMap(c => c.filter((_,i) => !(i % 4)));
  const weights = new Array(train[0].x.length + 1).fill(0);
  for (let epoch = 0; epoch < 400; epoch++) for (const s of train) {
    const error = predict(weights, s.x) - s.y;
    weights[0] -= 0.1 * error;
    for (let i = 0; i < s.x.length; i++) weights[i + 1] -= 0.1 * (error * s.x[i] + 0.001 * weights[i + 1]);
  }
  return { weights, holdout, metrics:evaluateModel(weights, holdout) };
}
const labelSample = (l) => ({ x:itParse(l.features, []), y:l.verdict === "malicious" ? 1 : 0, created:l.created });
async function learnFromLabels(env, now) {
  const labels = await itAll(env, "SELECT verdict,features,created FROM it_labels ORDER BY created, campaign_id LIMIT 2000");
  const trainedAt = Number((await itAll(env, "SELECT value FROM it_state WHERE key='trained'"))[0]?.value) || 0;
  if (!labels.length || Math.max(...labels.map(l => l.created)) <= trainedAt) return;
  const result = trainModel(labels.map(labelSample));
  if (!result) return;
  const [current] = await itAll(env, "SELECT weights FROM it_models WHERE status='active' LIMIT 1");
  const better = result.metrics.accuracy >= 0.8 && (!current || result.metrics.accuracy >= evaluateModel(itParse(current.weights, []), result.holdout).accuracy);
  const writes = better ? [env.DB.prepare("UPDATE it_models SET status='retired' WHERE status='active'")] : [];
  writes.push(env.DB.prepare("INSERT INTO it_models (created,weights,metrics,status) VALUES (?,?,?,?)").bind(now, JSON.stringify(result.weights), JSON.stringify(result.metrics), better ? "active" : "rejected"),
    env.DB.prepare("INSERT OR REPLACE INTO it_state (key,value) VALUES ('trained',?)").bind(String(now)));
  await env.DB.batch(writes);
}
async function rollbackModel(env) {
  const [previous] = await itAll(env, "SELECT version FROM it_models WHERE status='retired' ORDER BY version DESC LIMIT 1");
  await env.DB.batch([env.DB.prepare("UPDATE it_models SET status='rolled_back' WHERE status='active'"),
    ...(previous ? [env.DB.prepare("UPDATE it_models SET status='active' WHERE version=?").bind(previous.version)] : [])]);
  return { restored:previous?.version ?? null };
}
async function labelCampaign(env, id, verdict, now = Date.now()) {
  const [c] = await itAll(env, "SELECT c.*, (SELECT COUNT(*) FROM tm_indicators i WHERE i.campaign_id=c.id AND i.kind='ip') AS sources FROM tm_campaigns c WHERE id=?", id);
  if (!c) return false;
  const stages = await itAll(env, "SELECT * FROM tm_stages WHERE campaign_id=?", id);
  const sum = (k) => stages.reduce((n,s) => n + s[k], 0);
  await env.DB.prepare("INSERT OR REPLACE INTO it_labels (campaign_id,verdict,features,mitigated,reached_origin,created) VALUES (?,?,?,?,?,?)")
    .bind(id, verdict, JSON.stringify(campaignFeatures(c, stages)), sum("blocked") + sum("challenged"), sum("origin_contacted"), now).run();
  return true;
}

/* ---------- Learned bot score (watch-only) ----------
   Naive Bayes over how a client presents itself. Labels come from behaviour the gateway is sure of
   (probes and traps = bot, a solved Turnstile = person). Paths are never features, so it can recognise a
   scanner's client before it probes. Each example is guessed before it is learned. It never decides anything. */
const LS_MIN = 50, LS_DAILY_CAP = 500;
const LS_BOT_EVIDENCE = /probe path|exploit-like|trap host|tripwire|honeypot|distinct probe/i;
function visitorTokens(request) {
  const cf = request.cf || {}, h = request.headers, ua = (h.get("user-agent") || "").toLowerCase();
  const family = !ua ? "none" : /curl|wget|libwww/.test(ua) ? "tool" : /python|go-http|java\/|node|axios|okhttp/.test(ua) ? "library" : /bot|spider|crawl|scan/.test(ua) ? "bot"
    : ua.includes("firefox/") ? "firefox" : /chrome\/|crios\//.test(ua) ? "chrome" : ua.includes("safari/") ? "safari" : "other";
  return ["net:" + (Number(cf.asn) || 0), "proto:" + (cf.httpProtocol || ""), "tls:" + (cf.tlsVersion || ""), "hello:" + tlsFp(cf), "agent:" + family,
    "language:" + (h.get("accept-language") ? 1 : 0), "fetchmeta:" + (h.get("sec-fetch-site") ? 1 : 0), "hints:" + (family === "chrome" ? (h.get("sec-ch-ua") ? 1 : 0) : "na")];
}
// Positive means bot-like. Null until both kinds have enough examples.
function scoreVisitor(counts, tokens) {
  const get = (token, label) => counts.get(label + " " + token) || 0;
  const total = [get("#examples", 0), get("#examples", 1)];
  if (Math.min(...total) < LS_MIN) return null;
  return tokens.reduce((sum, t) => sum + Math.log((get(t, 1) + 1) / (total[1] + 2)) - Math.log((get(t, 0) + 1) / (total[0] + 2)), 0);
}
async function learnVisitor(env, request, ip, label, now = Date.now()) {
  if (!env.DB || !isSecretText(env.COOKIE_SECRET) || request.cf?.botManagement?.verifiedBot || request.cf?.verifiedBotCategory) return false;
  // The public app keeps no record of its legitimate visitors.
  if (!label && new URL(request.url).hostname === "play.scotthome.xyz") return false;
  const day = Math.floor(now / 86400000), key = await hmac(env.COOKIE_SECRET, "learn|" + day + "|" + label + "|" + (autoKey(ip) || ip));
  // One example per source per day, and a daily ceiling, so one party cannot teach it much.
  const fresh = await env.DB.prepare("INSERT OR IGNORE INTO ls_seen (key,label,day) SELECT ?,?,? WHERE (SELECT COUNT(*) FROM ls_seen WHERE day=? AND label=?) < ? RETURNING key")
    .bind(key, label, day, day, label, LS_DAILY_CAP).first();
  if (!fresh) return false;
  const tokens = visitorTokens(request), names = ["#examples", ...tokens];
  const { results } = await env.DB.prepare("SELECT token,label,n FROM ls_counts WHERE token IN (" + names.map(() => "?").join(",") + ")").bind(...names).all();
  const score = scoreVisitor(new Map(results.map((r) => [r.label + " " + r.token, r.n])), tokens);
  const learned = score === null ? names : [...names, "#tested", ...((score > 0 ? 1 : 0) === label ? [] : ["#wrong"])];
  await env.DB.batch(learned.map((token) => env.DB.prepare("INSERT INTO ls_counts (token,label,n) VALUES (?,?,1) ON CONFLICT(token,label) DO UPDATE SET n=n+1").bind(token, label)));
  return true;
}
function noteVisitor(ctx, env, request, ip, label) {
  ctx.waitUntil(learnVisitor(env, request, ip, label).catch(() => console.error("learned score update failed")));
}
async function readLearned(env) {
  const { results } = await env.DB.prepare("SELECT token,label,n FROM ls_counts WHERE token IN ('#examples','#tested','#wrong')").all();
  const n = (token, label) => results.find((r) => r.token === token && r.label === label)?.n || 0;
  return { needed:LS_MIN, bots:n("#examples", 1), people:n("#examples", 0), botsTested:n("#tested", 1), botsMissed:n("#wrong", 1), peopleTested:n("#tested", 0), peopleFlagged:n("#wrong", 0) };
}

// Each step is isolated: one failure never stops the others or touches request handling.
async function runIntelligence(env, now = Date.now()) {
  if (!env.DB || !env.INTEL) return { failed:[] };
  const settings = await readSettings(env), failed = [];
  const step = async (name, fn) => { try { return await fn(); } catch (e) { failed.push(name); console.error("intelligence " + name + " failed", e && e.message); return null; } };
  await step("baselines", () => rollupHours(env, now));
  await step("patterns", () => updatePatternsAndEndpoints(env, now));
  await step("vulnerabilities", () => updateVulnerabilities(env, settings, now));
  const investigations = await step("hunting", () => huntThreats(env, settings, now)) || [];
  if (settings.adaptiveMode !== "off" && !settings.killSwitch) await step("proposals", () => proposePolicies(env, investigations, now));
  await step("policies", () => managePolicies(env, settings, now));
  await step("learning", () => learnFromLabels(env, now));
  await step("learned-score", () => env.DB.prepare("DELETE FROM ls_seen WHERE day < ?").bind(Math.floor(now / 86400000) - 1).run());
  await step("status", () => env.DB.prepare("INSERT OR REPLACE INTO it_state (key,value) VALUES ('run',?)").bind(JSON.stringify({ at:now, failed })).run());
  return { failed };
}

async function readIntelligence(env, now = Date.now()) {
  if (!env.DB || !env.INTEL) return { available:false, reason:"Intelligence storage unavailable." };
  const settings = await readSettings(env);
  const [investigations, findings, baselines, policies, vulns, endpoints, labels, models, state] = await Promise.all([
    itAll(env, "SELECT i.campaign_id AS id,i.objective,i.risk,i.confidence,i.summary,i.source,i.updated,i.facts,c.first_seen,c.last_seen,l.verdict FROM it_investigations i JOIN tm_campaigns c ON c.id=i.campaign_id LEFT JOIN it_labels l ON l.campaign_id=i.campaign_id ORDER BY i.risk DESC,c.last_seen DESC LIMIT 20"),
    itAll(env, "SELECT kind,host,first_seen,last_seen,detail FROM it_findings ORDER BY last_seen DESC LIMIT 20"),
    itAll(env, "SELECT h.*, (SELECT COUNT(*) FROM it_hourly x WHERE x.host=h.host AND x.anomalous=0) AS clean_hours FROM it_hourly h WHERE h.hour=(SELECT MAX(hour) FROM it_hourly y WHERE y.host=h.host) ORDER BY h.host LIMIT 40"),
    itAll(env, "SELECT id,host,kind,value,action,state,expires,matched,legit,shadow_hits,reason,ai_review,ai_reviewed_at,ai_review_detail FROM it_policies ORDER BY changed DESC LIMIT 30"),
    itAll(env, "SELECT cve,tech,name,added,ransomware,epss FROM it_vulns ORDER BY COALESCE(epss,0) DESC LIMIT 15"),
    itAll(env, "SELECT host,COUNT(DISTINCT path) AS paths,SUM(hits) AS hits FROM it_endpoints GROUP BY host"),
    itAll(env, "SELECT verdict,features,mitigated,reached_origin,created FROM it_labels LIMIT 2000"),
    itAll(env, "SELECT version,created,metrics,status,weights FROM it_models ORDER BY version DESC LIMIT 5"),
    itAll(env, "SELECT value FROM it_state WHERE key='run'")]);
  const active = models.find(m => m.status === "active");
  const newer = active ? labels.filter(l => l.created > active.created).map(labelSample) : [];
  const live = newer.length >= 10 ? evaluateModel(itParse(active.weights, []), newer) : null;
  const run = itParse(state[0]?.value, null);
  const learned = await readLearned(env).catch(() => null);
  const ai = env.RATE ? await env.RATE.get(env.RATE.idFromName("inference-budget")).inferenceStatus().catch(() => null) : null;
  const mem = await env.DB.prepare("SELECT (SELECT value FROM tm_state WHERE key='cursor') AS c, (SELECT MAX(rowid) FROM events) AS n").first().catch(() => null);
  const backlog = mem ? (Number(mem.c) > Number(mem.n) ? 0 : Math.max(0, (Number(mem.n) || 0) - (Number(mem.c) || 0))) : null;
  const seen = ai?.providers ? Object.entries(ai.providers).filter(([, p]) => p.lastOk === true).map(([n]) => n) : [];
  const textsReady = barkReady(env);
  const readiness = [
    { name:"Mode", state:settings.adaptiveMode === "off" ? "wait" : "ok", detail:settings.adaptiveMode === "shadow" ? "Practice: it proposes and tests blocks but stops nothing." : settings.adaptiveMode === "enforce" ? "On: approved blocks are live." : "Off: nothing is proposed." },
    { name:"Rule approval", state:"ok", detail:"Every rule needs replay, shadow testing, JEV AI approval, and your activation." },
    { name:"Push alerts", state:settings.alerts && !textsReady ? "bad" : settings.alerts ? "ok" : "wait", detail:settings.alerts ? (textsReady ? "You get an encrypted push for serious attack groups, once a day each." : "Push alerts are on but Bark is not configured.") : "Push alerts are off." },
    { name:"AI helpers", state:!env.AI?.gateway ? "bad" : seen.length ? "ok" : "wait", detail:seen.length ? "Answered today: " + seen.join(", ") : "None has answered yet today. Use Test all keys in Technical details." },
    { name:"Catching up", state:backlog === null ? "wait" : backlog < 200 ? "ok" : "wait", detail:backlog === null ? "Unknown." : backlog < 200 ? "Reading records as they arrive." : backlog.toLocaleString("en-US") + " older records still to read." },
    { name:"Checks running", state:!run ? "wait" : now - run.at > 75 * 60000 || run.failed.length ? "bad" : "ok", detail:!run ? "Not run yet." : run.failed.length ? "Failed: " + run.failed.join(", ") : "Last ran " + Math.round((now - run.at) / 60000) + " min ago." },
    { name:"Your feedback", state:Math.min(labels.filter(l => l.verdict === "malicious").length, labels.filter(l => l.verdict === "legitimate").length) >= IT_MIN_LABELS ? "ok" : "wait", detail:"Mark " + IT_MIN_LABELS + " attack groups as attack and " + IT_MIN_LABELS + " as not an attack to train the helper model." },
    { name:"Normal traffic", state:baselines.length && baselines.every(b => b.clean_hours >= 48) ? "ok" : "wait", detail:baselines.some(b => b.clean_hours < 48) ? "Still learning what normal looks like (48 clean hours per site)." : "Learned." }];
  return { available:true, learned, settings, run, readiness, stale:!run || now - run.at > 75 * 60000,
    investigations:investigations.map(({ facts, ...i }) => ({ ...i, facts:itParse(facts, {}) })),
    findings:findings.map(f => ({ ...f, detail:itParse(f.detail, {}) })),
    baselines:baselines.map(b => ({ ...b, learning:b.clean_hours < 48 })),
    // Keep historical records readable after the JEV AI naming correction.
    policies:policies.map(p => ({ ...p, reason:String(p.reason || "").replaceAll("Jeff AI", "JEV AI"), ai_review_detail:String(p.ai_review_detail || "").replaceAll("Jeff AI", "JEV AI") })), vulnerabilities:vulns, endpoints,
    accuracy:{ reviewed:labels.length, malicious:labels.filter(l => l.verdict === "malicious").length, legitimate:labels.filter(l => l.verdict === "legitimate").length,
      falsePositives:labels.filter(l => l.verdict === "legitimate" && l.mitigated > 0).length, falseNegatives:labels.filter(l => l.verdict === "malicious" && l.reached_origin > 0).length,
      neededPerClass:IT_MIN_LABELS, drift:live ? itParse(active.metrics, {}).accuracy - live.accuracy > 0.15 : null },
    models:models.map(({ weights, metrics, ...m }) => ({ ...m, metrics:itParse(metrics, {}) })),
    ai:{ budget:NEURON_BUDGET, usage:ai, workersAiConfigured:!!env.AI } };
}

// Operator actions. The dashboard has already checked identity and origin.
async function intelligenceAction(env, body, now = Date.now()) {
  const op = body?.op;
  if (op === "settings") {
    const next = normalizeSettings({ ...await readSettings(env), ...body.settings });
    await env.INTEL.put(IT_SETTINGS_KEY, JSON.stringify(next));
    await publishPolicies(env, next, now);
    return { settings:next };
  }
  if (op === "policy" && typeof body.id === "string") {
    const [p] = await itAll(env, "SELECT * FROM it_policies WHERE id=?", body.id.slice(0, 40));
    if (!p) return null;
    const settings = await readSettings(env);
    if (body.decision === "activate") {
      if (p.state !== "shadow" || p.ai_review !== "approved") return { error:"Only a policy that passed replay, JEV AI review, and shadow testing can be activated." };
      if (settings.adaptiveMode !== "enforce" || settings.killSwitch) return { error:"Turn enforcement on first." };
      if ((await replayPolicy(env, p, now - 7 * IT_DAY)).legit) return { error:"Replay now matches legitimate traffic." };
      await setPolicyState(env, p.id, "active", "activated by operator after JEV AI review", now + IT_TTL[p.action], now);
    } else if (body.decision === "stop") await setPolicyState(env, p.id, p.state === "active" ? "rolled_back" : "rejected", "stopped by operator", 0, now);
    else return null;
    await publishPolicies(env, settings, now);
    return { ok:true };
  }
  if (op === "label" && typeof body.id === "string" && ["malicious","legitimate"].includes(body.verdict)) return await labelCampaign(env, body.id.slice(0, 50), body.verdict, now) ? { ok:true } : null;
  if (op === "model-rollback") return rollbackModel(env);
  if (op === "reset-baselines") { await env.DB.batch([env.DB.prepare("DELETE FROM it_hourly"), env.DB.prepare("DELETE FROM it_state WHERE key='hour'")]); return { ok:true }; }
  return null;
}

// Built from the command center's own classes so it reads as part of that design.
// Every recorded value is written with textContent: paths and names are attacker controlled.
function intelligencePanel() {
  const wrap = document.querySelector(".tg .wrap");
  const root = document.createElement("div");
  root.id = "gwIntel";
  if (wrap) wrap.insertBefore(root, wrap.querySelector(":scope > details"));
  else document.body.appendChild(root);
  const el = (parent, tag, cls, text, css) => { const n = document.createElement(tag); if (cls) n.className = cls; if (text != null) n.textContent = String(text); if (css) n.style.cssText = css; parent.appendChild(n); return n; };
  const when = (t) => t ? new Date(t).toLocaleString([], { month:"short", day:"numeric", hour:"numeric", minute:"2-digit" }) : "never";
  const num = (n) => Number(n || 0).toLocaleString();
  let note = "", armed = null, moreOpen = false;
  const send = (body) => fetch("/api/intel", { method:"POST", credentials:"same-origin", headers:{ "content-type":"application/json" }, body:JSON.stringify(body) })
    .then((r) => r.json().then((j) => { note = r.ok ? "Saved" : j.error || "Not saved"; }))
    .catch(() => { note = "Not saved"; }).then(load);
  // Risky actions take a second click, like the header's attack mode button.
  const act = (node, body, again) => { node.onclick = () => {
    if (!again || armed === node) { armed = null; node.disabled = true; send(body); return; }
    const label = node.textContent; armed = node; node.textContent = again;
    setTimeout(() => { if (armed === node) { armed = null; node.textContent = label; } }, 4000);
  }; };
  const button = (parent, text, body, again, cls) => { const b = el(parent, "button", "btn" + (cls ? " " + cls : ""), text); b.type = "button"; act(b, body, again); return b; };
  const panel = (parent, title, sub) => { const p = el(parent, "div", "panel"), h = el(p, "div", "ph"), t = el(h, "div"); el(t, "div", "pt", title); if (sub) el(t, "div", "ps gw-keep", sub); return { p, h }; };
  const empty = (parent, text) => el(parent, "div", "empty", text);
  const pill = (parent, tone, text) => el(parent, "span", "pill " + tone, text);
  const bar = (parent, label, value, share, color) => { const row = el(parent, "div"), top = el(row, "div", "row2"); el(top, "span", null, label); el(top, "span", null, value); el(el(row, "div", "bar6"), "div", null, null, "width:" + Math.max(0, Math.min(100, share)) + "%;background:" + color); };
  const line = (parent, main, side, detail) => { const row = el(parent, "div", "lrn"); el(row, "span", null, main, "min-width:0;overflow-wrap:anywhere"); el(row, "b", null, side); if (detail) el(row, "div", "d", detail); return row; };
  const actions = (parent) => el(parent, "div", null, null, "display:flex;gap:8px;flex-wrap:wrap");
  const tone = (n) => n >= 70 ? "b" : n >= 40 ? "c" : "a";
  const level = (n) => n >= 70 ? "high" : n >= 40 ? "medium" : n > 0 ? "low" : "none";
  const goals = { "credential or secret theft":"Stealing passwords or secret files", "account access":"Breaking into accounts", "finding exploitable software":"Finding software with weak spots", "reconnaissance":"Looking around" };
  const tried = { "secret-file probe":"looked for secret files", "login probing":"tried login pages", "software probing":"looked for known software", "traversal attempt":"tried to reach private files", "possible exploit":"sent a possible attack", "path scanning":"tried many addresses on the site", "trap interaction":"fell into a trap", "unusual method":"used an odd request type" };
  const reasons = { "historical replay found no legitimate traffic":"passed testing", "replay and JEV AI review passed":"passed replay and JEV AI review", "replay matched sources with legitimate traffic":"would have hit normal visitors", "too little history":"not enough history to test", "already stopped by the gateway":"already stopped, no rule needed", "JEV AI did not approve rule":"JEV AI did not approve it", "legitimate traffic matched":"hit a normal visitor", "passed replay and shadow testing":"passed testing and practice", "activated by operator":"turned on by you", "activated by operator after JEV AI review":"turned on by you after JEV AI review", "stopped by operator":"removed by you", "time limit reached":"time ran out" };
  const describe = (f) => { const d = f.detail;
    if (f.kind === "distributed") return d.sources + " addresses all tried " + d.path;
    if (f.kind === "low-and-slow") return d.ip + " made " + d.requests + " tries spread over " + d.activeHours + " hours";
    if (f.kind === "escalating-sequence") return d.ip + ": " + (d.sequence || []).map((t) => tried[t] || t).join(", then ");
    if (f.kind === "origin-success") return d.path + " answered normally. Worth checking.";
    return (d.method || "") + " " + (d.path || ""); };

  function draw(d) {
    root.textContent = ""; armed = null;
    if (!d.available) { empty(panel(root, "Automatic protection").p, d.reason || d.error || "Unavailable."); return; }
    const s = d.settings, failed = d.run ? d.run.failed : [];

    const top = panel(root, "Automatic protection", "Practice stops nothing. On can block attackers for a few hours.");
    const state = actions(top.h);
    if (note) { pill(state, "c", note).setAttribute("role", "status"); note = ""; }
    pill(state, d.stale || failed.length ? "c" : "a", !d.run ? "Not run yet" : failed.length ? "Some checks failed: " + failed.join(", ") : (d.stale ? "Out of date · last checked " : "Checked ") + when(d.run.at));
    if (s.killSwitch) pill(state, "b", "Emergency stop is on");
    const bars = actions(top.p);
    const seg = el(bars, "div", "seg"); seg.setAttribute("role", "group"); seg.setAttribute("aria-label", "Protection mode");
    for (const [mode, label] of [["off","Off"],["shadow","Practice"],["enforce","On"]]) {
      const b = el(seg, "span", s.adaptiveMode === mode ? "on" : "", label);
      b.setAttribute("role", "button"); b.tabIndex = 0; b.setAttribute("aria-pressed", String(s.adaptiveMode === mode));
      if (s.adaptiveMode !== mode) act(b, { op:"settings", settings:{ adaptiveMode:mode } }, mode === "enforce" ? "Click again to turn on" : null);
      b.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); b.click(); } };
    }
    const toggle = (key, label, again) => button(bars, label + ": " + (s[key] ? "on" : "off"), { op:"settings", settings:{ [key]:!s[key] } }, s[key] ? null : again);
    toggle("aiEnabled", "AI explanations");
    toggle("alerts", "Text me about big attacks");
    button(bars, s.killSwitch ? "Turn protection back on" : "Emergency stop", { op:"settings", settings:{ killSwitch:!s.killSwitch } }, null, s.killSwitch ? "" : "pri").style.marginLeft = "auto";

    const ready = panel(root, "Ready check", "What the system is waiting on before it can do more.");
    ready.p.style.marginTop = "16px";
    for (const r of d.readiness || []) line(ready.p, r.name, r.state === "ok" ? "Ready" : r.state === "bad" ? "Fix" : "Waiting", r.detail);
    const g2 = el(root, "div", "g2", null, "margin-top:16px");
    const camps = panel(g2, "Attack groups");
    if (!d.investigations.length) empty(camps.p, "No attack groups right now.");
    else {
      const table = el(el(camps.p, "div", null, null, "overflow-x:auto"), "table", "t", null, "min-width:620px");
      const head = el(table, "tr");
      for (const title of ["Risk","Goal","Last seen","Attack?"]) el(head, "th", null, title);
      for (const c of d.investigations) {
        const row = el(table, "tr");
        const risk = el(row, "td"); pill(risk, tone(c.risk), c.risk >= 70 ? "High" : c.risk >= 40 ? "Medium" : "Low").title = "Rated " + c.risk + " out of 100"; el(risk, "div", "ps", c.confidence >= 60 ? "Fairly sure" : "Not sure yet").title = c.confidence + " out of 100";
        const what = el(row, "td", null, null, "overflow-wrap:anywhere"); el(what, "div", null, goals[c.objective] || c.objective, "font-weight:600"); el(what, "div", "ps", c.summary);
        el(what, "div", "ps", (c.facts.techniques || []).map((t) => tried[t] || t).join(", ") + (c.source === "recorded signals" ? "" : " · explained by AI") + (c.facts.model ? " · learned model: " + c.facts.model.malicious + "% likely an attack" : "") + (c.facts.jev ? " · AI check: " + Math.round(100 * c.facts.jev.attack) + "% likely an attack" + (c.facts.jev.disagree ? " (disagrees with the rating, please review)" : "") + (c.facts.jev.replaced ? " · AI wording replaced" : "") : ""), "color:var(--dim)");
        el(row, "td", "ps", when(c.last_seen));
        const review = el(row, "td");
        if (c.verdict) pill(review, c.verdict === "malicious" ? "b" : "a", c.verdict === "malicious" ? "Yes, an attack" : "No, normal");
        else { const a = actions(review); a.style.flexWrap = "nowrap"; button(a, "Yes", { op:"label", id:c.id, verdict:"malicious" }); button(a, "No", { op:"label", id:c.id, verdict:"legitimate" }); }
      }
    }
    const defs = panel(g2, "Temporary blocks");
    if (!d.policies.length) empty(defs.p, "Nothing suggested.");
    const list = el(defs.p, "div", null, null, "max-height:430px;overflow:auto");
    const states = { active:["b","On now"], shadow:["c","Practicing"], rejected:["a","Not used"], expired:["a","Ended"], rolled_back:["a","Undone"] };
    for (const p of d.policies) {
      const row = el(list, "div", "lrn"), what = el(row, "span", null, (p.action === "block" ? "Block " : "Slow down ") + (p.kind === "ip" ? "address " : "visits to "), "min-width:0;overflow-wrap:anywhere");
      el(what, "span", "ip", p.value); pill(row, (states[p.state] || ["a"])[0], (states[p.state] || [0, p.state])[1]);
      el(row, "div", "d", p.host + " · " + (reasons[p.reason] || p.reason) + " · " + num(p.matched) + " past hits, " + num(p.legit) + " normal" + (p.ai_review_detail ? " · " + p.ai_review_detail : "") + (p.expires ? " · ends " + when(p.expires) : ""));
      if (p.state === "shadow" || p.state === "active") {
        const a = actions(row); a.style.cssText += ";grid-column:1/-1;margin-top:6px";
        if (p.state === "shadow") button(a, "Turn on", { op:"policy", id:p.id, decision:"activate" }, "Click again: affects real visitors");
        button(a, "Remove", { op:"policy", id:p.id, decision:"stop" });
      }
    }

    const g3 = el(root, "div", "g3", null, "margin-top:16px");
    const normal = panel(g3, "Last hour");
    const sites = el(normal.p, "div", null, null, "display:grid;gap:12px");
    if (!d.baselines.length) empty(sites, "Not enough data yet.");
    for (const b of d.baselines) {
      const box = el(sites, "div"), title = el(box, "div", "row2"); el(title, "span", null, b.host, "font-weight:600"); el(title, "span", null, num(b.requests) + " requests" + (b.anomalous ? " · unusually busy" : ""));
      const pair = el(box, "div", null, null, "display:grid;grid-template-columns:1fr 1fr;gap:10px");
      bar(pair, "Odd traffic", b.learning ? "still learning" : level(b.behavior_score), b.learning ? 0 : b.behavior_score, "var(--amb)");
      bar(pair, "Hacking tries", level(b.exploit_score), b.exploit_score, "var(--red)");
    }
    const patterns = panel(d.findings.length ? g3 : el(root, "div"), "Hidden patterns");
    const names = { distributed:"Many addresses working together", "low-and-slow":"Trying slowly to stay hidden", "escalating-sequence":"Looked around, then attacked", "origin-success":"A suspicious request got through", "unexpected-method":"Used a page in an odd way" };
    if (!d.findings.length) patterns.p.parentNode.remove();
    const found = el(patterns.p, "div", null, null, "max-height:320px;overflow:auto");
    for (const f of d.findings) {
      const row = el(found, "div", "lrn"); el(row, "span", null, names[f.kind] || f.kind); el(row, "span", "ps", f.host);
      el(row, "div", "d", describe(f), "overflow-wrap:anywhere");
    }
    const vulns = panel(g3, "Software flaws");
    const form = actions(vulns.p);
    const tech = el(form, "input", "btn", null, "flex:1;min-width:0;cursor:text");
    tech.value = s.technologies.join(", "); tech.placeholder = "Your software, e.g. wordpress"; tech.setAttribute("aria-label", "Software your sites use");
    const save = el(form, "button", "btn", "Save"); save.type = "button"; save.onclick = () => send({ op:"settings", settings:{ technologies:tech.value.split(",") } });
    if (!d.vulnerabilities.length) empty(vulns.p, s.technologies.length ? "Nothing found." : "Add your software to check it.");
    const cves = el(vulns.p, "div", null, null, "max-height:270px;overflow:auto");
    for (const v of d.vulnerabilities) line(cves, v.cve, v.epss != null ? (100 * v.epss).toFixed(0) + "% risk" : "–", v.tech + " · " + v.name + (v.ransomware ? " · used by ransomware" : ""));

    const more = el(root, "details", null, null, "margin-top:12px");
    more.open = moreOpen; more.ontoggle = () => { moreOpen = more.open; };
    el(more, "summary", "ps", "More", "cursor:pointer");
    const last = el(more, "div", "g3", null, "margin-top:12px");
    const a = d.accuracy, accuracy = panel(last, "Accuracy");
    line(accuracy.p, "Stopped by mistake", num(a.falsePositives));
    line(accuracy.p, "Attacks missed", num(a.falseNegatives));
    const model = d.models.find((m) => m.status === "active");
    line(accuracy.p, "Answers given", num(a.reviewed), model ? Math.round(100 * model.metrics.accuracy) + "% right in testing" + (a.drift ? ", now slipping" : "") : "Learns after " + a.neededPerClass + " yes and " + a.neededPerClass + " no");
    if (model) button(actions(accuracy.p), "Undo last learning", { op:"model-rollback" }, "Click again to undo");
    const u = d.ai.usage, ai = panel(last, "AI used today");
    const budget = el(ai.p, "div", null, null, "display:grid;gap:12px");
    if (!u) empty(budget, "Usage unavailable.");
    else for (const [key, label] of [["critical","Serious attacks"],["emerging","New activity"],["dashboard","Dashboard explanations"],["reserve","Saved for emergencies"]])
      bar(budget, label, num(u.used[key]) + " / " + num(d.ai.budget[key]), 100 * u.used[key] / d.ai.budget[key], "var(--cy)");
    const providers = actions(ai.p); providers.style.marginTop = "14px";
    for (const [name, label] of [["openrouter","OpenRouter"],["groq","Groq"],["google-ai-studio","Google"],["workers-ai","Workers AI"]]) {
      const health = u && u.providers[name];
      const state = !health || health.lastOk === null ? ["c"," not used today"] : health.lastOk ? ["a"," working"] : ["b"," failing"];
      pill(providers, state[0], label + state[1]);
    }
    const l = d.learned, smart = panel(last, "Learned bot score");
    if (!l) empty(smart.p, "Unavailable.");
    else {
      line(smart.p, "Bots learned from", num(l.bots));
      line(smart.p, "People learned from", num(l.people));
      if (l.botsTested || l.peopleTested) {
        line(smart.p, "Bots it recognised", num(l.botsTested - l.botsMissed) + " / " + num(l.botsTested));
        line(smart.p, "People it got wrong", num(l.peopleFlagged) + " / " + num(l.peopleTested));
      }
      empty(smart.p, Math.min(l.bots, l.people) < l.needed ? "Starts testing after " + l.needed + " of each. Blocks nothing." : "Watching only. Blocks nothing.");
    }
    const seen = panel(last, "Pages found");
    if (!d.endpoints.length) empty(seen.p, "Nothing learned yet.");
    for (const e of d.endpoints) line(seen.p, e.host, num(e.paths));
    button(actions(seen.p), "Relearn what is normal", { op:"reset-baselines" }, "Click again to start over").style.marginTop = "12px";
  }
  function load() { return fetch("/api/intel", { credentials:"same-origin" }).then((r) => r.json()).then(draw).catch(() => draw({ available:false, reason:"Intelligence unavailable." })); }
  load();
}
// The detailed view has no command center styles, so it gets the same look from this fallback.
const INTELLIGENCE_STYLE = "<style>body:not(:has(.tg)) #gwIntel{--p:#0b0f14;--p2:#10151c;--ln:rgba(255,255,255,.07);--tx:#e9edf2;--mu:#8a95a4;--dim:#5d6775;--red:#f0525a;--amb:#e9b35c;--grn:#4fcb91;--cy:#5fc4e6;margin:16px;color:var(--tx);font:13px system-ui}body:not(:has(.tg)) #gwIntel .panel{background:var(--p);border:1px solid var(--ln);border-radius:14px;padding:18px 20px;margin-bottom:16px}body:not(:has(.tg)) #gwIntel .ps{color:var(--mu)}</style>";
// The bundler may wrap named functions in __name(), which the browser does not have.
const INTELLIGENCE_PANEL = INTELLIGENCE_STYLE + "<script>var __name=window.__name||function(f){return f};(" + intelligencePanel + ")()</script>";

// A gateway arch with one request held in the opening. Used for the header mark and the tab icon.
const GATE_LOGO = "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32' width='30' height='30' aria-hidden='true'><rect width='32' height='32' rx='7' fill='#e5484d'/><path d='M8 26V15a8 8 0 0 1 16 0v11' fill='none' stroke='#fff' stroke-width='3.5'/><circle cx='16' cy='20.5' r='3.2' fill='#fff'/></svg>";
// Condenses the command center into three tabs. It runs after every panel has been added and only
// moves existing elements, so the pinned dashboard fragments stay byte-for-byte verified.
function commandCenterLayout(logo) {
  const wrap = document.querySelector(".tg .wrap"), header = document.querySelector(".tg .hdr");
  if (!wrap || !header) return;
  const mark = header.querySelector(".logo");
  if (mark) mark.innerHTML = logo;
  const icon = document.createElement("link"); icon.rel = "icon"; icon.href = "data:image/svg+xml," + encodeURIComponent(logo); document.head.append(icon);
  const panelOf = (id) => document.getElementById(id)?.closest(".panel");
  const nodes = { kpis:document.getElementById("kpis"), hero:wrap.querySelector(":scope > .hero"), traffic:document.getElementById("traffic")?.closest(".g2"),
    signals:panelOf("signals"), nets:panelOf("nets"), hosts:panelOf("hosts"), attackers:panelOf("off"), analyst:wrap.querySelector(":scope > .ga"),
    intel:document.getElementById("gwIntel"), feeds:panelOf("feeds"), learn:panelOf("learn"), score:panelOf("score"), diagnostics:wrap.querySelector(":scope > details") };
  const rows = [...wrap.querySelectorAll(":scope > .g3")];
  const row = (...names) => { const r = document.createElement("div"); r.className = "g3"; r.append(...names.map((n) => nodes[n]).filter(Boolean)); return r; };
  const tabs = [
    ["overview", "Overview", [nodes.kpis, nodes.hero, nodes.traffic]],
    ["attacks", "Attackers", [nodes.attackers, row("signals","nets","hosts"), nodes.analyst]],
    ["protection", "Protection", [nodes.intel, row("feeds","learn","score"), nodes.diagnostics]]];
  const bar = document.createElement("nav");
  bar.className = "seg"; bar.id = "gwTabs"; bar.setAttribute("aria-label", "Dashboard sections");
  const panes = tabs.map(([id, label, children]) => {
    const pane = document.createElement("div"); pane.className = "gw-pane"; pane.id = "gw-" + id;
    pane.append(...children.filter(Boolean)); wrap.append(pane);
    const tab = document.createElement("span"); tab.textContent = label; tab.tabIndex = 0; tab.setAttribute("role", "button"); tab.dataset.tab = id;
    tab.onclick = () => { history.replaceState(null, "", "#" + id); show(id); };
    tab.onkeydown = (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); tab.click(); } };
    bar.append(tab);
    return pane;
  });
  for (const r of rows) if (!r.children.length) r.remove();
  header.insertBefore(bar, header.children[2] || null);
  // Hidden panes keep their width, so the charts inside still draw at the right size.
  function show(id) {
    if (!tabs.some((t) => t[0] === id)) id = "overview";
    for (const pane of panes) { const off = pane.id !== "gw-" + id; pane.classList.toggle("off", off); pane.inert = off; }
    for (const tab of bar.children) { const on = tab.dataset.tab === id; tab.className = on ? "on" : ""; tab.setAttribute("aria-pressed", String(on)); }
    window.dispatchEvent(new Event("resize"));
  }
  // Outcomes that did not happen are left out of the decision summary, which redraws on its own.
  const legend = document.getElementById("ringl");
  if (legend) {
    const tidy = () => { for (const item of legend.children) item.classList.toggle("gw-zero", item.firstElementChild?.lastElementChild?.textContent.trim() === "0"); };
    new MutationObserver(tidy).observe(legend, { childList:true, subtree:true }); tidy();
  }
  // Everyday words for the technical labels the pinned dashboard draws. Only fixed phrases are swapped.
  const words = [[/Worker requests/g,"Requests checked"], [/Incident store fallback · not all traffic/g,"Partial records"], [/of observed gateway requests/g,"of requests checked"],
    [/Allowed decision/g,"Let through"], [/Historical allowed · no detailed r.*/g,"Let through · no reason saved"], [/(\d[\d,]*) earlier allowed(: | · )origin unknown/g,"$1 older records let through"],
    [/Earlier allowed · origin unknown|Earlier allowed/g,"Let through (older)"], [/Challenged/g,"Asked to verify"], [/Decoy served|Decoy/g,"Shown a fake page"], [/Rate limited/g,"Slowed down"], [/Rejected/g,"Refused"],
    [/Threat: probe path|THREAT: probe path/g,"Looked for hidden files"], [/Worker estimates per hour/g,"Estimated requests per hour"], [/partial incident-store records/g,"partial records"],
    [/Risk scores and early stops/g,"How risky visitors looked"], [/Grey = not scored; score bands are not enforcement decisions/g,"0 is safe, 100 is dangerous. Grey was not rated."],
    [/Exact recorded signals grouped by actual action/g,"The most common reasons"], [/· signal matches/g,"times"], [/One request can match multiple signals\./g,"One request can have several reasons."],
    [/^Threat lists$/g,"Lists of known bad addresses"], [/^Network owner$/g,"Internet company"],
    [/or challenged/g,"or asked to verify"], [/edge data unavailable/g,"no data from Cloudflare"], [/Threat lists online/g,"Bad-address lists working"], [/^Gateway diagnostics$/g,"Technical details"],
    [/^Attack analyst$/g,"Attack explainer"], [/Observed patterns and outcomes across your sites/g,"What kinds of attacks happened, and what became of them"], [/^Observe only$/g,"Only explains"],
    [/^Incident patterns$/g,"Kinds of attack"], [/Worker observations only/g,"From this gateway's records"], [/Incident evidence unavailable/g,"No attack details available"], [/How this analyst works\s*↗?/g,"How this works"], [/\s*↗/g,""],
    [/^Where attacks are coming from$/,"Attack sources"], [/^Traffic over time$/,"Traffic"], [/^What we decided$/,"Decisions"], [/^Most active attackers$/,"Top attackers"],
    [/^Why requests were blocked or asked to verify$/,"Reasons"], [/^Networks sending attacks$/,"Networks"], [/^Which of your sites$/,"Sites"], [/^What the system has learned$/,"Learned"],
    [/^How risky visitors looked$/,"Risk scores"], [/^Lists of known bad addresses$/,"Bad-address lists"], [/^Refresh threat lists$/,"Refresh lists"], [/^Run a test attack$/,"Test attack"],
    [/^Detailed view$/,"Details"], [/(websites?) · last .*$/,"$1"], [/Estimated requests per hour · last (24 hours|7 days) · /,""], [/^partial records/,"Partial records"], [/current period incomplete/,"latest bar still filling"]];
  const plain = (node) => {
    if (node.nodeType === 3) {
      let text = node.nodeValue;
      if (/^\s*(?:[A-Z]{3,7} )?\//.test(text)) return; // Recorded paths are shown exactly.
      for (const [from, to] of words) text = text.replace(from, to);
      if (text !== node.nodeValue) node.nodeValue = text;
    } else if (node.nodeType === 1 && !/^(SCRIPT|STYLE|TEXTAREA)$/.test(node.nodeName) && node.id !== "gwIntel") node.childNodes.forEach(plain);
  };
  const page = wrap.closest(".tg");
  plain(page);
  new MutationObserver((changes) => { for (const c of changes) c.type === "characterData" ? plain(c.target) : c.addedNodes.forEach(plain); }).observe(page, { childList:true, subtree:true, characterData:true });
  window.addEventListener("hashchange", () => show(location.hash.slice(1)));
  show(location.hash.slice(1));
}
const PLAIN_STYLE = ".tg .logo{background:none;box-shadow:none;width:30px;height:30px}.tg .hdr{background:var(--bg)}.tg .live{animation:none}.tg .dot{box-shadow:none!important}.tg .bar6>div{box-shadow:none!important}" +
  ".tg rect[filter='url(#glow)']{display:none}.tg #off div[style*='linear-gradient']{background:var(--red)!important}.tg .ga-live:before{box-shadow:none}.tg .ga-report{background:var(--p2);box-shadow:none;border-color:var(--ln)}" +
  ".tg .ga-kicker,.tg .ga-report-top,.tg .ga-report-label{text-transform:none;letter-spacing:0}.tg .maphead .ps,.tg .ph .ps:not(#tsub):not(#fsub):not(.gw-keep),.tg .ga-sub,.tg #learn .d{display:none}.tg .ph{align-items:center}";
const LAYOUT_PANEL = "<style>" + PLAIN_STYLE + ".tg .hdr{padding:10px 20px;gap:8px 10px}.tg .wrap{padding:12px 20px 20px;gap:0}.tg .gw-pane{display:grid;grid-template-columns:minmax(0,1fr);gap:12px}.tg .gw-pane.off{height:0;overflow:hidden;visibility:hidden}" +
  ".tg .g2,.tg .g3,.tg .kpis{gap:12px}.tg #gwIntel .g2,.tg #gwIntel .g3{margin-top:12px!important}.tg .panel:not(.mapbox):not(.kpi){padding:14px 16px}.tg .ph{margin-bottom:10px}.tg .kpi{padding:11px 14px 0}.tg .kpi .v{font-size:clamp(20px,1.8vw,24px);margin:2px 0 0}.tg .kpi svg{margin:4px -14px 0}" +
  ".tg .mapbox,.tg .feedbox{height:clamp(360px,52vh,460px)}.tg #ring{width:150px;height:150px}.tg #ringl{gap:10px!important;grid-template-columns:repeat(2,minmax(0,1fr))}.tg #ringl>div>div:last-child{font-size:18px!important}.tg #ringl>.gw-zero{display:none}.tg .ringw{gap:12px;justify-content:center}.tg .ringw #ringl{flex-basis:100%}.tg #gwIntel .lrn{padding:7px 0}.tg #gwIntel .lrn b{font-size:15px}@media(max-width:1100px){.tg .feedbox{height:auto;max-height:420px}}</style>" +
  "<script>var __name=window.__name||function(f){return f};(" + commandCenterLayout + ")(" + JSON.stringify(GATE_LOGO) + ")</script>";
async function stats(env, range) {
  const days = range === "7d" ? 7 : 1;
  const since = Date.now() - days * 86400e3;
  const bucket = days === 7 ? 6 * 3600e3 : 3600e3;
  const q = (sql, ...b) => env.DB.prepare(sql).bind(...b).all().then((r) => r.results);
  const bind = (sql, ...b) => env.DB.prepare(sql).bind(...b);
  const BAD = "action IN ('block','challenge')";
  const A = "CASE WHEN action IN ('allow','pass') AND (policy_version IS NULL OR policy_version='') THEN 'legacy-allow' ELSE action END";
  const [byAction, series, hist, countries, networks, hosts, totals, topIps, recent, reasonRows, ipProfiles] = (await env.DB.batch([
    bind(`SELECT ${A} AS action, SUM(weight) n FROM events WHERE ts>? AND ${MONITOR_D1} GROUP BY ${A}`, since),
    bind(`SELECT (ts/${bucket})*${bucket} b, ${A} AS action, SUM(weight) n FROM events WHERE ts>? AND ${MONITOR_D1} GROUP BY b, ${A} ORDER BY b`, since),
    bind(`SELECT CASE WHEN COALESCE(score,0)=0 AND action NOT IN ('allow','pass') THEN -10 ELSE MIN((COALESCE(score,0)/10)*10, 90) END b, SUM(weight) n FROM events WHERE ts>? AND ${MONITOR_D1} GROUP BY b ORDER BY b`, since),
    bind(`SELECT country k, SUM(weight) n, SUM(CASE WHEN ${BAD} THEN weight ELSE 0 END) bad FROM events WHERE ts>? AND ${MONITOR_D1} GROUP BY country ORDER BY n DESC LIMIT 10`, since),
    bind(`SELECT asorg k, SUM(weight) n, SUM(CASE WHEN ${BAD} THEN weight ELSE 0 END) bad FROM events WHERE ts>? AND ${MONITOR_D1} GROUP BY asorg ORDER BY bad DESC, n DESC LIMIT 10`, since),
    bind(`SELECT host k, SUM(weight) n, SUM(CASE WHEN ${BAD} THEN weight ELSE 0 END) bad FROM events WHERE ts>? AND ${MONITOR_D1} GROUP BY host ORDER BY n DESC LIMIT 10`, since),
    bind(`SELECT COUNT(DISTINCT ip) ips, AVG(score) avg, MAX(ts) last FROM events WHERE ts>? AND ${MONITOR_D1}`, since),
    bind(`SELECT ip, country, asorg, SUM(weight) n, MAX(score) s, MAX(ts) last FROM events WHERE ts>? AND ${MONITOR_D1} AND ${BAD} GROUP BY ip ORDER BY n DESC LIMIT 12`, since),
    bind(`SELECT ts, ip, country, city, region, region_code, continent, asn, asorg, colo, latitude, longitude, timezone, verified_bot_category, tls_version, mitigation_source, host, path, score, threat_score, automation_score, behavior_score, confidence, action, reasons, detector_decision, delivery, origin_contacted, suspicious, coverage_code, policy_version, ray_id FROM events WHERE ts>? AND ${MONITOR_D1} ORDER BY ts DESC LIMIT 150`, since),
    bind(`SELECT action, reasons, weight FROM events WHERE ts>? AND ${MONITOR_D1} AND reasons != '' AND action IN ('block','challenge','reject','decoy','rate-limit') ORDER BY ts DESC LIMIT 3000`, since),
    bind(`SELECT ip, country, city, region, region_code, continent, asn, asorg, colo, latitude, longitude, timezone, verified_bot_category, tls_version, SUM(weight) n, SUM(CASE WHEN ${BAD} THEN weight ELSE 0 END) bad, MAX(score) max_score, MAX(ts) last, GROUP_CONCAT(DISTINCT mitigation_source) mitigations FROM events WHERE ts>? AND ${MONITOR_D1} GROUP BY ip ORDER BY bad DESC, n DESC LIMIT 50`, since),
  ])).map(r => r.results || []);
  const sig = {}, decisionSig = {};
  for (const r of reasonRows) for (const part of r.reasons.split(", ")) {
    const k = part.replace(/ \+\d+$/, "").replace(/^country .+/, "non-US country").replace(/^rate .+/, "high request rate");
    sig[k] = (sig[k] || 0) + r.weight; const key=String(r.action||'unknown')+'|'+k;decisionSig[key]=(decisionSig[key]||0)+r.weight;
  }
  const signals = Object.entries(sig).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([k, n]) => ({ k, n }));
  const decisionSignals=Object.entries(decisionSig).sort((a,b)=>b[1]-a[1]).slice(0,80).map(([key,n])=>({action:key.slice(0,key.indexOf('|')),k:key.slice(key.indexOf('|')+1),n}));
  const totalsHolder = {}; let source = "d1";
  if (env.CF_OPS_TOKEN && env.REQ) {
    try {
      const ae = await aeStats(env, days, bucket);
      Object.assign(totalsHolder, {});
      byAction.splice(0, byAction.length, ...ae.byAction);
      series.splice(0, series.length, ...ae.series);
      hist.splice(0, hist.length, ...ae.hist);
      countries.splice(0, countries.length, ...ae.countries);
      networks.splice(0, networks.length, ...ae.networks);
      hosts.splice(0, hosts.length, ...ae.hosts);
      totals.splice(0, totals.length, ae.totals);
      recent.splice(0, recent.length, ...ae.recent);
      ipProfiles.splice(0, ipProfiles.length, ...ae.ipProfiles);
      for (const k of Object.keys(sig)) delete sig[k];for (const k of Object.keys(decisionSig)) delete decisionSig[k];
      for (const r of ae.reasonRows) for (const part of String(r.reasons || "").split(", ")) { if (!part) continue; const k = part.replace(/ [+-]\d+$/, "").replace(/^country .+/, "non-US country").replace(/^rate .+/, "high request rate"); sig[k] = (sig[k] || 0) + r.n;const key=String(r.action||'unknown')+'|'+k;decisionSig[key]=(decisionSig[key]||0)+r.n; }
      signals.splice(0, signals.length, ...Object.entries(sig).sort((a, b) => b[1] - a[1]).slice(0, 12).map(([k, n]) => ({ k, n })));
      decisionSignals.splice(0,decisionSignals.length,...Object.entries(decisionSig).sort((a,b)=>b[1]-a[1]).slice(0,80).map(([key,n])=>({action:key.slice(0,key.indexOf('|')),k:key.slice(key.indexOf('|')+1),n})));
      source = "analytics-engine";
    } catch (e) { source = "d1-fallback: " + String(e.message || e).slice(0, 120); }
  }
  const wafSync = (await env.INTEL.get("waf_sync", "json").catch(() => null)) || null;
  const learnLast = await kvJson(env, "learn:last", null);
  const cfHistory = await q("SELECT bucket, events, mitigated, unique_ips, top_ips, top_countries, top_paths, actions, updated_at FROM cf_hourly WHERE bucket>? ORDER BY bucket", since - 3600000).catch(() => []);
  const feeds = (await env.INTEL.get("status", "json")) || {};
  const meta = (await env.INTEL.get("meta", "json")) || {};
  return { source, wafSync, learn: learnLast, meta, range: days === 7 ? "7d" : "24h", bucket, since, byAction, series, hist, countries, networks, hosts, totals: totals[0] || {}, topIps, ipProfiles, recent: recent.map(classifyLegacyTelemetry), signals, decisionSignals, feeds, cfHistory, thresholds: { challenge: CHALLENGE_AT, block: BLOCK_AT }, now: Date.now(), coverage: { ipv4ThreatIndex: true, ipv6ThreatIndex: true, note: "IPv4 and IPv6 threat-feed ranges are indexed when the feed publishes them; Cloudflare edge heuristics still apply." } };
}

const DASH = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>Threat Gateway</title>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600&family=JetBrains+Mono:wght@400;500&display=swap" rel="stylesheet">
<style>
:root{--bg:#f6f7f9;--card:#fff;--ink:#0f172a;--ink2:#475569;--ink3:#64748b;--line:#e5e7eb;--grid:#eef0f3;--allow:#1baf7a;--pass:#2a78d6;--challenge:#d18a00;--block:#e34948;--verified:#6250d6;--decoy:#7359a8;--error:#9a3412;--rate-limit:#b66b18;--reject:#b91c1c;--legacy-allow:#94a3b8}
@media(prefers-color-scheme:dark){:root{--bg:#0b0d12;--card:#141821;--ink:#e8ebf1;--ink2:#a8b0bf;--ink3:#8891a3;--line:#252b37;--grid:#1d222c}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.5 Inter,system-ui,sans-serif}
.mono{font-family:'JetBrains Mono',ui-monospace,monospace}
header{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:12px;padding:20px 28px;border-bottom:1px solid var(--line);background:var(--card)}
header h1{margin:0;font-size:18px;font-weight:600}header p{margin:2px 0 0;color:var(--ink3);font-size:13px}
.controls{display:flex;flex-wrap:wrap;align-items:center;gap:8px}
.seg{display:inline-flex;border:1px solid var(--line);border-radius:8px;overflow:hidden}.seg button{border:0;border-right:1px solid var(--line);background:transparent;color:var(--ink2);padding:0 14px;min-height:36px;font:inherit;cursor:pointer}.seg button:last-child{border-right:0}.seg button[aria-pressed=true]{background:var(--ink);color:var(--card)}
.btn{border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:8px;padding:0 14px;min-height:36px;font:inherit;font-weight:500;cursor:pointer}.btn:hover{border-color:var(--ink3)}
.muted{color:var(--ink3);font-size:12px}.historyhead{display:flex;justify-content:space-between;gap:12px;margin:12px 0 6px}.historyrow{display:grid;grid-template-columns:150px minmax(80px,1fr) auto auto auto;align-items:center;gap:10px;padding:7px 0;border-top:1px solid var(--line);font-size:12px}.historybar{height:7px;background:var(--grid);border-radius:99px;overflow:hidden}.historybar i{display:block;height:100%;background:var(--pass);border-radius:99px}@media(max-width:760px){.historyrow{grid-template-columns:1fr auto;gap:6px}.historybar{grid-column:1/-1;grid-row:2}}
main{max-width:1320px;margin:0 auto;padding:24px 28px 48px;display:flex;flex-direction:column;gap:20px}
.kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.kpi{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}.kpi .l{color:var(--ink3);font-size:12px}.kpi .v{font-size:26px;font-weight:600;letter-spacing:-.01em;margin-top:2px;font-variant-numeric:tabular-nums}.kpi .s{color:var(--ink3);font-size:12px;margin-top:2px}
.row{display:grid;gap:20px}.r2{grid-template-columns:minmax(0,2fr) minmax(0,1fr)}.r3{grid-template-columns:repeat(3,minmax(0,1fr))}.r11{grid-template-columns:repeat(2,minmax(0,1fr))}
@media(max-width:1000px){.r2,.r3,.r11{grid-template-columns:minmax(0,1fr)}}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;min-width:0}.card h2{margin:0 0 2px;font-size:14px;font-weight:600}.card .sub{color:var(--ink3);font-size:12px;margin-bottom:12px}
.chart{position:relative;height:240px}.chart.tall{height:300px}
.legend{display:flex;flex-wrap:wrap;gap:14px;font-size:12px;color:var(--ink2);margin-bottom:8px}.legend span{display:inline-flex;align-items:center;gap:6px}.legend i{width:10px;height:10px;border-radius:2px;display:inline-block}
.tw{overflow-x:auto}table{width:100%;border-collapse:collapse;font-size:13px}th{position:sticky;top:0;background:var(--card);text-align:left;color:var(--ink3);font-weight:500;font-size:12px;padding:8px 10px;border-bottom:1px solid var(--line);white-space:nowrap}td{padding:8px 10px;border-bottom:1px solid var(--grid);vertical-align:top}tr:last-child td{border-bottom:0}
.pill{display:inline-block;padding:2px 8px;border-radius:999px;font-size:12px;font-weight:500;white-space:nowrap}
.p-legacy-allow{background:rgba(148,163,184,.14);color:#7c8b9f}.p-allow{background:rgba(27,175,122,.14);color:#0f7a54}.p-pass{background:rgba(42,120,214,.14);color:#1e5fae}.p-challenge{background:rgba(209,138,0,.16);color:#8a5a00}.p-block{background:rgba(227,73,72,.14);color:#b3292a}.p-verified{background:rgba(98,80,214,.14);color:#4a3cb0}
@media(prefers-color-scheme:dark){.p-legacy-allow{background:rgba(148,163,184,.14);color:#7c8b9f}.p-allow{color:#5fd8a8}.p-pass{color:#7fb3f0}.p-challenge{color:#f2c25a}.p-block{color:#f19a99}.p-verified{color:#b3aaf5}}
.chips{display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px}.chips button{border:1px solid var(--line);background:transparent;color:var(--ink2);border-radius:999px;padding:4px 12px;font:inherit;font-size:12px;cursor:pointer;min-height:30px}.chips button[aria-pressed=true]{background:var(--ink);color:var(--card);border-color:var(--ink)}
.bar{height:6px;border-radius:3px;background:var(--grid);overflow:hidden;min-width:60px}.bar i{display:block;height:100%;background:var(--allow)}
.empty{color:var(--ink3);font-size:13px;padding:24px 0;text-align:center}
.trunc{max-width:320px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}

.iplink{border:0;background:none;color:var(--pass);font:inherit;cursor:pointer;text-decoration:underline;text-decoration-style:dotted;text-underline-offset:3px;padding:0}.iplink:hover{color:var(--ink);text-decoration-style:solid}
.modal{position:fixed;inset:0;z-index:20;background:rgba(15,23,42,.48);padding:24px;overflow:auto}.modal[hidden]{display:none}.modalbox{max-width:1000px;margin:4vh auto;background:var(--card);border:1px solid var(--line);border-radius:14px;box-shadow:0 20px 70px rgba(0,0,0,.25);padding:20px}.modalhead{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;border-bottom:1px solid var(--line);padding-bottom:14px;margin-bottom:16px}.modalhead h2{margin:2px 0 0;font-size:20px}.detailgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(220px,1fr));gap:12px;margin-bottom:16px}.detailbox{border:1px solid var(--line);border-radius:10px;padding:12px}.detailbox h3{margin:0 0 8px;font-size:13px}.detailbox p{margin:4px 0;color:var(--ink2)}.ai-skeleton{min-height:52px;border-radius:8px;background:linear-gradient(90deg,var(--grid),var(--card),var(--grid));background-size:200% 100%;animation:aiPulse 1.4s linear infinite;color:var(--ink2);padding:12px}.ai-skeleton span{display:inline-block;animation:aiDots 1.2s steps(3,end) infinite}@keyframes aiPulse{to{background-position:-200% 0}}@keyframes aiDots{0%{opacity:.35}50%{opacity:1}100%{opacity:.35}}.detailbox .big{font-size:22px;color:var(--ink);font-weight:600}.detaillist{margin:0;padding-left:18px;color:var(--ink2)}.detailtable{max-height:300px;overflow:auto}.sourcebar{display:flex;flex-wrap:wrap;gap:6px;margin-top:8px}
</style></head><body>
<header><div><h1>Threat Gateway</h1><p>Cloudflare edge protection across your four zones · upstream WAF blocks happen before this Worker and will not appear in this table</p></div>
<div class="controls"><div class="seg" role="group" aria-label="Time range"><button data-r="24h" aria-pressed="true">24 hours</button><button data-r="7d" aria-pressed="false">7 days</button></div><button class="btn" id="poll">Poll feeds now</button><button class="btn" id="smsTest">Simulate attack (no push)</button><span class="muted" id="upd">Loading…</span></div></header>
<main>
<section class="kpis" id="kpis"></section>
<section class="row r2">
<div class="card"><h2>Traffic over time</h2><div class="sub" id="tsub">Requests by gateway decision</div><div class="legend"><span><i style="background:var(--allow)"></i>Allowed</span><span><i style="background:var(--pass)"></i>Passed (cleared)</span><span><i style="background:var(--challenge)"></i>Challenged</span><span><i style="background:var(--block)"></i>Blocked</span></div><div class="chart"><canvas id="cSeries" role="img" aria-label="Stacked bar chart of requests over time by decision"></canvas></div></div>
<div class="card"><h2>Decisions</h2><div class="sub">Share of all scored requests</div><div class="legend" id="dLegend"></div><div class="chart"><canvas id="cDecision" role="img" aria-label="Doughnut chart of request decisions"></canvas></div></div>
</section>
<section class="row r3">
<div class="card"><h2>Threat score distribution</h2><div class="sub">Challenge at 40, block at 70</div><div class="chart"><canvas id="cHist" role="img" aria-label="Histogram of threat scores"></canvas></div></div>
<div class="card"><h2>Top signals</h2><div class="sub">What pushed scores up</div><div class="chart"><canvas id="cSignals" role="img" aria-label="Bar chart of top scoring signals"></canvas></div></div>
<div class="card"><h2>Countries</h2><div class="sub">Requests, with challenged + blocked share</div><div class="chart"><canvas id="cCountry" role="img" aria-label="Bar chart of requests by country"></canvas></div></div>
</section>
<section class="row r11">
<div class="card"><h2>Networks</h2><div class="sub">Ranked by challenged + blocked</div><div class="chart"><canvas id="cNet" role="img" aria-label="Bar chart of requests by network"></canvas></div></div>
<div class="card"><h2>Domains</h2><div class="sub">Requests per hostname</div><div class="chart"><canvas id="cHost" role="img" aria-label="Bar chart of requests per hostname"></canvas></div></div>
</section>
<section class="card"><h2>Cloudflare edge protection</h2><div class="sub">Actual Cloudflare firewall and WAF events from the last selected period. This is separate from the Worker decisions below.</div><div id="cfEdgeSummary" class="detailgrid"><div class="empty">Loading Cloudflare data…</div></div></section><section class="card"><h2>Cloudflare request forensics</h2><div class="sub">The busiest IPs Cloudflare saw, what they requested, where they geolocated, and which requests Cloudflare mitigated. Click any IP for the full investigation.</div><div id="cfForensicsSummary"><div class="empty">Loading Cloudflare request data…</div></div></section><section class="card"><h2>Adversarial self-test</h2><div class="sub">Protected simulated traffic only. These IPs never reach your sites or live request table.</div><div class="actions"><button class="btn btn-ghost" id="selfTest" type="button">Run hidden-indicator test</button></div><div id="selfTestOut" class="sub">No test run yet.</div></section>
<section class="card"><h2>Threat feeds</h2><div class="sub"><span id="idxmeta">Polled every 30 minutes · feed hits are one signal, not the only defense · IPv6 is marked separately</span></div><div class="tw"><table id="tFeeds"></table></div></section>
<section class="card"><h2>Top offenders</h2><div class="sub">IPs that were challenged or blocked most</div><div class="tw"><table id="tTop"></table></div></section>
<section class="card"><h2>IP intelligence</h2><div class="sub">Network owner and approximate IP geolocation. City and country are estimates from Cloudflare, not a physical address.</div><div class="tw"><table id="tIntel"></table></div></section>
<section class="card"><h2>Recent requests</h2><div class="sub">Latest 150 scored requests</div><div class="chips" id="chips" role="group" aria-label="Filter by decision"></div><div class="tw" style="max-height:560px;overflow:auto"><table id="tRecent"></table></div></section>
</main>
<div id="ipModal" class="modal" hidden role="dialog" aria-modal="true" aria-labelledby="ipModalTitle"><div class="modalbox"><div class="modalhead"><div><div class="muted">IP intelligence</div><h2 id="ipModalTitle" class="mono">Loading…</h2></div><button class="btn" id="ipClose" type="button">Close</button></div><div id="ipModalBody"><div class="empty">Loading IP intelligence…</div></div></div></div>
<script>
var css=getComputedStyle(document.documentElement);function cv(n){return css.getPropertyValue(n).trim()}
var COL={allow:cv("--allow"),pass:cv("--pass"),challenge:cv("--challenge"),block:cv("--block"),verified:cv("--verified"),decoy:cv("--decoy"),error:cv("--error"),"rate-limit":cv("--rate-limit"),reject:cv("--reject"),"legacy-allow":cv("--legacy-allow")};
var LBL={allow:"Allowed",pass:"Passed",challenge:"Challenged",block:"Blocked",verified:"Solved challenge",decoy:"Decoy served",error:"Gateway error","rate-limit":"Rate limited",reject:"Rejected","legacy-allow":"Earlier allowed"};
if(typeof Chart!=="undefined"){Chart.defaults.font.family="Inter, system-ui, sans-serif";Chart.defaults.font.size=12;Chart.defaults.color=cv("--ink3");Chart.defaults.borderColor=cv("--grid");Chart.defaults.plugins.legend.display=false;Chart.defaults.maintainAspectRatio=false;Chart.defaults.animation={duration:300};}
var charts={},range="24h",filter="all",last=null;
function esc(s){return String(s==null?"":s).replace(/[&<>"]/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]})}
function fmt(n){return Math.round(n||0).toLocaleString()}
function ago(t){if(!t)return"never";var m=Math.round((Date.now()-t)/60000);if(m<1)return"just now";if(m<60)return m+"m ago";var h=Math.round(m/60);return h<48?h+"h ago":Math.round(h/24)+"d ago"}
function chart(id,cfg){
  var el=document.getElementById(id);if(!el)return;
  var box=el.parentElement||el,rect=box.getBoundingClientRect(),w=Math.max(260,Math.floor(rect.width||640)),h=Math.max(160,Math.floor(rect.height||240)),dpr=window.devicePixelRatio||1;
  el.width=w*dpr;el.height=h*dpr;el.style.width="100%";el.style.height="100%";
  var ctx=el.getContext("2d");ctx.setTransform(dpr,0,0,dpr,0,0);ctx.clearRect(0,0,w,h);
  var ink=cv("--ink3"),grid=cv("--grid"),labels=(cfg.data&&cfg.data.labels)||[],sets=(cfg.data&&cfg.data.datasets)||[],opts=cfg.options||{};
  function color(v,i){return Array.isArray(v)?(v[i%v.length]||COL.pass):(v||COL.pass)}
  function short(v,n){v=String(v==null?"":v);return v.length>n?v.slice(0,n-1)+"…":v}
  function font(size,weight){ctx.font=(weight||"400")+" "+size+"px Inter,system-ui,sans-serif"}
  function noData(){font(12);ctx.fillStyle=ink;ctx.textAlign="center";ctx.fillText("No data in this range",w/2,h/2)}
  if(!labels.length){noData();charts[id]=cfg;return}
  if(cfg.type==="doughnut"){
    var total=sets[0]?(sets[0].data||[]).reduce(function(a,v){return a+(Number(v)||0)},0):0;
    if(!total){noData();charts[id]=cfg;return}
    var cx=w/2,cy=h/2,radius=Math.min(w,h)*.34,inner=radius*.62,start=-Math.PI/2;
    (sets[0].data||[]).forEach(function(v,i){var val=Number(v)||0,ang=val/total*Math.PI*2;ctx.beginPath();ctx.moveTo(cx,cy);ctx.arc(cx,cy,radius,start,start+ang);ctx.closePath();ctx.fillStyle=color(sets[0].backgroundColor,i);ctx.fill();start+=ang});
    ctx.globalCompositeOperation="destination-out";ctx.beginPath();ctx.arc(cx,cy,inner,0,Math.PI*2);ctx.fill();ctx.globalCompositeOperation="source-over";
    ctx.fillStyle=ink;ctx.textAlign="center";font(20,"600");ctx.fillText(fmt(total),cx,cy+3);font(11);ctx.fillText("requests",cx,cy+20);
    charts[id]=cfg;return
  }
  var horiz=opts.indexAxis==="y",stacked=!!(opts.scales&&opts.scales.x&&opts.scales.x.stacked),left=horiz?138:42,right=14,top=12,bottom=horiz?20:42,pw=Math.max(1,w-left-right),ph=Math.max(1,h-top-bottom);
  var max=0,i,j;
  for(i=0;i<labels.length;i++){var sum=0;for(j=0;j<sets.length;j++){var val=Number((sets[j].data||[])[i])||0;sum+=stacked?val:val;max=stacked?Math.max(max,sum):Math.max(max,val)}}
  max=Math.max(1,max);var step=max<=10?1:max<=50?5:max<=200?20:Math.ceil(max/5/10)*10;max=Math.ceil(max/step)*step;
  ctx.strokeStyle=grid;ctx.fillStyle=ink;ctx.lineWidth=1;font(10);
  for(i=0;i<=4;i++){var tick=max*i/4;if(horiz){var x=left+pw*i/4;ctx.beginPath();ctx.moveTo(x,top);ctx.lineTo(x,top+ph);ctx.stroke();ctx.textAlign="center";ctx.fillText(fmt(tick),x,h-4)}else{var y=top+ph-ph*i/4;ctx.beginPath();ctx.moveTo(left,y);ctx.lineTo(left+pw,y);ctx.stroke();ctx.textAlign="right";ctx.fillText(fmt(tick),left-7,y+3)}}
  if(horiz){
    var row=ph/labels.length,bh=Math.min(22,row*.62);
    labels.forEach(function(label,ii){var y=top+ii*row+(row-bh)/2,base=left;
      ctx.textAlign="right";ctx.fillStyle=ink;ctx.fillText(short(label,20),left-8,y+bh*.72);
      sets.forEach(function(ds,si){var val=Number((ds.data||[])[ii])||0,bar=pw*val/max;if(stacked||si===0){ctx.fillStyle=color(ds.backgroundColor,ii);ctx.fillRect(base,y,bar,bh);if(stacked)base+=bar}else{var groupW=pw/labels.length*.7/sets.length;ctx.fillStyle=color(ds.backgroundColor,ii);ctx.fillRect(left+ii*row+row*.15+si*groupW,y,Math.max(1,groupW-2),bh)}});
    });
  }else{
    var colW=pw/labels.length,barW=Math.min(26,colW*.72/(stacked?1:Math.max(1,sets.length)));
    labels.forEach(function(label,ii){var x=left+ii*colW+colW/2,base=top+ph;
      ctx.textAlign="center";ctx.fillStyle=ink;ctx.fillText(short(label,12),x,h-18);
      sets.forEach(function(ds,si){var val=Number((ds.data||[])[ii])||0,bh=ph*val/max,bx=stacked?x-barW/2:x-(sets.length*barW)/2+si*barW;ctx.fillStyle=color(ds.backgroundColor,ii);ctx.fillRect(bx,base-bh,Math.max(1,barW-2),bh);if(stacked)base-=bh});
    });
  }
  charts[id]=cfg;
}function hbar(id,rows,label){var labels=rows.map(function(r){return r.k||"(unknown)"});chart(id,{type:"bar",data:{labels:labels,datasets:[{label:"Challenged + blocked",data:rows.map(function(r){return r.bad||0}),backgroundColor:COL.block,borderRadius:3,maxBarThickness:18},{label:"Other outcomes",data:rows.map(function(r){return (r.n||0)-(r.bad||0)}),backgroundColor:COL.allow,borderRadius:3,maxBarThickness:18}]},options:{indexAxis:"y",plugins:{tooltip:{mode:"index",intersect:false}},scales:{x:{stacked:true,grid:{color:cv("--grid")},ticks:{precision:0}},y:{stacked:true,grid:{display:false},ticks:{callback:function(v){var s=this.getLabelForValue(v);return s.length>22?s.slice(0,21)+"…":s}}}}}})}
function render(d){
 last=d;var by={};d.byAction.forEach(function(r){by[r.action]=r.n});var cf=d.cfEdge||{};
 var tot=["allow","pass","challenge","block","decoy","error","rate-limit","reject","legacy-allow"].reduce(function(a,k){return a+(by[k]||0)},0);
 var feeds=Object.values(d.feeds),live=feeds.filter(function(f){return f.ok}).length,ips=(d.meta&&d.meta.uniqueIps)||feeds.reduce(function(a,f){return a+(f.ips||0)},0);
 var solve=(by.challenge||0)?Math.round(100*(by.verified||0)/(by.challenge||0))+"%":"–";
 var K=[["Requests",fmt(tot),d.range==="7d"?"last 7 days":"last 24 hours"],["Allowed decision",fmt((by.allow||0)+(by.pass||0)),fmt(by["legacy-allow"]||0)+" earlier allowed · origin unknown"],["Earlier allowed",fmt(by["legacy-allow"]||0),"Historical records · origin unknown"],["Challenged",fmt(by.challenge),"solve rate "+solve],["Blocked",fmt(by.block),tot?(100*(by.block||0)/tot).toFixed(1)+"% of traffic":""],["Decoy responses",fmt(by.decoy),"Local response; no origin access"],["Gateway errors",fmt(by.error),"Requests stopped on inspection failure"],["Rate limited",fmt(by["rate-limit"]),"HTTP 429"],["Gateway mitigated",fmt((by.block||0)+(by.challenge||0)+(by["rate-limit"]||0)+(by.reject||0)),"Blocked · challenged · limited · rejected"],["Cloudflare edge mitigated",fmt(cf.mitigated||0),cf.configured&&cf.ok?fmt(cf.events||0)+" edge security events":"API unavailable"],["Unique IPs",fmt(d.totals.ips),"avg score "+(d.totals.avg!=null?Math.round(d.totals.avg):"–")],["Feeds live",live+" / "+feeds.length,fmt(ips)+" unique IPs tracked"]];
 document.getElementById("kpis").innerHTML=K.map(function(k){return '<div class="kpi"><div class="l">'+k[0]+'</div><div class="v">'+k[1]+'</div><div class="s">'+k[2]+'</div></div>'}).join("");
 var cfEl=document.getElementById("cfEdgeSummary");if(cfEl){if(!cf.configured){cfEl.innerHTML='<div class="empty">Cloudflare API is not connected.</div>'}else if(!cf.ok){cfEl.innerHTML='<div class="empty">Cloudflare data could not be loaded: '+esc(cf.error||"unknown error")+'</div>'}else{var cfName=function(k){return String(k||"unknown").replace(/_/g," ").replace(/\b\w/g,function(x){return x.toUpperCase()})};var cfActions=(cf.actions||[]).map(function(x){return '<div class="detailbox"><h3>'+esc(cfName(x.k))+'</h3><div class="big">'+fmt(x.n)+'</div><p>Cloudflare events</p></div>'}).join("");var cfSources=(cf.sources||[]).slice(0,4).map(function(x){return esc(x.k)+" "+fmt(x.n)}).join(" · ")||"No source data";cfEl.innerHTML='<div class="detailbox"><h3>Mitigated at Cloudflare</h3><div class="big">'+fmt(cf.mitigated)+'</div><p>Blocked or challenged before/at the edge</p></div><div class="detailbox"><h3>All edge security events</h3><div class="big">'+fmt(cf.events)+'</div><p>Across '+fmt(cf.zones)+' zones · updated '+ago(cf.checkedAt)+'</p></div><div class="detailbox"><h3>Top sources</h3><p>'+cfSources+'</p></div>'+cfActions}}
 var ff=d.cfForensics||{},fe=document.getElementById("cfForensicsSummary");if(fe){if(!ff.configured){fe.innerHTML='<div class="empty">Cloudflare API is not connected.</div>'}else if(!ff.ok){fe.innerHTML='<div class="empty">Cloudflare request data could not be loaded.</div>'}else{var frows=(ff.topIps||[]).slice(0,20).map(function(x){var hosts=(x.hosts||[]).map(function(v){return esc(v.k)}).join(", ")||"—",paths=(x.paths||[]).map(function(v){return esc(v.k)}).join(", ")||"—",actions=(x.actions||[]).map(function(v){return esc(v.k)}).join(", ")||"—";return '<tr><td class="mono"><button class="iplink" data-ip="'+esc(x.ip)+'">'+esc(x.ip)+'</button></td><td class="mono">'+fmt(x.n)+'</td><td><span class="pill '+(x.mitigated?"p-block":"p-allow")+'">'+fmt(x.mitigated||0)+'</span></td><td>'+esc(x.country||"—")+'</td><td><span class="mono">AS'+esc(x.asn||"—")+'</span><br><span class="muted trunc">'+esc(x.asorg||"owner unavailable")+'</span></td><td class="mono">'+esc(x.colo||"—")+'</td><td class="trunc">'+paths+'</td><td class="trunc">'+actions+'</td></tr>'}).join("");var fpaths=(ff.topPaths||[]).slice(0,6).map(function(x){return esc(x.k)+" "+fmt(x.n)}).join(" · ")||"No path data";var fcountries=(ff.topCountries||[]).slice(0,6).map(function(x){return esc(x.k)+" "+fmt(x.n)}).join(" · ")||"No country data";fe.innerHTML='<div class="detailgrid"><div class="detailbox"><h3>Cloudflare requests</h3><div class="big">'+fmt(ff.events)+'</div><p>Requests grouped by IP, host, and path</p></div><div class="detailbox"><h3>Cloudflare mitigations</h3><div class="big">'+fmt(ff.attackEvents)+'</div><p>Firewall events in the last 24 hours</p></div><div class="detailbox"><h3>Top countries</h3><p>'+fcountries+'</p></div><div class="detailbox"><h3>Top paths</h3><p>'+fpaths+'</p></div></div><div class="tw"><table><tr><th>IP</th><th>Requests</th><th>Mitigated</th><th>Country</th><th>Network owner</th><th>Edge</th><th>Paths</th><th>Cloudflare action</th></tr>'+(frows||'<tr><td colspan="8" class="empty">No Cloudflare request data in this range.</td></tr>')+'</table></div><p class="muted">'+fmt(ff.availableZones)+' zones available · '+fmt(ff.skippedZones)+' skipped by Cloudflare permissions. Click an IP for city, owner, threat feeds, exposure, and AI analysis.</p>'}}
 var n=d.range==="7d"?28:24,b=d.bucket,end=Math.floor(d.now/b)*b,labels=[],idx={};
 for(var i=n-1;i>=0;i--){var t=end-i*b;idx[t]=labels.length;var dt=new Date(t);labels.push(d.range==="7d"?dt.toLocaleDateString([], {weekday:"short"})+" "+dt.getHours()+":00":dt.getHours()+":00")}
 var ser={allow:[],pass:[],challenge:[],block:[],decoy:[],error:[],"rate-limit":[],reject:[],"legacy-allow":[]};Object.keys(ser).forEach(function(k){ser[k]=labels.map(function(){return 0})});
 d.series.forEach(function(r){if(idx[r.b]!=null&&ser[r.action])ser[r.action][idx[r.b]]=r.n});
 document.getElementById("tsub").textContent="Requests by gateway decision, per "+(d.range==="7d"?"6 hours":"hour");
 chart("cSeries",{type:"bar",data:{labels:labels,datasets:["allow","pass","challenge","block","decoy","error","rate-limit","reject","legacy-allow"].map(function(k){return{label:LBL[k],data:ser[k],backgroundColor:COL[k],borderRadius:2,maxBarThickness:22}})},options:{plugins:{tooltip:{mode:"index",intersect:false}},scales:{x:{stacked:true,grid:{display:false},ticks:{maxRotation:0,autoSkip:true,maxTicksLimit:12}},y:{stacked:true,beginAtZero:true,ticks:{precision:0}}}}});
 var dk=["allow","pass","challenge","block","decoy","error","rate-limit","reject","legacy-allow"].filter(function(k){return by[k]});
 document.getElementById("dLegend").innerHTML=dk.map(function(k){return '<span><i style="background:'+COL[k]+'"></i>'+LBL[k]+' '+(tot?Math.round(100*by[k]/tot):0)+'%</span>'}).join("");
 chart("cDecision",{type:"doughnut",data:{labels:dk.map(function(k){return LBL[k]}),datasets:[{data:dk.map(function(k){return by[k]}),backgroundColor:dk.map(function(k){return COL[k]}),borderColor:cv("--card"),borderWidth:2}]},options:{cutout:"62%"}});
 var hb={};d.hist.forEach(function(r){hb[r.b]=r.n});var hl=[0,10,20,30,40,50,60,70,80,90];
 chart("cHist",{type:"bar",data:{labels:hl.map(function(x){return x+"–"+(x+9)}),datasets:[{data:hl.map(function(x){return hb[x]||0}),backgroundColor:hl.map(function(x){return x>=70?COL.block:x>=40?COL.challenge:COL.allow}),borderRadius:3,maxBarThickness:28}]},options:{scales:{x:{grid:{display:false}},y:{beginAtZero:true,ticks:{precision:0}}}}});
 chart("cSignals",{type:"bar",data:{labels:d.signals.map(function(s){return s.k}),datasets:[{data:d.signals.map(function(s){return s.n}),backgroundColor:COL.pass,borderRadius:3,maxBarThickness:16}]},options:{indexAxis:"y",scales:{x:{beginAtZero:true,ticks:{precision:0}},y:{grid:{display:false},ticks:{callback:function(v){var s=this.getLabelForValue(v);return s.length>24?s.slice(0,23)+"…":s}}}}}});
 hbar("cCountry",d.countries);hbar("cNet",d.networks);hbar("cHost",d.hosts);
 var fr=Object.entries(d.feeds).sort(function(a,b){return b[1].weight-a[1].weight||((b[1].ips||0)-(a[1].ips||0))});
 document.getElementById("tFeeds").innerHTML='<tr><th>Feed</th><th>Type</th><th>Weight</th><th>Status</th><th>Ranges</th><th>IPs covered</th><th>Last poll</th><th>Fetch</th></tr>'+(fr.length?fr.map(function(e){var f=e[1];return '<tr><td>'+esc(f.name)+'</td><td class="muted">'+esc(f.cat||'')+'</td><td class="mono">+'+f.weight+'</td><td>'+(f.ok?'<span class="pill p-allow">Live</span>':(f.stale?'<span class="pill p-challenge">Using last good copy</span>':'<span class="pill p-block">Error</span>')+' <span class="muted">'+esc(f.error)+'</span>')+'</td><td class="mono">'+fmt(f.ranges)+'</td><td class="mono">'+fmt(f.ips)+'</td><td>'+ago(f.fetchedAt)+'</td><td class="mono">'+(f.ms!=null?f.ms+" ms":"–")+'</td></tr>'}).join(""):'<tr><td colspan="8" class="empty">No feed data yet — press “Poll feeds now”.</td></tr>');
 document.getElementById("tTop").innerHTML='<tr><th>IP</th><th>Country</th><th>Network</th><th>Hits</th><th>Max score</th><th>Last seen</th></tr>'+(d.topIps.length?d.topIps.map(function(r){return '<tr><td class="mono"><button class="iplink" data-ip="'+esc(r.ip)+'">'+esc(r.ip)+'</button></td><td>'+esc(r.country)+'</td><td class="trunc">'+esc(r.asorg)+'</td><td class="mono">'+fmt(r.n)+'</td><td><span class="pill '+(r.s>=70?"p-block":"p-challenge")+'">'+r.s+'</span></td><td>'+ago(r.last)+'</td></tr>'}).join(""):'<tr><td colspan="6" class="empty">Nothing challenged or blocked in this range.</td></tr>');
 document.getElementById("tIntel").innerHTML='<tr><th>IP</th><th>Network owner</th><th>Approx. location</th><th>Coordinates</th><th>Cloudflare edge</th><th>Mitigation source</th><th>Hits</th><th>Max score</th><th>Last seen</th></tr>'+(d.ipProfiles&&d.ipProfiles.length?d.ipProfiles.map(function(r){return '<tr><td class="mono"><button class="iplink" data-ip="'+esc(r.ip)+'">'+esc(r.ip)+'</button></td><td><span class="mono">AS'+(r.asn||"—")+'</span><br><span class="trunc">'+esc(ownerText(r))+'</span></td><td>'+esc(locationText(r))+'</td><td class="mono">'+coordText(r)+'</td><td class="mono">'+esc(r.colo||"—")+'</td><td class="trunc">'+esc(r.mitigations||"No mitigation recorded")+'</td><td class="mono">'+fmt(r.n)+' <span class="muted">('+fmt(r.bad)+' mitigated)</span></td><td><span class="pill '+(r.max_score>=70?"p-block":r.max_score>=40?"p-challenge":"p-allow")+'">'+(r.max_score==null?"—":r.max_score)+'</span></td><td>'+ago(r.last)+'</td></tr>'}).join(""):'<tr><td colspan="9" class="empty">No IP intelligence data yet.</td></tr>');
 var counts={all:d.recent.length};d.recent.forEach(function(r){counts[r.action]=(counts[r.action]||0)+1});
 document.getElementById("chips").innerHTML=["all","allow","pass","challenge","verified","block","decoy","error","rate-limit","reject","legacy-allow"].filter(function(k){return k==="all"||counts[k]}).map(function(k){return '<button data-f="'+k+'" aria-pressed="'+(filter===k)+'">'+(k==="all"?"All":LBL[k])+' '+(counts[k]||0)+'</button>'}).join("");
 var rows=d.recent.filter(function(r){return filter==="all"||r.action===filter});
 document.getElementById("tRecent").innerHTML='<tr><th>When</th><th>Decision</th><th>Score</th><th>T/A/B/C</th><th>IP</th><th>Country</th><th>Network</th><th>Request</th><th>Signals</th></tr>'+(rows.length?rows.map(function(r){return '<tr><td style="white-space:nowrap">'+ago(r.ts)+'</td><td><span class="pill p-'+r.action+'">'+(LBL[r.action]||r.action)+'</span></td><td class="mono">'+r.score+'</td><td class="mono">'+(r.threat_score||0)+'/'+(r.automation_score||0)+'/'+(r.behavior_score||0)+'/'+(r.confidence||0)+'</td><td class="mono"><button class="iplink" data-ip="'+esc(r.ip)+'">'+esc(r.ip)+'</button></td><td>'+esc(r.country)+'</td><td class="trunc" style="max-width:180px">'+esc(r.asorg)+'</td><td class="mono trunc">'+esc(r.host+r.path)+'</td><td class="muted trunc">'+esc(r.action==="legacy-allow"?"Earlier allowed · origin unknown"+(r.reasons?" · "+r.reasons:""):r.reasons||"—")+'</td></tr>'}).join(""):'<tr><td colspan="9" class="empty">No requests yet.</td></tr>');
 var ws=d.wafSync;var wafTxt=ws?(" · WAF list: "+fmt(ws.items)+" IPs/ranges ("+fmt(ws.offenders)+" repeat offenders)"+(ws.ok===false?" · sync error":"")+" · synced "+ago(ws.at)):"";var lnTxt=d.learn?(fmt(d.learn.badNets)+" bad networks · "+fmt(d.learn.asnRep)+" network reputations · "+fmt(d.learn.badIps)+" learned IPs · "):"";var srcTxt=d.source?" · stats: "+(String(d.source).indexOf("analytics")===0?"Analytics Engine":"D1"):"";
 if(d.meta&&d.meta.segments){document.getElementById("idxmeta").textContent=(wafTxt?wafTxt.slice(3)+" · ":"")+lnTxt+"Polled every 30 minutes · "+fmt(d.meta.segments)+" merged IPv4 ranges · "+fmt(d.meta.ipv6Ranges||0)+" IPv6 ranges · rebuilt "+ago(d.meta.builtAt)}
 document.getElementById("upd").textContent="Updated "+new Date().toLocaleTimeString([], {hour:"numeric",minute:"2-digit"});
}
function locationText(r){var a=[r.city,r.region_code||r.region,r.country].filter(Boolean);return a.length?a.join(", "):"Unknown location"}
function ownerText(r){return r.asorg||(r.asn?"AS"+r.asn:"Unknown network")}
function coordText(r){return typeof r.latitude==="number"&&typeof r.longitude==="number"?r.latitude.toFixed(2)+", "+r.longitude.toFixed(2):"—"}

function detail(v){return esc(v==null||v===""?"—":v)}
function plainIpAnalysis(d){
  var s=d.summary||{},c=d.cloudflare||{},x=d.external||{},g=x.geo||{},sec=g.security||{},b=d.behavior||{},lt=d.localThreatIntel||{},score=Number(s.maxScore||0),threat=Number(s.threatScore||0),auto=Number(s.automationScore||0),beh=Number(s.behaviorScore||0),parts=[];
  if(threat>=70)parts.push("Threat intelligence contributed the strongest risk signal.");
  else if(threat>0)parts.push("Threat signals were found, including "+threat+" threat points.");
  if(auto>0)parts.push("Automation signals contributed "+auto+" points.");
  if(beh>0)parts.push("The request pattern contributed "+beh+" behavior points.");
  var flags=[];["proxy","vpn","tor","hosting","bot","crawler"].forEach(function(k){if(sec[k])flags.push(k.toUpperCase())});
  if(flags.length)parts.push("External intelligence flagged "+flags.join(", ")+".");
  if(lt.sources)parts.push("It matched "+lt.sources+" independent local intelligence source(s).");
  if(!parts.length)parts.push("No strong threat, automation, or abnormal-behavior signal was recorded for the observed requests.");
  var title=score>=70?"High threat score":score>=40?"Suspicious signals":"Low risk in observed traffic";
  var text=parts.join(" ")+" Observed "+fmt(s.hits||0)+" request(s) from "+(c.asorg||g.isp||"this network")+".";
  if(s.mitigated)text+=" Threat Gateway challenged or blocked "+fmt(s.mitigated)+" of them.";
  var legacy=(d.events||[]).filter(function(e){return e.action==="legacy-allow"}).length;if(legacy)text+=" "+fmt(legacy)+" earlier allowed record(s) have unknown origin contact.";
  return {title:title,text:text};
}
function renderIpDetail(d){
  var c=d.breakdown||d.cloudflare||{},s=d.summary||{},x=d.external||{},g=x.geo||{},r=x.rdap||{},n=x.internetdb||{},tf=x.threatfox||{},lt=d.localThreatIntel||{},matches=lt.matches||[],tfMatches=tf.matches||[];
  var tfHtml=tfMatches.length?tfMatches.map(function(m){return '<li>'+esc(m.ioc||"IOC")+' · '+esc(m.malware||m.threatType||"ThreatFox match")+'</li>'}).join(""):'<li>No exact ThreatFox match</li>';
  var sec=(g.security||{}),behavior=d.behavior||{},summary=d.summary||{},secFlags=[]; ["vpn","proxy","tor","bot","crawler","hosting"].forEach(function(k){if(sec[k])secFlags.push(k.toUpperCase())}); var secHtml=secFlags.length?secFlags.join(", "):"No proxy/VPN/Tor flags reported"; var behaviorHtml='<div class="detailbox"><h3>Behavior signals</h3><p>Stored requests: '+fmt(behavior.requests||0)+'</p><p>Unique paths: '+fmt(behavior.uniquePaths||0)+'</p><p>Probe/exploit paths: '+fmt(behavior.probeRequests||0)+'</p><p>Threat max: '+fmt(summary.threatScore||0)+' · Automation max: '+fmt(summary.automationScore||0)+' · Behavior max: '+fmt(summary.behaviorScore||0)+'</p><p>Confidence max: '+fmt(summary.confidence||0)+'%</p><p>External flags: '+esc(secHtml)+'</p></div>';
  var feedHtml=matches.length?matches.map(function(f){return '<span class="pill p-block">'+esc(f.name)+' +'+f.weight+'</span>'}).join(" "):'<span class="muted">No local feed match for this IP</span>';
  var ports=(n.ports||[]).map(function(p){return '<span class="pill p-challenge">'+esc(p)+'</span>'}).join(" ")||'<span class="muted">No ports reported</span>';
  var hosts=(n.hostnames||[]).map(function(h){return '<li>'+esc(h)+'</li>'}).join("")||'<li>None reported</li>';
  var vulns=(n.vulns||[]).map(function(v){return '<li>'+esc(v)+'</li>'}).join("")||'<li>None reported</li>';
  var analysis=plainIpAnalysis(d);
  var events=d.events||[];
  return '<div class="detailbox"><h3>AI security analysis</h3><div id="aiAnalysis" class="ai-skeleton"><span>Reading signals…</span></div><p class="muted">Workers AI is writing a short explanation from the stored security signals.</p></div><div class="card"><h2>False-positive controls</h2><p class="muted">Temporary overrides expire automatically.</p><div class="actions"><button class="btn btn-ghost overrideBtn" data-ip="'+esc(d.ip)+'" data-action="allow" data-ttl="900">Allow 15 min</button><button class="btn btn-ghost overrideBtn" data-ip="'+esc(d.ip)+'" data-action="allow" data-ttl="3600">Allow 1 hour</button><button class="btn btn-ghost overrideBtn" data-ip="'+esc(d.ip)+'" data-action="block" data-ttl="86400">Block 24 hours</button><button class="btn btn-ghost overrideBtn" data-ip="'+esc(d.ip)+'" data-action="block" data-ttl="0">Ban permanently</button></div><p id="overrideMsg" class="muted"></p></div><div class="detailgrid"><div class="detailbox"><h3>Decision history</h3><div class="big">'+fmt(s.hits)+'</div><p>'+fmt(s.mitigated)+' challenged or blocked · max score '+detail(s.maxScore)+'</p><p>Last seen '+ago(s.last)+'</p></div><div class="detailbox"><h3>Location (Cloudflare / IPWho.is)</h3><p>'+detail(c.city)+', '+detail(c.region)+', '+detail(c.country)+'</p><p>Edge '+detail(c.colo)+' · '+detail(c.timezone)+'</p><p>Coordinates '+(typeof c.latitude==="number"&&typeof c.longitude==="number"?c.latitude.toFixed(4)+", "+c.longitude.toFixed(4):"—")+'</p></div><div class="detailbox"><h3>Network ownership</h3><p class="big">AS'+detail(c.asn)+'</p><p>'+detail(c.asorg)+'</p><p>RDAP '+detail(r.name||r.handle)+'</p></div><div class="detailbox"><h3>Threat feeds</h3><div class="big">'+fmt(lt.score)+'</div><p>Local feed score · confidence '+fmt(lt.confidence)+'% · '+fmt(lt.sources)+' independent feed(s)</p><div class="sourcebar">'+feedHtml+'</div></div></div><div class="detailgrid">'+behaviorHtml+'<div class="detailbox"><h3>ThreatFox</h3><div class="big">'+fmt(tf.matchCount||tfMatches.length)+'</div><p>'+esc(tf.status||"not checked")+'</p><ul class="detaillist">'+tfHtml+'</ul></div><div class="detailbox"><h3>Independent geolocation</h3><p>'+detail(g.city)+', '+detail(g.region)+', '+detail(g.country)+'</p><p>'+detail(g.isp)+' · AS'+detail(g.asn)+'</p><p>'+detail(g.timezone)+'</p></div><div class="detailbox"><h3>Internet exposure</h3><p>Ports: '+ports+'</p><p>Tags: '+detail((n.tags||[]).join(", "))+'</p><p>CPEs: '+fmt((n.cpes||[]).length)+' · vulnerabilities: '+fmt((n.vulns||[]).length)+'</p></div><div class="detailbox"><h3>RDAP network block</h3><p>'+detail(r.startAddress)+' – '+detail(r.endAddress)+'</p><p>Country '+detail(r.country)+' · IP version '+detail(r.ipVersion)+'</p><p>'+detail((r.entities||[]).map(function(e){return e.name||e.handle}).filter(Boolean).join(", "))+'</p></div></div><div class="detailgrid"><div class="detailbox"><h3>Observed hostnames</h3><ul class="detaillist">'+hosts+'</ul></div><div class="detailbox"><h3>Reported vulnerabilities</h3><ul class="detaillist">'+vulns+'</ul></div></div><section class="card"><h2>Recent requests from this IP</h2><div class="detailtable"><table><tr><th>When</th><th>Decision</th><th>Score</th><th>T/A/B/C</th><th>Host/path</th><th>Signals</th><th>Mitigation</th></tr>'+(events.length?events.map(function(e){return '<tr><td>'+ago(e.ts)+'</td><td><span class="pill p-'+esc(e.action)+'">'+esc(e.action)+'</span></td><td class="mono">'+detail(e.score)+'</td><td class="mono">'+detail(e.threat_score||0)+'/'+detail(e.automation_score||0)+'/'+detail(e.behavior_score||0)+'/'+detail(e.confidence||0)+'</td><td class="mono trunc">'+esc(e.host+e.path)+'</td><td class="muted trunc">'+esc(e.reasons)+'</td><td>'+esc(e.mitigation_source||"—")+'</td></tr>'}).join(""):'<tr><td colspan="6" class="empty">No stored requests for this IP.</td></tr>')+'</table></div></section><p class="muted">External data is cached for six hours. IP geolocation is approximate; open ports are recent observations, not proof that a service is currently exposed.</p>';
}
function setIpOverride(ip, action, ttl) {
  return fetch("/api/override", { method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify({ ip, action, ttl }) }).then(function(r){ return r.json().then(function(x){ if(!r.ok) throw new Error(x.error || "HTTP " + r.status); return x; }); });
}

function typeAiText(el,text,source){
  el.className="";el.textContent="";var i=0;
  function tick(){el.textContent=text.slice(0,i);if(i<text.length){i++;setTimeout(tick,14)}else{var p=document.createElement("p");p.className="muted";p.textContent="Generated by "+source;el.parentNode.appendChild(p)}}
  tick();
}
function startAiAnalysis(d){
  var el=document.getElementById("aiAnalysis");if(!el)return;
  var x=d.external||{},g=x.geo||{},sec=g.security||{},flags=[];["proxy","vpn","tor","hosting","bot","crawler"].forEach(function(k){if(sec[k])flags.push(k.toUpperCase())});
  var events=d.events||[],reasons=[];events.forEach(function(e){if(e.reasons&&reasons.indexOf(e.reasons)<0)reasons.push(e.reasons)});
  var s=d.summary||{};
  fetch("/api/ip-analysis",{method:"POST",credentials:"same-origin",headers:{"content-type":"application/json"},body:JSON.stringify({ip:d.ip,decision:(d.events&&d.events[0]&&(d.events[0].delivery||d.events[0].action))||"unknown",summary:s,network:(d.cloudflare&&d.cloudflare.asorg)||g.isp||"this network",flags:flags,reasons:reasons.slice(0,12)})}).then(function(r){return r.json().then(function(v){if(!r.ok)throw new Error(v.error||"HTTP "+r.status);return v})}).then(function(v){typeAiText(el,v.text||"No explanation returned.",v.source||"security analysis")}).catch(function(){var f=plainIpAnalysis(d);typeAiText(el,f.text,"signal summary")});
}
function openIp(ip){
  var modal=document.getElementById("ipModal"),body=document.getElementById("ipModalBody");
  document.getElementById("ipModalTitle").textContent=ip;body.innerHTML='<div class="empty">Loading '+esc(ip)+'…</div>';modal.hidden=false;
  fetch("/api/ip?ip="+encodeURIComponent(ip),{credentials:"same-origin"}).then(function(r){if(!r.ok)return r.json().then(function(x){throw new Error(x.error||"HTTP "+r.status)});return r.json()}).then(function(d){body.innerHTML=renderIpDetail(d);startAiAnalysis(d)}).catch(function(e){body.innerHTML='<div class="empty">Lookup failed: '+esc(e.message)+'</div>'});
}
function load(){return fetch("/api/stats?range="+range,{credentials:"same-origin"}).then(function(r){if(!r.ok)throw new Error("HTTP "+r.status);return r.json()}).then(render).catch(function(e){document.getElementById("upd").textContent="Load failed: "+e.message})}
document.querySelector(".seg").addEventListener("click",function(e){var b=e.target.closest("button");if(!b)return;range=b.dataset.r;document.querySelectorAll(".seg button").forEach(function(x){x.setAttribute("aria-pressed",x===b)});load()});
document.getElementById("chips").addEventListener("click",function(e){var b=e.target.closest("button");if(!b)return;filter=b.dataset.f;if(last)render(last)});
document.getElementById("poll").addEventListener("click",function(){var b=this;b.disabled=true;b.textContent="Polling…";fetch("/api/refresh",{method:"POST",credentials:"same-origin"}).then(load).finally(function(){b.disabled=false;b.textContent="Poll feeds now"})});
document.getElementById("smsTest").addEventListener("click",function(){var b=this;b.disabled=true;b.textContent="Sending…";fetch("/api/test-sms",{method:"POST",credentials:"same-origin"}).then(function(r){return r.json().then(function(x){if(!r.ok)throw new Error(x.error||"HTTP "+r.status);return x})}).then(function(){b.textContent="Test sent"}).catch(function(e){b.textContent="SMS failed";document.getElementById("upd").textContent=e.message}).finally(function(){setTimeout(function(){b.disabled=false;b.textContent="Send test SMS"},4000)})});
document.addEventListener("click",function(e){var b=e.target.closest(".iplink");if(b){e.preventDefault();openIp(b.dataset.ip)}if(e.target.id==="ipClose"||e.target===document.getElementById("ipModal"))document.getElementById("ipModal").hidden=true});
document.addEventListener("click",function(e){var o=e.target.closest(".overrideBtn");if(!o)return;e.preventDefault();var m=document.getElementById("overrideMsg");m.textContent="Saving…";setIpOverride(o.dataset.ip,o.dataset.action,Number(o.dataset.ttl)).then(function(x){m.textContent="Saved: "+x.action+(x.permanent?" permanently":" until "+new Date(x.expiresAt).toLocaleString())}).catch(function(err){m.textContent="Override failed: "+err.message})});
window.addEventListener("keydown",function(e){if(e.key==="Escape")document.getElementById("ipModal").hidden=true});
document.getElementById("selfTest").addEventListener("click",function(){var b=this,out=document.getElementById("selfTestOut");b.disabled=true;b.textContent="Testing…";out.textContent="Generating disguised bot and proxy cases…";fetch("/api/self-test",{method:"POST",credentials:"same-origin"}).then(function(r){return r.json().then(function(x){if(!r.ok)throw new Error(x.error||"HTTP "+r.status);return x})}).then(function(d){var s=d.summary,lines=["SIMULATED ONLY — "+s.passed+"/"+s.total+" passed","Bypasses: "+s.bypasses+" | False positives: "+s.falsePositives];d.results.forEach(function(r){lines.push(r.simulatedIp+" | "+r.label+" | expected "+r.expected+" | actual "+r.actual+(r.passed?" | PASS":" | GAP")+" | score "+r.score+" | T/A/B/C "+r.threat+"/"+r.automation+"/"+r.behavior+"/"+r.confidence+" | "+((r.reasons||[]).join(", ")||"—"))});out.textContent=lines.join(" | ")}).catch(function(e){out.textContent="Self-test failed: "+e.message}).finally(function(){b.disabled=false;b.textContent="Run hidden-indicator test"})});
load();setInterval(load,30000);var hm=/^#ip=(.+)/.exec(location.hash);if(hm)openIp(decodeURIComponent(hm[1]));
</script></body></html>`;

const DASH_MAIN_FIXES = [["fetch(\"/api/refresh\",{method:\"POST\",credentials:\"same-origin\"}).then(Q).finally","fetch(\"/api/refresh\",{method:\"POST\",credentials:\"same-origin\"}).then(function(r){if(!r.ok)throw Error(\"HTTP \"+r.status);return r}).then(function(r){return r.json()}).then(function(r){if(r.waf&&r.waf.ok===false)throw Error(\"WAF sync failed\");return Q()}).catch(function(e){s(\"upd\").textContent=\"Action failed: \"+e.message;s(\"livedot\").style.background=\"var(--red)\"}).finally"],[".then(function(){return _()}).then(Q).finally(function(){t.disabled=!1,t.textContent=\"Run a test attack\"})",".then(function(r){if(!r.ok)throw Error(\"HTTP \"+r.status);return r}).then(function(r){return r.json()}).then(function(v){if(!v.simulatedOnly)throw Error(\"Unexpected test result\");alert(\"Offline scanner checks: \"+v.summary.passed+\"/\"+v.summary.total+\" passed. No traffic or SMS sent.\");return _()}).then(Q).catch(function(e){s(\"upd\").textContent=\"Action failed: \"+e.message;s(\"livedot\").style.background=\"var(--red)\"}).finally(function(){t.disabled=!1,t.textContent=\"Run a test attack\"})"],["fetch(\"/api/drill?id=all\",{method:\"DELETE\",credentials:\"same-origin\"}).then(_).then(Q).finally","fetch(\"/api/drill?id=all\",{method:\"DELETE\",credentials:\"same-origin\"}).then(function(r){if(!r.ok)throw Error(\"HTTP \"+r.status);return r}).then(_).then(Q).catch(function(e){s(\"upd\").textContent=\"Action failed: \"+e.message;s(\"livedot\").style.background=\"var(--red)\"}).finally"],["}(t),P(t),Z(t),s(\"upd\").textContent=\"Live · updated \"","}(t),(function drawEdgePanel(data){try{let box=document.getElementById(\"edge-native-evidence\");if(!box){box=document.createElement(\"section\");box.id=\"edge-native-evidence\";box.style.cssText=\"margin:12px;padding:12px;border:1px solid currentColor;border-radius:8px\";document.body.prepend(box);}box.replaceChildren();const item=(v,tag=\"div\")=>{const n=document.createElement(tag);n.textContent=v;box.append(n)};item(\"Cloudflare edge forensics\",\"strong\");const c=data.cfForensics;if(!c?.ok){item(\"Edge forensics unavailable. Worker stats are separate.\");return;}const short=(n)=>Number(n||0).toLocaleString();item(\"HTTP observation window: \"+c.requestWindow+\" · \"+short(c.availableZones)+\"/\"+short(c.expectedZones)+\" zones\");item(\"Firewall mitigation window: \"+c.attackWindow+\" · \"+short(c.attackZones)+\"/\"+short(c.expectedZones)+\" zones\");if(c.attackZones)item(short(c.attackEvents)+\" block/challenge events estimated from returned edge rows. These are not unique IPs.\");if(c.partial)item(c.capped?\"Partial: at least one result reached the query cap.\":\"Partial coverage: at least one zone or dataset was unavailable.\");const edgeIps=(c.topIps||[]).filter(x=>Number(x.mitigated)>0&&x.ip).slice(0,6);if(edgeIps.length){item(\"Top sources in the returned mitigation rows:\");for(const x of edgeIps)item(x.ip+\" · \"+short(x.mitigated)+\" events\"+(x.country&&x.country!==\"unknown\"?\" · \"+x.country:\"\"));}}catch{}})(t),(function hourlyTable(data){const id=\"edge-hour-evidence\";let p=document.getElementById(id);if(!p){p=document.createElement(\"section\");p.id=id;p.style.cssText=\"margin:12px;padding:12px;border:1px solid currentColor;border-radius:8px\";document.body.prepend(p);}p.replaceChildren();function line(str,tag=\"div\"){const n=document.createElement(tag);n.textContent=str;p.append(n)}line(\"Completed Cloudflare event hours (UTC)\",\"strong\");const h=data.cfHourlyEdge;if(!h){line(\"No hourly dataset is available yet.\");return;}line(\"Partial means not every zone reported. Missing is not zero. Sampled hours are estimates.\");for(const r of h.rows.slice(-12).reverse()){line(new Date(r.bucket).toISOString().slice(5,16).replace(\"T\",\" \")+\" UTC · \"+(r.mitigations==null?\"missing\":r.mitigations+\" mitigations\"+(r.sampled?\" (sampled)\":\"\"))+\" · \"+r.zones+\"/\"+r.expectedZones+\" zones\");}})(t),P(t),Z(t),s(\"upd\").textContent=\"Live · updated \""],["return(t.cfHistory||[]).forEach(","return(t.cfHistoryKind===\"event-buckets\"?t.cfHistory||[]:[]).forEach("],["</span>Stopped by Cloudflare</span></div></div><svg id=\"traffic\"","</span>Cloudflare hourly chart unavailable</span></div></div><svg id=\"traffic\""],["+\"\\nStopped by Cloudflare: \"+d(e.edge[t])",""],["c=(l.allow||0)+(l.pass||0)+(l.verified||0)","c=(l.allow||0)+(l.pass||0)"],["[\"Total requests\",d(p),\"7d\"===t.range?\"in the last 7 days\":\"in the last 24 hours\",i,x]","[\"Worker requests\",d(p),(String(t.source||\"\").indexOf(\"d1\")===0?\"Incident store fallback · not all traffic · \":\"Worker analytics · \")+(\"7d\"===t.range?\"7 days\":\"24 hours\"),i,x]"],["\"edge data unavailable\":\"before reaching your sites\"","\"edge data unavailable\":m.partial?\"partial edge coverage\":\"edge events, separate from Worker\""],["e[t.ip]||\"block\"!==t.action&&\"challenge\"!==t.action||(e[t.ip]=t)","e[t.ip]||(\"block\"!==t.action&&\"challenge\"!==t.action)||(\"all\"!==y&&t.action!==y)||(e[t.ip]=t)"],["return!a||a.action===y","return!!a&&a.action===y"],["l(M(n.path?n:{action:\"block\",path:\"\",reasons:\"\"}))","l(n.action?M(n):\"Detailed decision unavailable in recent records\")"],["This simulates an attack on your sites and sends a real text message to your phone. Continue?","Run offline scanner fixtures? This sends no traffic or text messages."]];
const DASH_OUTCOME_FIXES = [["var s={allow:[],pass:[],challenge:[],block:[],verified:[]};", "var s={allow:[],pass:[],challenge:[],block:[],verified:[],decoy:[],error:[],\"rate-limit\":[],reject:[]};"], ["p=c+(l.challenge||0)+(l.block||0),", "p=c+(l.challenge||0)+(l.block||0)+(l.decoy||0)+(l.error||0)+(l[\"rate-limit\"]||0)+(l.reject||0),"], ["e.ser.allow[a]+e.ser.pass[a]+e.ser.verified[a]+e.ser.challenge[a]+e.ser.block[a]", "e.ser.allow[a]+e.ser.pass[a]+e.ser.challenge[a]+e.ser.block[a]+e.ser.decoy[a]+e.ser.error[a]+e.ser[\"rate-limit\"][a]+e.ser.reject[a]"], ["e.ser.allow[t]+e.ser.pass[t]+e.ser.verified[t]+e.ser.challenge[t]+e.ser.block[t]", "e.ser.allow[t]+e.ser.pass[t]+e.ser.challenge[t]+e.ser.block[t]+e.ser.decoy[t]+e.ser.error[t]+e.ser[\"rate-limit\"][t]+e.ser.reject[t]"], ["e.ser.allow[a]+e.ser.pass[a]+e.ser.verified[a]", "e.ser.allow[a]+e.ser.pass[a]"], ["[\"Let through\",d(c),c?\"looked like real people\":\"nothing yet\",r,k]", "[\"Allowed decision\",d(c),\"Decoys and errors counted separately\",r,k]"], ["{by:l,tot:p,blk:u,chl:f,good:c}", "{by:l,tot:p,blk:u,chl:f,good:c,decoy:l.decoy||0,error:l.error||0,limited:l[\"rate-limit\"]||0,rejected:l.reject||0}"], ["function M(t){var e=", "function M(t){if(t.action===\"decoy\")return \"Local decoy response · no origin access\";if(t.action===\"error\")return \"Gateway error · request stopped\";if(t.action===\"rate-limit\")return \"Route rate limit\";if(t.action===\"reject\")return \"Request rejected\";var e="], ["var S={b:\"Blocked\",c:\"Asked to verify\",a:\"Let through\"};", "var S={b:\"Blocked\",c:\"Asked to verify\",a:\"Allowed decision\",d:\"Decoy served\",e:\"Gateway error\",r:\"Rate limited\",j:\"Rejected\",u:\"Other outcome\"};"], ["s=\"block\"===(o=t.action)?\"b\":\"challenge\"===o?\"c\":\"a\",d=S[s]", "s=({block:\"b\",challenge:\"c\",allow:\"a\",pass:\"a\",decoy:\"d\",error:\"e\",\"rate-limit\":\"r\",reject:\"j\"})[o=t.action]||\"u\",d=S[s]"], ["s=[[e.ser.allow[t]+e.ser.pass[t]+e.ser.verified[t],r],[e.ser.challenge[t],n],[e.ser.block[t],a]];", "s=[[e.ser.allow[t]+e.ser.pass[t],r],[e.ser.challenge[t],n],[e.ser.block[t],a],[e.ser.decoy[t],\"#b79bea\"],[e.ser.error[t],\"#e7a66e\"],[e.ser[\"rate-limit\"][t],\"#e5c355\"],[e.ser.reject[t],\"#da8e9b\"]];"], ["\"\\nLet through: \"+d(s[0][0])+\"\\nAsked to verify: \"+d(s[1][0])+\"\\nBlocked: \"+d(s[2][0])", "\"\\nAllowed decision: \"+d(s[0][0])+\"\\nAsked to verify: \"+d(s[1][0])+\"\\nBlocked: \"+d(s[2][0])+\"\\nDecoy served: \"+d(s[3][0])+\"\\nGateway error: \"+d(s[4][0])+\"\\nRate limited: \"+d(s[5][0])+\"\\nRejected: \"+d(s[6][0])"], ["l=[t.blk,t.chl,t.good],p=[a,n,r];", "l=[t.blk,t.chl,t.good,t.decoy,t.error,t.limited,t.rejected],p=[a,n,r,\"#b79bea\",\"#e7a66e\",\"#e5c355\",\"#da8e9b\"];"], ["f=[[\"Blocked\",t.blk,a],[\"Asked to verify\",t.chl,n],[\"Let through\",t.good,r]];", "f=[[\"Blocked\",t.blk,a],[\"Asked to verify\",t.chl,n],[\"Allowed decision\",t.good,r],[\"Decoy served\",t.decoy,\"#b79bea\"],[\"Gateway error\",t.error,\"#e7a66e\"],[\"Rate limited\",t.limited,\"#e5c355\"],[\"Rejected\",t.rejected,\"#da8e9b\"]];"], ["</span>Let through</span>", "</span>Allowed decision</span>"], ["</span>Blocked</span><span>", "</span>Blocked</span><span><span class=\"dot\" style=\"background:#b79bea\"></span>Decoy</span><span><span class=\"dot\" style=\"background:#e7a66e\"></span>Error</span><span><span class=\"dot\" style=\"background:#e5c355\"></span>Rate limited</span><span><span class=\"dot\" style=\"background:#da8e9b\"></span>Rejected</span><span>"], ["id=\"ringl\" style=\"display:grid;gap:14px;flex:1;min-width:120px\"", "id=\"ringl\" style=\"display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;flex:1;min-width:120px\""], [".pill.a{background:color-mix(in oklch,var(--grn) 16%,transparent);color:var(--grn)}", ".pill.a{background:color-mix(in oklch,var(--grn) 16%,transparent);color:var(--grn)}.pill.d{background:#b79bea20;color:#b79bea}.pill.e{background:#e7a66e20;color:#e7a66e}.pill.r{background:#e5c35520;color:#e5c355}.pill.j{background:#da8e9b20;color:#da8e9b}.pill.u{background:#ffffff10;color:var(--mu)}"]];
const DASH_OVERLAY_OUTCOME_FIXES = [["function A(t){return\"block\"===t?\"Blocked\":\"challenge\"===t?\"Asked to verify\":\"Let through\"}", "function A(t){return({block:\"Blocked\",challenge:\"Asked to verify\",allow:\"Allowed decision\",pass:\"Allowed decision\",decoy:\"Decoy served\",error:\"Gateway error\",\"rate-limit\":\"Rate limited\",reject:\"Rejected\",verified:\"Challenge solved\",flag:\"Operator flag\"})[t]||\"Unknown outcome\"}"], ["function h(t){var e=", "function h(t){if(t.action===\"decoy\")return \"Local decoy response · no origin access\";if(t.action===\"error\")return \"Gateway error · request stopped\";if(t.action===\"rate-limit\")return \"Route rate limit\";if(t.action===\"reject\")return \"Request rejected\";var e="], ["ot=lt+=M&&M===l.length?\" Every request was blocked before it reached your site.\":M||S?\" \"+(M+S)+\" of the latest \"+l.length+\" were blocked or asked to verify.\":\" Nothing suspicious enough to stop it, so it was let through.\"", "ot=lt+\" Latest recorded result: \"+(w?A(w.action):\"unknown\")+\".\"+(w&&w.origin_contacted===1?\" Origin fetch attempted.\":w&&w.origin_contacted===0?\" This response was served locally; no origin contact.\":\" Origin contact was not recorded for this event.\")"], ["[\"Blocked\",+e.mitigated?Math.max(M+S,1):0]", "[\"Blocked / challenged\",+e.mitigated||0]"], ["[\"Result\",w?M&&\"block\"===w.action?\"Blocked\":\"challenge\"===w.action?\"Asked to verify\":\"Let through\":\"No requests\",w&&\"allow\"===w.action?\"Reached your site\":w?\"Stopped by the gateway\":\"—\"]", "[\"Result\",w?A(w.action):\"No requests\",w&&w.origin_contacted===1?\"Origin fetch attempted\":w&&w.origin_contacted===0?\"Local response · no origin contact\":w?\"Origin contact unknown\":\"—\"]"], ["decision:summary.mitigated?\"mitigated\":\"observed\"", "decision:(d.events&&d.events[0]&&(d.events[0].delivery||d.events[0].action))||\"unknown\""]];
const DASH_OVERLAY_FIXES = [["}(p),(v||","}(p),(function dashboardAi(d,fallback){const a=document.getElementById(\"ipsum\");if(!a||!d?.ip)return;const box=document.createElement(\"section\"),label=document.createElement(\"strong\"),status=document.createElement(\"p\"),copy=document.createElement(\"p\");label.textContent=\"Security explanation\";status.setAttribute(\"role\",\"status\");status.textContent=\"Writing explanation…\";box.append(label,status,copy);a.after(box);const s=d.summary||{},g=d.external?.geo||{},summary={};for(const k of [\"hits\",\"mitigated\",\"maxScore\",\"threatScore\",\"automationScore\",\"behaviorScore\"]){const n=Number(s[k]);if(Number.isFinite(n))summary[k]=n;}const flags=[\"vpn\",\"proxy\",\"tor\",\"hosting\",\"bot\",\"crawler\"].filter(k=>g.security?.[k]);const ac=new AbortController(),timer=setTimeout(()=>ac.abort(),9000);function show(v,source){if(!box.isConnected)return;status.textContent=source;const str=String(v||fallback||\"No explanation available.\").slice(0,1600);if(typeof matchMedia!==\"function\"||matchMedia(\"(prefers-reduced-motion: reduce)\").matches){copy.textContent=str;return;}let n=0;const tick=()=>{if(!box.isConnected)return;copy.textContent=str.slice(0,n+=4);if(n<str.length)setTimeout(tick,12);};tick();}fetch(\"/api/ip-analysis\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},signal:ac.signal,body:JSON.stringify({ip:d.ip,decision:summary.mitigated?\"mitigated\":\"observed\",summary,network:String(d.cloudflare?.asorg||g.isp||\"this network\").slice(0,120),flags})}).then(r=>{if(!r.ok)throw Error(\"HTTP \"+r.status);return r.json();}).then(j=>show(j.text,j.source===\"Workers AI\"?\"Workers AI\":\"Signal summary\")).catch(()=>show(fallback,\"Signal summary · AI unavailable\")).finally(()=>clearTimeout(timer));})(t,p.summary),(v||"]];

/* Presentation-only corrections for the pinned command-center dashboard. */
const DASH_UI_FOLLOWUP_MAIN_FIXES = [["function C(t){for(var e=t.bucket,a=\"7d\"===t.range?28:24,n=Math.floor(t.now/e)*e,r=[],i=a-1;i>=0;i--)r.push(n-i*e);var o={};r.forEach(function(t,e){o[t]=e});var s={allow:[],pass:[],challenge:[],block:[],verified:[],decoy:[],error:[],\"rate-limit\":[],reject:[]};Object.keys(s).forEach(function(t){s[t]=r.map(function(){return 0})}),t.series.forEach(function(t){var e=o[t.b];null!=e&&s[t.action]&&(s[t.action][e]+=+t.n||0)});var l=r.map(function(){return 0});return(t.cfHistoryKind===\"event-buckets\"?t.cfHistory||[]:[]).forEach(function(t){var a=Math.floor(t.bucket/e)*e,n=o[a];null!=n&&(l[n]+=+t.mitigated||0)}),{ts:r,ser:s,edge:l}}", "function C(t){\n  var bucket=Number(t.bucket),now=Number(t.now),since=Number(t.since);\n  if(!Number.isFinite(bucket)||bucket<=0)bucket=t.range===\"7d\"?21600000:3600000;\n  if(!Number.isFinite(now))now=Date.now();\n  if(!Number.isFinite(since)||since>now)since=now-(t.range===\"7d\"?7:1)*86400000;\n  var first=Math.floor(since/bucket)*bucket,last=Math.floor(now/bucket)*bucket;\n  if((last-first)/bucket>511)first=last-511*bucket;\n  var ts=[],index=Object.create(null),ser={allow:[],pass:[],challenge:[],block:[],verified:[],decoy:[],error:[],\"rate-limit\":[],reject:[]};\n  for(var b=first;b<=last;b+=bucket){index[b]=ts.length;ts.push(b)}\n  Object.keys(ser).forEach(function(action){ser[action]=ts.map(function(){return 0})});\n  (Array.isArray(t.series)?t.series:[]).forEach(function(row){\n    var time=Number(row.b),count=Number(row.n),at=index[Math.floor(time/bucket)*bucket];\n    if(Number.isFinite(time)&&Number.isFinite(count)&&count>=0&&at!==undefined&&Object.prototype.hasOwnProperty.call(ser,row.action))ser[row.action][at]+=count;\n  });\n  return {ts:ts,ser:ser,edge:[]};\n}"], ["function B(t,e){var l=d3.select(\"#traffic\");l.selectAll(\"*\").remove();var c=l.node().clientWidth||600,p=240,u=38,f=8,h=10,g=26;l.attr(\"viewBox\",\"0 0 \"+c+\" \"+p);var v=e.ts.length,m=d3.range(v),y=m.map(function(t){return e.ser.allow[t]+e.ser.pass[t]+e.ser.challenge[t]+e.ser.block[t]+e.ser.decoy[t]+e.ser.error[t]+e.ser[\"rate-limit\"][t]+e.ser.reject[t]}),x=Math.max(4,d3.max(y)||1),k=Math.max(4,d3.max(e.edge)||1),b=d3.scaleBand(m,[u,c-f]).padding(.28),w=d3.scaleLinear([0,x],[p-g,h]).nice(),M=d3.scaleLinear([0,k],[p-g,h]),S=\"7d\"===t.range,L=S?4:3,A=function(t){var a=new Date(e.ts[t]);if(S)return a.toLocaleDateString([],{weekday:\"short\"});var n=a.getHours();return 0===n?\"12am\":12===n?\"12pm\":n<12?n+\"am\":n-12+\"pm\"};l.append(\"g\").attr(\"class\",\"axis\").attr(\"transform\",\"translate(0,\"+(p-g)+\")\").call(d3.axisBottom(b).tickFormat(function(t){return t%L?\"\":A(t)}).tickSize(0).tickPadding(9)).select(\".domain\").remove(),l.append(\"g\").attr(\"class\",\"axis\").attr(\"transform\",\"translate(\"+u+\",0)\").call(d3.axisLeft(w).ticks(4).tickSize(-(c-u-f)).tickPadding(8).tickFormat(d3.format(\"~s\"))).call(function(t){t.select(\".domain\").remove()}),l.append(\"defs\").html('<filter id=\"glow\"><feGaussianBlur stdDeviation=\"6\"/></filter><linearGradient id=\"eg\" x1=\"0\" x2=\"0\" y1=\"0\" y2=\"1\"><stop offset=\"0\" stop-color=\"'+i+'\" stop-opacity=\".16\"/><stop offset=\"1\" stop-color=\"'+i+'\" stop-opacity=\"0\"/></linearGradient>');var C=function(t){return b(t)+b.bandwidth()/2};d3.max(e.edge)>0&&(l.append(\"path\").attr(\"d\",d3.area().x(function(t,e){return C(e)}).y0(p-g).y1(function(t){return M(t)}).curve(d3.curveMonotoneX)(e.edge)).attr(\"fill\",\"url(#eg)\"),l.append(\"path\").attr(\"d\",d3.line().x(function(t,e){return C(e)}).y(function(t){return M(t)}).curve(d3.curveMonotoneX)(e.edge)).attr(\"fill\",\"none\").attr(\"stroke\",i).attr(\"stroke-width\",1.5).attr(\"stroke-dasharray\",\"3 3\"));var E=0;if(m.forEach(function(t){var i=0,o=l.append(\"g\"),s=[[e.ser.allow[t]+e.ser.pass[t],r],[e.ser.challenge[t],n],[e.ser.block[t],a],[e.ser.decoy[t],\"#b79bea\"],[e.ser.error[t],\"#e7a66e\"],[e.ser[\"rate-limit\"][t],\"#e5c355\"],[e.ser.reject[t],\"#da8e9b\"]];s.forEach(function(e){var a=e[0],n=e[1];a&&(a>.4*x&&o.append(\"rect\").attr(\"x\",b(t)-4).attr(\"width\",b.bandwidth()+8).attr(\"y\",w(i+a)).attr(\"height\",w(i)-w(i+a)).attr(\"fill\",n).attr(\"opacity\",.5).attr(\"filter\",\"url(#glow)\"),o.append(\"rect\").attr(\"x\",b(t)).attr(\"width\",b.bandwidth()).attr(\"y\",w(i+a)).attr(\"height\",Math.max(2,w(i)-w(i+a))).attr(\"rx\",3).attr(\"fill\",n),i+=a)}),i||o.append(\"rect\").attr(\"x\",b(t)).attr(\"width\",b.bandwidth()).attr(\"y\",p-g-2).attr(\"height\",2).attr(\"rx\",1).attr(\"fill\",\"rgba(255,255,255,.08)\"),o.append(\"rect\").attr(\"x\",b(t)-2).attr(\"width\",b.bandwidth()+4).attr(\"y\",h).attr(\"height\",p-h-g).attr(\"fill\",\"transparent\").append(\"title\").text(new Date(e.ts[t]).toLocaleString([],{weekday:\"short\",hour:\"numeric\"})+\"\\nAllowed decision: \"+d(s[0][0])+\"\\nAsked to verify: \"+d(s[1][0])+\"\\nBlocked: \"+d(s[2][0])+\"\\nDecoy served: \"+d(s[3][0])+\"\\nGateway error: \"+d(s[4][0])+\"\\nRate limited: \"+d(s[5][0])+\"\\nRejected: \"+d(s[6][0])),y[t]>y[E]&&(E=t)}),y[E]>0&&e.ser.block[E]>0){var T=C(E)>c/2?Math.max(u+4,C(E)-b.bandwidth()-206):Math.min(c-f-196,C(E)+b.bandwidth()+10),B=h+2;l.append(\"g\").attr(\"transform\",\"translate(\"+T+\",\"+B+\")\").html('<rect width=\"196\" height=\"44\" rx=\"8\" fill=\"#0b0f14\" stroke=\"rgba(255,255,255,.12)\"/><text x=\"11\" y=\"18\" fill=\"'+o+'\" font-size=\"11\" font-family=\"system-ui,sans-serif\">Busiest '+(S?\"period\":\"hour\")+\" · \"+A(E)+'</text><text x=\"11\" y=\"35\" fill=\"#fff\" font-size=\"12.5\" font-weight=\"600\" font-family=\"system-ui,sans-serif\">'+d(y[E])+\" requests, \"+d(e.ser.block[E])+\" blocked</text>\")}s(\"tsub\").textContent=\"Requests per \"+(S?\"6 hours\":\"hour\")+\" and what we did with them\"}", "function B(t,e){var l=d3.select(\"#traffic\");l.selectAll(\"*\").remove();var c=l.node().clientWidth||600,p=240,u=38,f=8,h=10,g=26;l.attr(\"viewBox\",\"0 0 \"+c+\" \"+p).attr(\"role\",\"img\").attr(\"aria-label\",\"Estimated recorded Worker requests by delivery outcome over the selected time range\");var v=e.ts.length,m=d3.range(v),y=m.map(function(t){return e.ser.allow[t]+e.ser.pass[t]+e.ser.challenge[t]+e.ser.block[t]+e.ser.decoy[t]+e.ser.error[t]+e.ser[\"rate-limit\"][t]+e.ser.reject[t]}),x=Math.max(4,d3.max(y)||1),b=d3.scaleBand(m,[u,c-f]).padding(.28),w=d3.scaleLinear([0,x],[p-g,h]).nice(),S=\"7d\"===t.range,L=S?4:3,A=function(t){var a=new Date(e.ts[t]);if(S)return a.toLocaleDateString([],{weekday:\"short\"});var n=a.getHours();return 0===n?\"12am\":12===n?\"12pm\":n<12?n+\"am\":n-12+\"pm\"};l.append(\"g\").attr(\"class\",\"axis\").attr(\"transform\",\"translate(0,\"+(p-g)+\")\").call(d3.axisBottom(b).tickFormat(function(t){return t%L?\"\":A(t)}).tickSize(0).tickPadding(9)).select(\".domain\").remove(),l.append(\"g\").attr(\"class\",\"axis\").attr(\"transform\",\"translate(\"+u+\",0)\").call(d3.axisLeft(w).ticks(4).tickSize(-(c-u-f)).tickPadding(8).tickFormat(d3.format(\"~s\"))).call(function(t){t.select(\".domain\").remove()}),l.append(\"defs\").html('<filter id=\"glow\"><feGaussianBlur stdDeviation=\"6\"/></filter><linearGradient id=\"eg\" x1=\"0\" x2=\"0\" y1=\"0\" y2=\"1\"><stop offset=\"0\" stop-color=\"'+i+'\" stop-opacity=\".16\"/><stop offset=\"1\" stop-color=\"'+i+'\" stop-opacity=\"0\"/></linearGradient>');var C=function(t){return b(t)+b.bandwidth()/2};var E=0;if(m.forEach(function(t){var i=0,o=l.append(\"g\"),s=[[e.ser.allow[t]+e.ser.pass[t],r],[e.ser.challenge[t],n],[e.ser.block[t],a],[e.ser.decoy[t],\"#b79bea\"],[e.ser.error[t],\"#e7a66e\"],[e.ser[\"rate-limit\"][t],\"#e5c355\"],[e.ser.reject[t],\"#da8e9b\"]];s.forEach(function(e){var a=e[0],n=e[1];a&&(a>.4*x&&o.append(\"rect\").attr(\"x\",b(t)-4).attr(\"width\",b.bandwidth()+8).attr(\"y\",w(i+a)).attr(\"height\",w(i)-w(i+a)).attr(\"fill\",n).attr(\"opacity\",.5).attr(\"filter\",\"url(#glow)\"),o.append(\"rect\").attr(\"x\",b(t)).attr(\"width\",b.bandwidth()).attr(\"y\",w(i+a)).attr(\"height\",Math.max(2,w(i)-w(i+a))).attr(\"rx\",3).attr(\"fill\",n),i+=a)}),i||o.append(\"rect\").attr(\"x\",b(t)).attr(\"width\",b.bandwidth()).attr(\"y\",p-g-2).attr(\"height\",2).attr(\"rx\",1).attr(\"fill\",\"rgba(255,255,255,.08)\"),o.append(\"rect\").attr(\"x\",b(t)-2).attr(\"width\",b.bandwidth()+4).attr(\"y\",h).attr(\"height\",p-h-g).attr(\"fill\",\"transparent\").append(\"title\").text(new Date(e.ts[t]).toLocaleString([],{weekday:\"short\",hour:\"numeric\"})+\"\\nAllowed decision: \"+d(s[0][0])+\"\\nAsked to verify: \"+d(s[1][0])+\"\\nBlocked: \"+d(s[2][0])+\"\\nDecoy served: \"+d(s[3][0])+\"\\nGateway error: \"+d(s[4][0])+\"\\nRate limited: \"+d(s[5][0])+\"\\nRejected: \"+d(s[6][0])),y[t]>y[E]&&(E=t)}),y[E]>0&&e.ser.block[E]>0){var T=C(E)>c/2?Math.max(u+4,C(E)-b.bandwidth()-206):Math.min(c-f-196,C(E)+b.bandwidth()+10),B=h+2;l.append(\"g\").attr(\"transform\",\"translate(\"+T+\",\"+B+\")\").html('<rect width=\"196\" height=\"44\" rx=\"8\" fill=\"#0b0f14\" stroke=\"rgba(255,255,255,.12)\"/><text x=\"11\" y=\"18\" fill=\"'+o+'\" font-size=\"11\" font-family=\"system-ui,sans-serif\">Busiest '+(S?\"period\":\"hour\")+\" · \"+A(E)+'</text><text x=\"11\" y=\"35\" fill=\"#fff\" font-size=\"12.5\" font-weight=\"600\" font-family=\"system-ui,sans-serif\">'+d(y[E])+\" requests, \"+d(e.ser.block[E])+\" blocked</text>\")}s(\"tsub\").textContent=\"Worker estimates per \"+(S?\"6 hours · last 7 days\":\"hour · last 24 hours\")+(String(t.source||\"\").indexOf(\"d1\")===0?\" · partial incident-store records\":\"\")+\" · current period incomplete\";if(!(d3.max(y)>0)){var hasTotals=(t.byAction||[]).some(function(row){return row.action!==\"verified\"&&row.action!==\"flag\"&&Number(row.n)>0});l.append(\"text\").attr(\"x\",(u+c-f)/2).attr(\"y\",p/2).attr(\"text-anchor\",\"middle\").attr(\"fill\",o).attr(\"font-size\",12).text(hasTotals?\"No Worker time buckets available for this range\":\"No recorded Worker requests in this range\")}}"], ["<span><span style=\"width:14px;border-top:2px dashed var(--cy);display:inline-block\"></span>Cloudflare hourly chart unavailable</span>", ""], ["\"% of all traffic\"", "\"% of observed gateway requests\""], ["display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:8px;flex:1;min-width:120px", "display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px 16px;flex:1 1 240px;min-width:0"], [".ringw{display:flex;align-items:center;gap:22px;flex-wrap:wrap}", ".ringw{display:flex;align-items:center;justify-content:center;gap:22px;flex-wrap:wrap}#ringl>div>div:first-child{gap:8px;align-items:baseline}#ringl>div>div:first-child>span:last-child{flex-shrink:0}"]];
const DASH_UI_FOLLOWUP_OVERLAY_FIXES = [["g=t.ip,v=+e.hits||0,","g=t.ip,v=l.length,"],["var st=\"sent \"+v+\" request\"+(v>1?\"s\":\"\")","var st=\"has \"+v+\" recent stored request record\"+(v===1?\"\":\"s\")"],["ot=\"We have no recorded requests from this address in the last 7 days.\"","ot=\"No recent request records are available for this address.\""],["(t.method||\"GET\")+\" \"+(t.path||\"/\")","(/^[A-Z]+[ \\t]+/.test(String(t.path||\"\"))?String(t.path):(t.method||\"GET\")+\" \"+(t.path||\"/\"))"],["stats:[[\"Requests\",v],[\"Blocked / challenged\",+e.mitigated||0],[\"Different pages\",+s.uniquePaths||0],[\"Minutes active\",Math.round(T/60)]]","stats:[[\"Recent records\",l.length],[\"Blocked / challenged\",M+S],[\"Different pages\",new Set(l.map(function(row){return(row.host||\"\")+String(row.path||\"\").replace(/^[A-Z]+[ \\t]+/,\"\")})).size],[\"Minutes covered\",Math.round(T/60)]]"],["Request timeline · each dot is one request","Recent records · each dot is one stored request"],["<span>Latest requests</span><span>last 7 days</span>","<span>Latest requests</span><span>latest '+t.reqs.length+' of '+t.ev.length+' records</span>"]];

/* Keep historical allowed decisions separate from recorded current outcomes. */
const DASH_ALLOWED_ORIGIN_MAIN_FIXES = [["ser={allow:[],pass:[],challenge:[],block:[],verified:[],decoy:[],error:[],\"rate-limit\":[],reject:[]}","ser={allow:[],pass:[],challenge:[],block:[],verified:[],decoy:[],error:[],\"rate-limit\":[],reject:[],\"legacy-allow\":[]}"],["+(l.reject||0),u=","+(l.reject||0)+(l[\"legacy-allow\"]||0),u="],["e.ser.reject[a]}","e.ser.reject[a]+e.ser[\"legacy-allow\"][a]}"],["\"Decoys and errors counted separately\"","d(l[\"legacy-allow\"]||0)+\" earlier allowed · origin unknown\""],["rejected:l.reject||0}}","rejected:l.reject||0,legacy:l[\"legacy-allow\"]||0}}"],["function M(t){","function M(t){if(t.action===\"legacy-allow\"){var prior=M(Object.assign({},t,{action:t.recorded_action===\"pass\"?\"pass\":\"allow\"}));return(prior!==\"Allowed by gateway policy\"?prior+\" · \":\"\")+\"Earlier allowed · origin unknown\"+(t.reasons?\" · \"+String(t.reasons):\"\");}"],["\"Normal page visit\"","\"Allowed by gateway policy\""],["u:\"Other outcome\"};","u:\"Other outcome\",h:\"Earlier allowed\"};"],["reject:\"j\"})[o=t.action]","reject:\"j\",\"legacy-allow\":\"h\"})[o=t.action]"],[".pill.u{background:#ffffff10;color:var(--mu)}",".pill.u{background:#ffffff10;color:var(--mu)}.pill.h{background:#94a3b820;color:#94a3b8}"],["e.ser.reject[t]}","e.ser.reject[t]+e.ser[\"legacy-allow\"][t]}"],["[e.ser.reject[t],\"#da8e9b\"]]","[e.ser.reject[t],\"#da8e9b\"],[e.ser[\"legacy-allow\"][t],\"#94a3b8\"]]"],["\"\\nRejected: \"+d(s[6][0])","\"\\nRejected: \"+d(s[6][0])+\"\\nEarlier allowed (origin unknown): \"+d(s[7][0])"],["l=[t.blk,t.chl,t.good,t.decoy,t.error,t.limited,t.rejected],p=[a,n,r,\"#b79bea\",\"#e7a66e\",\"#e5c355\",\"#da8e9b\"]","l=[t.blk,t.chl,t.good,t.decoy,t.error,t.limited,t.rejected,t.legacy],p=[a,n,r,\"#b79bea\",\"#e7a66e\",\"#e5c355\",\"#da8e9b\",\"#94a3b8\"]"],["[\"Rejected\",t.rejected,\"#da8e9b\"]]","[\"Rejected\",t.rejected,\"#da8e9b\"],[\"Earlier allowed\",t.legacy,\"#94a3b8\"]]"],["s(\"rsub\").textContent=\"All \"+d(t.tot)+\" checked requests\"","s(\"rsub\").textContent=\"All \"+d(t.tot)+\" checked requests\"+(t.legacy?\" · \"+d(t.legacy)+\" earlier allowed: origin unknown\":\"\")"],["<span><span class=\"dot\" style=\"background:#da8e9b\"></span>Rejected</span>","<span><span class=\"dot\" style=\"background:#da8e9b\"></span>Rejected</span><span title=\"Historical allowed decisions: origin contact was not recorded\"><span class=\"dot\" style=\"background:#94a3b8\"></span>Earlier allowed · origin unknown</span>"]];
const DASH_ALLOWED_ORIGIN_OVERLAY_FIXES = [["function h(t){","function h(t){if(t.action===\"legacy-allow\"){var prior=h(Object.assign({},t,{action:t.recorded_action===\"pass\"?\"pass\":\"allow\"}));return(prior!==\"Allowed by gateway policy\"?prior+\" · \":\"\")+\"Earlier allowed · origin unknown\"+(t.reasons?\" · \"+String(t.reasons):\"\");}"],["\"Normal page visit\"","\"Allowed by gateway policy\""],["flag:\"Operator flag\"})","flag:\"Operator flag\",\"legacy-allow\":\"Earlier allowed\"})"],["var e=k(t[2]);return","var e=k(t[2]),outcomeColor=t[1]===\"Earlier allowed\"?\"#94a3b8\":e;return"],["<span class=\"pill\" style=\"color:'+e+\";background:color-mix(in oklch,\"+e+' 15%,transparent);border-color:transparent\">","<span class=\"pill\" style=\"color:'+outcomeColor+\";background:color-mix(in oklch,\"+outcomeColor+' 15%,transparent);border-color:transparent\">"]];
function patchDashboardAccuracy(html,overlay){function section(start,end,newSource){var a=html.indexOf(start),b=a<0?-1:html.indexOf(end,a+start.length);if(a<0||b<0)throw new Error("Dashboard accuracy anchor missing: "+start);html=html.slice(0,a)+newSource+html.slice(b);}if(overlay){section("function h(t){","function f(t){","function h(t){var action=String(t.action||\"\"),status={block:\"Blocked\",challenge:\"Challenged\",allow:\"Allowed\",pass:\"Allowed\",verified:\"Verified\",reject:\"Rejected\",decoy:\"Decoy served\",error:\"Gateway error\",\"rate-limit\":\"Rate limited\",\"legacy-allow\":\"Historical allowed\"}[action]||\"Unknown\";var why=String(t.reasons||\"\").split(\", \").filter(Boolean).map(function(v){v=v.replace(/\\s+[+-]\\d+$/,\"\");if(v===\"existing temporary security block\")return \"Existing temporary IP block\";if(v===\"client identity unavailable\"||v===\"shared-worker-client-identity\")return \"Client identity unavailable\";if(/^tripwire:/i.test(v))return \"Robots.txt tripwire path\";if(/^trap host:/i.test(v))return \"Trap hostname request\";if(/^auto-learned block/i.test(v))return \"Previously auto-blocked IP\";if(/^campaign network:/i.test(v))return \"Attack-linked network\";if(/^campaign TLS fingerprint:/i.test(v))return \"TLS fingerprint linked to attacking IPs\";if(/^request inspection:/i.test(v))return \"Unsafe request content or method\";if(/^feed:/i.test(v))return \"Threat list: \"+v.slice(5).replace(/_/g,\" \");if(/^automation:/i.test(v))return \"Automation: \"+v.slice(11);if(/^behavior:/i.test(v))return \"Behavior: \"+v.slice(9);if(/^threat:/i.test(v))return \"Threat: \"+v.slice(7);return v});return status+(why.length?\" · \"+why.slice(0,3).join(\" · \")+(why.length>3?\" · +\"+(why.length-3)+\" more signals\":\"\"):\" · no detailed reason recorded\")}");if(!html.includes('["Blocked / challenged",M+S]')||!html.includes('["Minutes covered",Math.round(T/60)]'))throw new Error("IP metrics missing");html=html.replace('["Blocked / challenged",M+S]','["Blocked · recent",M]').replace('["Minutes covered",Math.round(T/60)]','["Challenged · recent",S]');if(!html.includes('["Result",w?A(w.action)'))throw new Error("IP result missing");if(html.includes("return{ip:g,breakdown:t.breakdown"))html=html.replace("return{ip:g,breakdown:t.breakdown","return{ip:g,lastDecision:w?w.action:null,breakdown:t.breakdown");else if(html.includes("return{ip:g,ver:"))html=html.replace("return{ip:g,ver:","return{ip:g,lastDecision:w?w.action:null,ver:");else throw new Error("IP response missing");html=html.split('t.score>=70?"✕":"✓"').join('(t.lastDecision==="block"?"✕":t.lastDecision==="challenge"?"?":t.lastDecision==="allow"||t.lastDecision==="pass"?"✓":"–")');html=html.replace("'+t.verdict+'","'+(t.lastDecision?A(t.lastDecision)+' · '+t.verdict:t.verdict)+'");}else{section("function M(t){","var S={b:","function M(t){var action=String(t.action||\"\"),status={block:\"Blocked\",challenge:\"Challenged\",allow:\"Allowed\",pass:\"Allowed\",verified:\"Verified\",reject:\"Rejected\",decoy:\"Decoy served\",error:\"Gateway error\",\"rate-limit\":\"Rate limited\",\"legacy-allow\":\"Historical allowed\"}[action]||\"Unknown\";var why=String(t.reasons||\"\").split(\", \").filter(Boolean).map(function(v){v=v.replace(/\\s+[+-]\\d+$/,\"\");if(v===\"existing temporary security block\")return \"Existing temporary IP block\";if(v===\"client identity unavailable\"||v===\"shared-worker-client-identity\")return \"Client identity unavailable\";if(/^tripwire:/i.test(v))return \"Robots.txt tripwire path\";if(/^trap host:/i.test(v))return \"Trap hostname request\";if(/^auto-learned block/i.test(v))return \"Previously auto-blocked IP\";if(/^campaign network:/i.test(v))return \"Attack-linked network\";if(/^campaign TLS fingerprint:/i.test(v))return \"TLS fingerprint linked to attacking IPs\";if(/^request inspection:/i.test(v))return \"Unsafe request content or method\";if(/^feed:/i.test(v))return \"Threat list: \"+v.slice(5).replace(/_/g,\" \");if(/^automation:/i.test(v))return \"Automation: \"+v.slice(11);if(/^behavior:/i.test(v))return \"Behavior: \"+v.slice(9);if(/^threat:/i.test(v))return \"Threat: \"+v.slice(7);return v});return status+(why.length?\" · \"+why.slice(0,3).join(\" · \")+(why.length>3?\" · +\"+(why.length-3)+\" more signals\":\"\"):\" · no detailed reason recorded\")}");section("function N(t){","function R(t,e,a,n){","function N(t){var e=d3.select(\"#score\");e.selectAll(\"*\").remove();var w=e.node().clientWidth||410,h=230,L=40,R=8,T=35,B=34,f={},bins=[-10,0,10,20,30,40,50,60,70,80,90];e.attr(\"viewBox\",\"0 0 \"+w+\" \"+h).attr(\"aria-label\",\"Threat scores with early stops separated\");(t.hist||[]).forEach(function(v){var b=+v.b,n=+v.n;if(Number.isFinite(b)&&Number.isFinite(n)){b=b<0||b===100?-10:Math.min(90,Math.floor(b/10)*10);f[b]=(f[b]||0)+n}});var vals=bins.map(function(v){return f[v]||0}),mx=Math.max(4,d3.max(vals)||0),x=d3.scaleBand(d3.range(11),[L,w-R]).padding(.22),y=d3.scaleLinear([0,mx],[h-B,T]).nice(),cut=function(q){q=Math.max(0,Math.min(99.9,q));return x(1+Math.floor(q/10))+(q%10)/10*x.step()},p25=cut(25),p70=cut(70);[[x(0),x.bandwidth(),\"#94a3b8\"],[x(1),p25-x(1),r],[p25,p70-p25,n],[p70,x(10)+x.bandwidth()-p70,a]].forEach(function(q){e.append(\"rect\").attr(\"x\",q[0]).attr(\"y\",T).attr(\"width\",Math.max(0,q[1])).attr(\"height\",h-B-T).attr(\"fill\",q[2]).attr(\"opacity\",.06)});e.append(\"g\").attr(\"class\",\"axis\").attr(\"transform\",\"translate(\"+L+\",0)\").call(d3.axisLeft(y).ticks(3).tickSize(-(w-L-R)).tickPadding(6).tickFormat(d3.format(\"~s\"))).select(\".domain\").remove();e.selectAll(\".scorebar\").data(vals).enter().append(\"rect\").attr(\"class\",\"scorebar\").attr(\"x\",function(v,j){return x(j)}).attr(\"width\",x.bandwidth()).attr(\"y\",function(v){return y(v)}).attr(\"height\",function(v){return Math.max(2,y(0)-y(v))}).attr(\"rx\",3).attr(\"fill\",function(v,j){return j===0?\"#94a3b8\":bins[j]>=70?a:bins[j]>=20?n:r}).attr(\"opacity\",function(v){return v?1:.2}).append(\"title\").text(function(v,j){return j===0?\"Not scored: \"+d(v)+\" early stops\":\"Score \"+bins[j]+\"–\"+(bins[j]===90?100:bins[j]+9)+\": \"+d(v)+\" requests; action is displayed separately\"});e.append(\"g\").attr(\"class\",\"axis\").attr(\"transform\",\"translate(0,\"+(h-B)+\")\").call(d3.axisBottom(x).tickValues([0,1,3,5,7,9]).tickFormat(function(j){return j===0?\"N/S\":String(bins[j])}).tickSize(0).tickPadding(7)).select(\".domain\").remove();[[p25,n,\"25\"],[p70,a,\"70\"]].forEach(function(q){e.append(\"line\").attr(\"x1\",q[0]).attr(\"x2\",q[0]).attr(\"y1\",T-10).attr(\"y2\",h-B).attr(\"stroke\",q[1]).attr(\"stroke-dasharray\",\"3 3\");e.append(\"text\").attr(\"x\",q[0]+3).attr(\"y\",T-15).attr(\"fill\",q[1]).attr(\"font-size\",10).text(q[2])});e.append(\"text\").attr(\"x\",x(0)+x.bandwidth()/2).attr(\"y\",T-15).attr(\"text-anchor\",\"middle\").attr(\"fill\",\"#94a3b8\").attr(\"font-size\",10).text(\"N/S\");var hi=d3.maxIndex(vals);if(vals[hi]>0)e.append(\"text\").attr(\"x\",x(hi)+x.bandwidth()/2).attr(\"y\",y(vals[hi])-5).attr(\"text-anchor\",\"middle\").attr(\"fill\",\"#fff\").attr(\"font-size\",11).text(c(vals[hi]))}");section("function H(t){","function P(t){","function H(t){var rows=(t.decisionSignals||[]).filter(function(v){return v&&+v.n>0&&v.k}).map(function(v){var raw=String(v.k),act=String(v.action||\"unknown\"),m=/^feed:(.+)/.exec(raw),label=raw;if(m){var f=x&&x.feeds&&x.feeds[m[1]];label=\"Threat list: \"+(f&&f.name?f.name:m[1].replace(/_/g,\" \"))}else if(raw===\"existing temporary security block\")label=\"Existing temporary IP block\";else if(raw===\"client identity unavailable\"||raw===\"shared-worker-client-identity\")label=\"Client identity unavailable\";else if(/^trap host:/i.test(raw))label=\"Trap hostname request\";else if(/^tripwire:/i.test(raw))label=\"Robots.txt tripwire path\";else if(/^campaign network:/i.test(raw))label=\"Attack-linked network\";else if(/^campaign TLS fingerprint:/i.test(raw))label=\"Attacker-linked TLS fingerprint\";else if(/^auto-learned block/i.test(raw))label=\"Previously auto-blocked IP\";else label=raw.replace(/^(automation|threat|behavior):/i,function(s,p){return p.toUpperCase()+\": \"});label=label.replace(/\\s+[+-]\\d+$/,\"\");var kind={block:\"Blocked\",challenge:\"Challenged\",reject:\"Rejected\",decoy:\"Decoy\",\"rate-limit\":\"Rate limited\"}[act]||act;return {l:kind+\" · \"+label,v:+v.n||0,x:\"signal matches\",c:act===\"block\"?a:act===\"challenge\"?n:i,act:act}}).sort(function(p,q){return q.v-p.v});var shown=rows.filter(function(v){return v.act===\"block\"}).slice(0,8).concat(rows.filter(function(v){return v.act===\"challenge\"}).slice(0,4),rows.filter(function(v){return v.act!==\"block\"&&v.act!==\"challenge\"}).slice(0,3)).sort(function(p,q){return q.v-p.v}).slice(0,15);R(\"signals\",shown,i,\"No recorded security-action reasons.\")}");html=html.replace("How risky were visitors?","Risk scores and early stops").replace("Threat score from 0 (safe) to 100 (dangerous)","Grey = not scored; score bands are not enforcement decisions").replace("Why requests were flagged","Why requests were blocked or challenged").replace("Most common reasons, by number of requests","Exact recorded signals grouped by actual action");var anchor='<div id="signals" style="display:grid;gap:12px"></div>';if(html.includes(anchor))html=html.replace(anchor,anchor+'<div style="font-size:11px;color:var(--dim);margin-top:8px">One request can match multiple signals.</div>');}return html.split("Asked to verify").join("Challenged");}
function patchDashboardHtml(html, edits) { return edits.reduce((u, [a,b]) => u.includes(a) ? u.replace(a, () => b) : u, html); }
const DASH_ENRICH_FIXES = [
  ["return{ip:g,ver:g.indexOf","return{ip:g,breakdown:t.breakdown,fieldSources:t.fieldSources,abuseReport:t.abuseReport,manualReport:t.manualReport,reportEvidenceUnavailable:t.reportEvidenceUnavailable,ver:g.indexOf"],
  ["var e=t.summary||{},n=t.cloudflare||{},a=t.external||{}", "var e=t.summary||{},n=t.breakdown||t.cloudflare||{},a=t.external||{}"],
  ["e.innerHTML='<div class=\"hero\">","e.innerHTML='<div style=\"padding:12px 24px;color:var(--mu)\">Registered network: '+i(t.breakdown?.networkOwner||'unknown')+' · Registered country: '+i(t.breakdown?.registeredCountry||'unknown')+' · Data sources: '+i([...new Set(Object.values(t.fieldSources||{}))].join(', ')||'none')+' · Abuse report: '+i(t.abuseReport?.state==='reported'?'Accepted by AbuseIPDB':t.abuseReport?.state==='failed'?'Last Gateway submission failed':t.abuseReport?.state==='unconfirmed'?'Last submission unconfirmed':'No recent Gateway submission record')+'</div>'+ (t.manualReport ? '<details style=\"margin:0 24px 12px\"><summary>Review evidence for a manual AbuseIPDB report</summary><p>Category: Web App Attack. Review this redacted draft before sending it to AbuseIPDB.</p><textarea readonly rows=\"4\" style=\"width:100%\" aria-label=\"Redacted report draft\">'+i(t.manualReport.comment)+'</textarea><p><button type=\"button\" class=\"btn\" data-abuse-report-ip=\"'+encodeURIComponent(t.ip)+'\">Submit to AbuseIPDB</button> <span role=\"status\" data-abuse-report-status></span></p></details>' : '<p style=\"margin:0 24px 12px\">Manual report unavailable: '+i(t.abuseReport?.state==='reported'&&Date.now()-Number(t.abuseReport.at)<86400000?'the Gateway already submitted a report in the last 24 hours.':t.reportEvidenceUnavailable?'the evidence lookup failed. Try again.':'not enough corroborating probe evidence in the recent records.')+'</p>') + '<div class=\"hero\">"],
];
// Executable dashboard fragments are approved in Worker code, not by mutable KV metadata.
// Update these digests only with a reviewed dashboard bundle; a mismatch uses the built-in dashboard.
const DASH_FRAGMENT_SHA256 = Object.freeze({
  "dashcc:0": "ac7174a136d29c259a852c16fc6f09f4b5c42e9c356132a452fe57ad624a9499",
  "dashcc:1": "536338d411e3a2456d801e865009e795deb8601aaed5edde189b7d14e6ecb6e6",
  "dashcc:2": "c7fec214d5779b2146246af5588e45219c45c9c9f6af22bc8f88982054632367",
  "dashcc:3": "66a37ee4d85a92e8ffef59308279fa736650cc7f571fcc18f199778fba6e2187",
  "dashcc:4": "1faada37e15ac3ba47fb7ac8d456eaaebbe48f36cd2483f1b548f7dc92bba4a8",
  "daship:0": "2ed5f4e5047deb8a34b2f70c1ddbf702ed2696e234d0c4c02d5b107161548a88",
  "daship:1": "e6543c739cba940886f8fd5a2a2fcd4f92abb8b0bf3a5b7772c719532b753fb5",
  "daship:2": "5a1c75fb02e20991b8b95f5acf84482c18f764740d3f734cdb0ac19b6ebe329a"
});
async function verifiedDashboardPart(env, key) {
  const part = await env.INTEL.get(key);
  if (typeof part !== "string") throw new Error("dashboard fragment unavailable");
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(part));
  const hex = [...new Uint8Array(digest)].map((n) => n.toString(16).padStart(2, "0")).join("");
  if (hex !== DASH_FRAGMENT_SHA256[key]) throw new Error("dashboard fragment integrity mismatch");
  return part;
}
let ccCache = { at: 0, html: null };
async function loadDashCC(env) {
  if (ccCache.html && Date.now() - ccCache.at < 60000) return ccCache.html;
  try {
    const verified = await Promise.all(Object.keys(DASH_FRAGMENT_SHA256).map((key) => verifiedDashboardPart(env, key)));
    const parts = verified.slice(0, 5), add = verified.slice(5);
    let html = parts.join("");
    if (parts.every((p) => p) && html.startsWith("<!doctype") && html.trimEnd().endsWith("</html>")) {
      let extra = add.every((p) => p) ? patchDashboardHtml(patchDashboardHtml(patchDashboardHtml(patchDashboardHtml(add.join(""), DASH_OVERLAY_FIXES), DASH_OVERLAY_OUTCOME_FIXES), DASH_UI_FOLLOWUP_OVERLAY_FIXES), DASH_ALLOWED_ORIGIN_OVERLAY_FIXES) : "";
      extra = patchDashboardHtml(extra, DASH_ENRICH_FIXES);
      extra = patchDashboardAccuracy(extra, true);
      if (extra) extra += "<script>\ndocument.addEventListener(\"click\", async function(event) {\n  const btn=event.target.closest?.(\"button[data-abuse-report-ip]\");\n  if (!btn || btn.disabled) return;\n  const panel=btn.closest(\"details\"), draft=panel?.querySelector(\"textarea\"), status=panel?.querySelector(\"[data-abuse-report-status]\");\n  if (!draft || !status) return;\n  const ip=decodeURIComponent(btn.dataset.abuseReportIp);\n  if (!window.confirm(\"Submit this reviewed report for \"+ip+\" to AbuseIPDB?\")) return;\n  btn.disabled=true;status.textContent=\"Submitting…\";\n  try {\n    const r=await fetch(\"/api/abuse-report\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({ip,reviewedComment:draft.value})});\n    const result=await r.json();\n    status.textContent=result.state===\"reported\"?\"Accepted by AbuseIPDB.\":result.error||\"Submission could not be confirmed.\";\n    if (result.state===\"reported\") btn.textContent=\"Report accepted\";\n    else if (result.state!==\"already_reported\") btn.disabled=false;\n  } catch {status.textContent=\"Submission could not be confirmed. Check My Reports before retrying.\";btn.disabled=false;}\n});\n</script>";
      html = patchDashboardHtml(patchDashboardHtml(patchDashboardHtml(html, DASH_MAIN_FIXES), DASH_OUTCOME_FIXES), DASH_UI_FOLLOWUP_MAIN_FIXES);
      html = patchDashboardHtml(html, DASH_ALLOWED_ORIGIN_MAIN_FIXES);
      html = patchDashboardAccuracy(html, false);
      const at = html.lastIndexOf("</body>");
      if (extra.startsWith("<style>") && at > 0) html = html.slice(0, at) + extra + html.slice(at);
      ccCache = { at: Date.now(), html }; return html;
    }
  } catch {}
  // Never cache or serve unverified bytes, including an incomplete or mixed bundle.
  ccCache = { at: 0, html: null };
  console.error("dashboard fragments unavailable or failed integrity validation");
  return null;
}

let ACCESS_ISSUER = "https://jeffthebever.cloudflareaccess.com";
let ACCESS_AUD = "b936365e372fc34ee638de2a4f9035250f29716c583e6a0a6329ce1870eea3d0";
// Which Cloudflare Access application protects each hostname, by its audience tag (not secret: it is in every token).
// A token is trusted only on the hostname of the application it was issued for, so a token from one app (or one a
// visitor adds to a request to a public site) cannot buy trust anywhere else. KV config:access-apps adds hostnames
// for new Access apps without a deploy: { "host.example": ["<aud>"] }.
let ACCESS_APPS = {
  "kasm.scotthome.xyz": ["da07a08ce37a8ba57f9c2b3014cba0cb87945e03c70111d8c2cb3435ed81ccb0"],
  "cloud.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "homarr.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "omnitools.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "bentopdf.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "convertx.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "memos.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "excalidraw.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "copyparty.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "code-server.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "beszel.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "uptime-kuma.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "guacamole.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "coolify.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "games.scotthome.xyz": ["db6960b1d4d0b93a2bbddc37fa9dc00a64cc98a7e979f16ac32871e1a40ef896"],
  "pelican.scotthome.xyz": ["2203444784f3e84a68ea198168d4cc18909e6d7588513c0129eb37c3531cb5ce"],
  "gw.scotthome.xyz": ["b936365e372fc34ee638de2a4f9035250f29716c583e6a0a6329ce1870eea3d0"],
  "mail.scotthome.xyz": ["6ef8a1b32102e4c920dc98022e5208f487005237334d12b1a0a1ef60adc73a62"],
  "links-admin.agentictrader.org": ["792be63e5225fe1b82aaad8aeac6e516fcef037a1cdc10674df0e8090affccb4"],
  "oci-mcp.agentictrader.org": ["733f278fd2378bd35b99bac5688e351d8affae5bccc56a78928acb244ebfbd6d"],
  "remoteconnect-chrome.dev": ["ded15c7c406ceb8c8424ff87d7508deaa552e7d795c0bd3cd6af62fc17dc0a43"],
  "app.agentictrader.org": ["faf9d65681673b34d0276e94e62085edb96bd63e4002fa7d1638314bd721d1d3"],
  "gta5.remoteconnect-chrome.dev": ["b74ca23f34c7f5bd0278f691cfe0b96a2f03d5f2ddc0593f814109daa90b5cb6"],
  "minecraft.agentictrader.org": ["92a9ff9ee6d3c110d1a22b655cea37864b1aabd74112310f29afd4621dbe5205"],
};
function normalizeAccessApps(v) {
  const out = {};
  if (!v || typeof v !== "object" || Array.isArray(v)) return out;
  for (const [host, auds] of Object.entries(v)) {
    const h = String(host).trim().toLowerCase();
    if (!/^(\*\.)?[a-z0-9.-]{1,253}$/.test(h)) continue;
    const list = (Array.isArray(auds) ? auds : [auds]).map(String).filter((a) => /^[0-9a-f]{32,128}$/i.test(a));
    if (list.length) out[h] = list;
  }
  return out;
}
let accessAppsExtra = { at: 0, v: {} };
async function accessAudiencesFor(env, host) {
  const h = String(host || "").toLowerCase();
  if (env && env.INTEL && Date.now() - accessAppsExtra.at > 60000) {
    // A failed read keeps the previous copy; the built-in map always applies.
    try { accessAppsExtra = { at: Date.now(), v: normalizeAccessApps(await env.INTEL.get("config:access-apps", "json")) }; } catch { accessAppsExtra.at = Date.now(); }
  }
  const pick = (m) => m[h] || m["*." + h.split(".").slice(1).join(".")] || [];
  return [...new Set([...pick(ACCESS_APPS), ...pick(accessAppsExtra.v)])];
}
let accessKeys = { at: 0, keys: null, loading: null };
function accessBytes(s) {
  const b = atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4));
  return Uint8Array.from(b, (c) => c.charCodeAt(0));
}
async function getAccessKeys() {
  if (accessKeys.keys && Date.now() - accessKeys.at < 3600000) return accessKeys.keys;
  if (accessKeys.loading) return accessKeys.loading;
  accessKeys.loading = fetch(ACCESS_ISSUER + "/cdn-cgi/access/certs", { cf: { cacheTtl: 3600 } }).then((r) => {
    if (!r.ok) throw new Error("access certs " + r.status);
    return r.json();
  }).then((j) => {
    accessKeys = { at: Date.now(), keys: j.keys || [], loading: null };
    return accessKeys.keys;
  }).catch((e) => {
    accessKeys.loading = null;
    throw e;
  });
  return accessKeys.loading;
}
async function verifyAccessJWT(request, { anyAud = false, audiences = null } = {}) {
  const token = request.headers.get("cf-access-jwt-assertion") || "";
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  try {
    const header = JSON.parse(new TextDecoder().decode(accessBytes(parts[0])));
    const claims = JSON.parse(new TextDecoder().decode(accessBytes(parts[1])));
    const aud = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    const audOk = Array.isArray(audiences) ? audiences.length > 0 && aud.some((a) => audiences.includes(a)) :
      anyAud ? aud.length > 0 && aud.every((a) => typeof a === "string" && /^[0-9a-f]{32,128}$/i.test(a)) : aud.includes(ACCESS_AUD);
    if (header.alg !== "RS256" || !audOk || claims.iss !== ACCESS_ISSUER) return false;
    if (!claims.exp || Number(claims.exp) * 1000 <= Date.now()) return false;
    if (claims.nbf != null && Number(claims.nbf) * 1000 > Date.now() + 60000) return false;
    const jwk = (await getAccessKeys()).find((k) => k.kid === header.kid && k.kty === "RSA");
    if (!jwk) return false;
    const key = await crypto.subtle.importKey("jwk", jwk, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
    const valid = await crypto.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, key, accessBytes(parts[2]), new TextEncoder().encode(parts[0] + "." + parts[1]));
    return valid ? claims : null;
  } catch {
    return false;
  }
}

// The operator's own Cloudflare Access session. Access authenticates at the edge before this Worker runs, and a
// signed team token for OPERATOR_EMAIL is the strongest identity the gateway can see. The token must be for the
// Access application that protects this hostname: a token minted for another app is not accepted here.
const operatorTokens = new Map();
async function verifiedOperator(request, env) {
  const expected = String(env.OPERATOR_EMAIL || "").trim().toLowerCase();
  const token = request.headers.get("cf-access-jwt-assertion") || "";
  if (!expected || token.length < 40 || token.length > 8192) return false;
  const host = new URL(request.url).hostname.toLowerCase();
  const known = operatorTokens.get(host + "|" + token);
  if (known) { if (known > Date.now()) return true; operatorTokens.delete(host + "|" + token); }
  const audiences = await accessAudiencesFor(env, host);
  if (!audiences.length) return false;
  const claims = await verifyAccessJWT(request, { audiences });
  if (!claims || String(claims.email || "").trim().toLowerCase() !== expected) return false;
  if (operatorTokens.size > 200) operatorTokens.clear();
  operatorTokens.set(host + "|" + token, Math.min(Number(claims.exp) * 1000, Date.now() + 10 * 60000));
  return true;
}
const accessTokens = new Map();
async function accessSignedIn(request, env) {
  const token = request.headers.get("cf-access-jwt-assertion") || "";
  if (token.length < 40 || token.length > 8192) return false;
  const host = new URL(request.url).hostname.toLowerCase();
  const known = accessTokens.get(host + "|" + token);
  if (known) { if (known > Date.now()) return true; accessTokens.delete(host + "|" + token); }
  const audiences = await accessAudiencesFor(env, host);
  if (!audiences.length) return false;
  const claims = await verifyAccessJWT(request, { audiences });
  if (!claims || !claims.email) return false;
  if (accessTokens.size > 500) accessTokens.clear();
  accessTokens.set(host + "|" + token, Math.min(Number(claims.exp) * 1000, Date.now() + 10 * 60000));
  return true;
}
const ownerCleared = new Map();
// A verified operator visit lifts an automatic block on that address, so one false positive cannot lock Will out
// of every site for days. Manual block overrides are never touched.
function clearOwnerAutoBlock(env, ctx, ip) {
  const key = autoKey(ip);
  if (!key || Date.now() - (ownerCleared.get(key) || 0) < 600000) return;
  ownerCleared.set(key, Date.now());
  if (ownerCleared.size > 500) ownerCleared.clear();
  autoCache.delete(key);
  ctx.waitUntil(env.INTEL.get("auto:" + key).then((v) => v ? env.INTEL.delete("auto:" + key) : null).catch(() => {}));
}

function isPublicLookupIp(ip) {
  const n = ip4ToInt(ip);
  if (n !== null) return isPublic([n, n]);
  const w = ipv6Words(ip);
  return !!w && isPublic6(w);
}
async function lookupJson(url, init) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5000);
  try {
    const opts = init || {};
    const res = await fetch(url, { ...opts, signal: controller.signal, headers: { accept: "application/json", ...(opts.headers || {}) } });
    if (!res.ok) throw new Error("HTTP " + res.status);
    return await res.json();
  } finally {
    clearTimeout(timer);
  }
}
function rdapSummary(r) {
  if (!r || typeof r !== "object") return null;
  const entities = (r.entities || []).slice(0, 12).map((e) => {
    const v = (e.vcardArray && e.vcardArray[1]) || [];
    const get = (name) => { const x = v.find((z) => z[0] === name); return x && x[3]; };
    return { handle: e.handle || "", roles: e.roles || [], name: get("fn") || get("org") || "", email: get("email") || "" };
  });
  return { handle: r.handle || "", name: r.name || "", startAddress: r.startAddress || "", endAddress: r.endAddress || "", country: r.country || "", ipVersion: r.ipVersion || "", port43: r.port43 || "", entities };
}
function geoSummary(r) {
  if (!r || typeof r !== "object") return null;
  const security = r.security || {};
  return {
    success: r.success !== false,
    country: r.country || r.country_code || "",
    countryCode: r.country_code || r.countryCode || "",
    region: r.region || "",
    city: r.city || "",
    latitude: typeof r.latitude === "number" ? r.latitude : null,
    longitude: typeof r.longitude === "number" ? r.longitude : null,
    timezone: (r.timezone && (r.timezone.id || r.timezone)) || r.timezone_name || "",
    isp: (r.connection && (r.connection.isp || r.connection.org || r.connection.asn)) || r.org || r.isp || "",
    asn: (r.connection && r.connection.asn) || r.asn || null,
    security: {
      vpn: !!security.vpn,
      proxy: !!security.proxy,
      tor: !!security.tor,
      bot: !!security.bot,
      crawler: !!security.crawler,
      hosting: !!security.hosting
    },
    source: r.source || ""
  };
}
async function threatFoxLookup(env, ip) {
  if (!env.THREATFOX_AUTH_KEY) return { status: "not_configured", matches: [] };
  try {
    const result = await lookupJson("https://threatfox-api.abuse.ch/api/v1/", {
      method: "POST",
      headers: { "content-type": "application/json", "Auth-Key": env.THREATFOX_AUTH_KEY },
      body: JSON.stringify({ query: "search_ioc", search_term: ip, exact_match: true }),
    });
    const rawMatches = Array.isArray(result.data) ? result.data : [];
    const matches = rawMatches.slice(0, 20).map((m) => ({
      id: m.id || "", ioc: m.ioc || "", threatType: m.threat_type || "",
      threatTypeDescription: m.threat_type_desc || "", malware: m.malware_printable || m.malware || "",
      firstSeen: m.first_seen || "", lastSeen: m.last_seen || "", confidence: m.confidence_level || null,
    }));
    return { status: result.query_status || "ok", matchCount: rawMatches.length, matches };
  } catch (e) {
    return { status: "error", error: String(e.message || e).slice(0, 120), matches: [] };
  }
}

function manualAbuseReport(ip, events, report, now = Date.now()) {
  if (!isPublicLookupIp(ip) || (report?.state === "reported" && now - Number(report.at) < 86400000)) return null;
  const hits = [];
  for (const row of events.slice(0, 100)) {
    const ts = Number(row.ts), host = String(row.host || "");
    if (!(ts > now - 7 * 86400000 && ts <= now) || !/^[a-z0-9.-]{1,253}$/i.test(host) ||
        row.action !== "block" || Number(row.status) !== 403 || Number(row.suspicious) !== 1 ||
        row.verified_bot_category || Number(row.verified_bot) === 1 || Number(row.origin_contacted) !== 0 || row.origin_contacted == null) continue;
    const raw = String(row.path || "").replace(/^[A-Z]+ /, "");
    if (!raw.startsWith("/") || raw.startsWith("//")) continue;
    try {
      const target = new URL(raw, "https://" + host);
      if (target.hostname !== host) continue;
      const e = requestEvidence(target, String(row.method || "GET"));
      if (e.pathKey && (e.probe || e.suspiciousText || /\bthreat:(?:probe path|exploit-like path)\b/.test(String(row.reasons || "")))) hits.push({ ts, host, path: e.pathKey });
    } catch { /* malformed historical targets are not evidence */ }
  }
  hits.sort((a,b) => b.ts - a.ts);
  for (const latest of hits) {
    const window = hits.filter(h => h.host === latest.host && h.ts <= latest.ts && h.ts >= latest.ts - 300000);
    const distinct = new Set(window.map(h => h.path)).size;
    if (distinct < 2) continue;
    const start = new Date(Math.min(...window.map(h => h.ts))).toISOString();
    const end = new Date(latest.ts).toISOString();
    return { timestamp:start, comment: "From " + start + " to " + end + " (UTC), this source made at least " + distinct +
      " requests to distinct web application probe targets on " + latest.host +
      ". Our gateway returned HTTP 403 for the recorded requests and did not contact the origin." };
  }
  return null;
}

async function readManualReportEvidence(env,ip) {
  return env.DB.prepare(`SELECT ts,host,path,method,status,action,reasons,origin_contacted,suspicious,verified_bot,verified_bot_category FROM events WHERE ip=? AND ts>? AND action='block' AND status=403 AND suspicious=1 AND origin_contacted=0 AND COALESCE(verified_bot,0)=0 AND COALESCE(verified_bot_category,'')='' AND (reasons LIKE '%threat:probe path%' OR reasons LIKE '%threat:exploit-like path%') AND ${MONITOR_D1} ORDER BY ts DESC LIMIT 100`).bind(ip,Date.now()-7*86400000).all().catch(()=>null);
}

async function getIPDetails(env, ip, ctx, checkedExternal) {
  const since = Date.now() - 7 * 86400e3;
  const [summaryRows, eventRows, reportRows] = await Promise.all([
    env.DB.prepare(`SELECT COUNT(*) hits, SUM(CASE WHEN action IN ('block','challenge') THEN weight ELSE 0 END) mitigated, MAX(score) max_score, MAX(threat_score) threat_score, MAX(automation_score) automation_score, MAX(behavior_score) behavior_score, MAX(confidence) confidence, MAX(ts) last, MAX(city) city, MAX(region) region, MAX(country) country, MAX(asn) asn, MAX(asorg) asorg, MAX(colo) colo, MAX(latitude) latitude, MAX(longitude) longitude, MAX(timezone) timezone, GROUP_CONCAT(DISTINCT mitigation_source) mitigations FROM events WHERE ip=? AND ts>? AND ${MONITOR_D1}`).bind(ip, since).all(),
    env.DB.prepare(`SELECT ts,host,path,ua,method,status,score,threat_score,automation_score,behavior_score,confidence,action,reasons,city,region,country,asn,asorg,colo,latitude,longitude,timezone,mitigation_source,detector_decision,delivery,origin_contacted,suspicious,coverage_code,policy_version,ray_id,verified_bot,verified_bot_category FROM events WHERE ip=? AND ${MONITOR_D1} ORDER BY ts DESC LIMIT 100`).bind(ip).all(),
    readManualReportEvidence(env,ip)
  ]);
  const idx = await getIndex(env, ctx);
  let mask = 0;
  const n = ip4ToInt(ip);
  if (n !== null && idx && idx.v4) mask = lookup(idx.v4, n);
  else if (n === null && idx && idx.v6) { const w = ipv6Words(ip); if (w) mask = lookup6(idx.v6, w); }
  const feedHits = FEEDS.filter((f, bit) => mask & (2 ** bit)).map((f) => ({ id:f.id, name:f.name, category:f.cat, weight:f.w }));
  const feedScore = Math.min(feedHits.reduce((a, f) => a + f.weight, 0), 80);
  const feedConfidence = feedHits.length ? Math.min(100, 25 + feedHits.length * 15 + (feedHits.some((f) => f.id === "threatfox") ? 25 : 0)) : 0;
  const cached = checkedExternal || await env.INTEL.get("ipintel:v3:" + ip, "json").catch(() => null);
  let external = cached;
  if (!external) {
    const results = await Promise.allSettled([
      lookupJson("https://ipwho.is/" + encodeURIComponent(ip)),
      lookupJson("https://rdap.org/ip/" + encodeURIComponent(ip)),
      lookupJson("https://internetdb.shodan.io/" + encodeURIComponent(ip)),
      threatFoxLookup(env, ip),
    ]);
    const geo = results[0].status === "fulfilled" ? geoSummary(results[0].value) : null;
    const rdap = results[1].status === "fulfilled" ? rdapSummary(results[1].value) : null;
    const internetdb = results[2].status === "fulfilled" ? results[2].value : null;
    const threatfox = results[3].status === "fulfilled" ? results[3].value : { status: "error", matches: [] };
    external = { geo, rdap, internetdb, threatfox, lookedAt: Date.now() };
    await env.INTEL.put("ipintel:v3:" + ip, JSON.stringify(external), { expirationTtl: 21600 }).catch(() => {});
  }
  const report=await env.INTEL.get("abuse-report:"+ip,"json").catch(()=>null);
  const eventData = (eventRows.results || []).map(classifyLegacyTelemetry).map((e) => ({ ...e, reasons: e.reasons || "", path: e.path || "", ua: e.ua || "" }));
  const behavior = { requests: eventData.length, uniquePaths: new Set(eventData.map((e) => e.host + e.path)).size, uniqueHosts: new Set(eventData.map((e) => e.host)).size, uniqueUas: new Set(eventData.map((e) => e.ua).filter(Boolean)).size, probeRequests: eventData.filter((e) => /probe|exploit|scanner/i.test(e.reasons || "")).length };
  const row = (summaryRows.results && summaryRows.results[0]) || {};
  const geo=external?.geo||{}, rdap=external?.rdap||{};
  const fieldSources={};
  const choose=(cloud,secondary,name)=>{
    if (cloud !== null && cloud !== undefined && cloud !== "" && cloud !== 0) {fieldSources[name]="Cloudflare";return cloud;}
    if (secondary !== null && secondary !== undefined && secondary !== "" && secondary !== 0) {fieldSources[name]="IPWho.is";return secondary;}
    return null;
  };
  const breakdown={city:choose(row.city,geo.city,"city"),region:choose(row.region,geo.region,"region"),country:choose(row.country,geo.countryCode||geo.country,"country"),asn:choose(row.asn,geo.asn,"asn"),asorg:choose(row.asorg,geo.isp,"asorg"),timezone:choose(row.timezone,geo.timezone,"timezone"),latitude:choose(row.latitude,geo.latitude,"latitude"),longitude:choose(row.longitude,geo.longitude,"longitude"),colo:row.colo||null,networkOwner:rdap.name||rdap.handle||null,registeredCountry:rdap.country||null};
  if (!breakdown.asorg && breakdown.networkOwner) {breakdown.asorg=breakdown.networkOwner;fieldSources.asorg="RDAP (registered owner)";}
  if (breakdown.networkOwner) fieldSources.networkOwner="RDAP";
  if (breakdown.registeredCountry) fieldSources.registeredCountry="RDAP";
  return {
    ip,
    summary: { hits: row.hits || 0, mitigated: row.mitigated || 0, maxScore: row.max_score, threatScore: row.threat_score, automationScore: row.automation_score, behaviorScore: row.behavior_score, confidence: row.confidence, last: row.last || 0, mitigations: row.mitigations || "" },
    cloudflare: { city: row.city || "", region: row.region || "", country: row.country || "", asn: row.asn || null, asorg: row.asorg || "", colo: row.colo || "", latitude: row.latitude, longitude: row.longitude, timezone: row.timezone || "" },
    breakdown, fieldSources, abuseReport:report, manualReport:manualAbuseReport(ip,reportRows?.results || [],report), reportEvidenceUnavailable:reportRows == null,
    localThreatIntel: { score: feedScore, confidence: feedConfidence, sources: feedHits.length, matches: feedHits },
    external,
    behavior,
    events: eventData,
    sources: { geo: "IPWho.is", registration: "RDAP.org", exposure: "Shodan InternetDB", local: "Threat Gateway feeds" },
    generatedAt: Date.now()
  };
}

const overrideCache = new Map();
async function getOverride(env, ip) {
  const now = Date.now(), c = overrideCache.get(ip);
  if (c && now - c.at < 10000) return c.v && Number(c.v.expiresAt) > now ? c.v : null;
  let o;
  try { o = await env.INTEL.get("override:" + ip, "json"); }
  catch { return c && c.v && Number(c.v.expiresAt) > now ? c.v : knownDeny("override:" + ip, now); }
  noteDeny("override:" + ip, o && o.action === "block" ? o : null, o ? Number(o.expiresAt) : 0);
  if (overrideCache.size > 5000) overrideCache.clear();
  overrideCache.set(ip, { at: now, v: o });
  return o && Number(o.expiresAt) > now ? o : null;
}

function barkReady(env) {
  return Boolean(env.BARK_PUBLISH_URL && env.BARK_PUBLISH_AUTH && env.BARK_DEVICE_KEY && env.BARK_ENCRYPTION_KEY && env.BARK_ENCRYPTION_KEY.length === 32);
}
async function sendBark(env, content) {
  if (!barkReady(env)) throw new Error("Bark secrets are not configured");
  const endpoint = new URL(env.BARK_PUBLISH_URL);
  if (endpoint.protocol !== "https:" || endpoint.hostname !== "bark.scotthome.xyz" || !endpoint.pathname.endsWith("/push")) throw new Error("Invalid Bark endpoint");
  const body = String(content).slice(0, 1000);
  const level = /^THREAT GATEWAY ERRORS:|^ATTACK MODE ON, level [2-9]/.test(body) ? "critical" : /^Threat Gateway morning report:|^ATTACK MODE OFF:/.test(body) ? "active" : "timeSensitive";
  const group = "Threat Gateway";
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(env.BARK_ENCRYPTION_KEY), {name:"AES-GCM"}, false, ["encrypt"]);
  const nonce = btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(9)))).replaceAll("+","-").replaceAll("/","_");
  const payload = JSON.stringify({title:"Threat Gateway",body,group,level,sound:level==="critical"?"alarm":"minuet",url:"https://gw.scotthome.xyz"});
  const bytes = new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv:enc.encode(nonce)},key,enc.encode(payload)));
  const cipher = btoa(String.fromCharCode(...bytes));
  const res = await fetch(endpoint.href, {method:"POST",headers:{"Authorization":env.BARK_PUBLISH_AUTH,"Content-Type":"application/json","User-Agent":"ScottHome-ThreatGateway-Notification/1.0"},body:JSON.stringify({device_key:env.BARK_DEVICE_KEY,ciphertext:cipher,iv:nonce,level,ttl:86400}),signal:AbortSignal.timeout(15000)});
  if (!res.ok) throw new Error("Bark HTTP "+res.status);
  const result = await res.json();
  if (result.code !== 200) throw new Error("Bark rejected submission");
  return {status:res.status,body:"Bark accepted encrypted notification"};
}

// Attack mode: automatic stricter fallback while nobody is watching. State lives in KV "attack:mode" and expires on its own.
let attackModeCache = { at: 0, v: null };
async function attackModeState(env) {
  const now = Date.now();
  if (now - attackModeCache.at < 20000) return attackModeCache.v;
  let v = null;
  try { const m = await env.INTEL.get("attack:mode", "json"); if (m && Number(m.until) > now) v = m; } catch { v = attackModeCache.v; }
  attackModeCache = { at: now, v };
  return v;
}
// Attack pressure over the last 30 minutes, from logged block and challenge rows grouped by address and host.
// Addresses are folded into networks (IPv4 address, IPv6 /64) and each network counts for at most 10 requests.
// Level 2 (every site, all cloud clients blocked) also needs several unrelated providers, so one actor on one
// network or provider can never put every site into the strictest mode.
function attackPressure(rows) {
  const nets = new Map(), orgs = new Set(), byHost = new Map();
  for (const r of rows || []) {
    const key = autoKey(String(r.ip || "")); if (!key) continue;
    nets.set(key, (nets.get(key) || 0) + Math.max(0, Number(r.c) || 0));
    orgs.add(String(r.asorg || "").trim().toLowerCase() || "unknown");
    if (r.host) { if (!byHost.has(r.host)) byHost.set(r.host, new Set()); byHost.get(r.host).add(key); }
  }
  let w = 0; for (const c of nets.values()) w += Math.min(c, 10);
  w = Math.round(w);
  const n = nets.size, o = orgs.size;
  let level = n >= 45 || w >= 300 ? 2 : n >= 20 || w >= 120 ? 1 : 0;
  if (level === 2 && o < 5) level = 1;
  if (level === 1 && n < 3) level = 0;
  const hosts = [...byHost].filter(([, s]) => s.size >= 8).sort((a, b) => b[1].size - a[1].size).slice(0, 6).map(([h]) => h);
  return { nets: n, orgs: o, w, level, hosts };
}
async function evaluateAttackMode(env) {
  if (!env.DB) return;
  const now = Date.now();
  const [prev, off] = await Promise.all([env.INTEL.get("attack:mode", "json").catch(() => null), env.INTEL.get("attack:off", "json").catch(() => null)]);
  const active = !!(prev && Number(prev.until) > now);
  if (active && prev.manual) return; // a manually enabled mode runs until you switch it off or it times out
  // A clean crawler denied by site policy is not an attack. Keep actual probes
  // and legacy security evidence, and cap each attacking IP at 10 requests.
  const attackEvidence = "(COALESCE(coverage_code,'') <> 'url-complete;body-unread-policy-block' OR COALESCE(suspicious,0) = 1)";
  // Count attacking networks, not addresses: one IPv6 subscriber can rotate through endless addresses in its own /64.
  const rows = (await env.DB.prepare("SELECT ip, host, COALESCE(asorg,'') asorg, COALESCE(SUM(weight), COUNT(*)) c FROM events WHERE action IN ('block','challenge') AND ts > ? AND " + attackEvidence + " AND COALESCE(asorg,'') NOT LIKE '%Anthropic%' GROUP BY ip, host LIMIT 20000").bind(now - 1800e3).all().catch(() => ({ results: [] }))).results || [];
  const w = attackPressure(rows);
  let level = 0, reason = "", hours = 3;
  level = w.level;
  if (level) reason = w.nets + " attacking networks from " + w.orgs + " providers, " + w.w + " weighted requests in 30 min";
  else {
    const st = await kvJson(env, "status", {});
    const f = st && st.mass_scanner_cidr;
    if (!f || !(Number(f.fetchedAt) > now - 6 * 3600e3)) { reason = "threat-intel feeds stale over 6h"; hours = 2; }
  }
  if (!reason) {
    if (active && Number(prev.level) >= 1 && now - Number(prev.last || prev.since) > 45 * 60e3) {
      await env.INTEL.delete("attack:mode").catch(() => {});
      try { await sendBark(env, "ATTACK MODE OFF: the attack has been quiet for 45 minutes, so the gateway is back to normal thresholds. gw.scotthome.xyz"); } catch {}
    }
    return;
  }
  if (off && Number(off.until) > now) return;
  let hosts = [];
  if (level) {
    hosts = w.hosts;
  }
  const keep = active && Number(prev.last) > now - 1800e3 ? Number(prev.level) || 0 : 0;
  const lvl = Math.max(level, keep);
  await env.INTEL.put("attack:mode", JSON.stringify({ until: now + hours * 3600e3, reason, since: active ? prev.since : now, last: now, level: lvl, hosts }), { expirationTtl: 5 * 3600 });
  if (!active || lvl > (Number(prev.level) || 0)) {
    const scope = lvl >= 2 ? "every site" : hosts.length ? hosts.join(", ") : "all sites";
    const msg = lvl === 0 ? "ATTACK MODE ON (feeds stale): stricter thresholds for " + hours + "h." : "ATTACK MODE ON, level " + lvl + ": " + reason + ". Challenging every visitor on " + scope + ", blocking score 15+" + (lvl >= 2 ? " and all cloud-hosted clients" : "") + ". Auto-ends after 45 quiet minutes. gw.scotthome.xyz";
    try { await sendBark(env, msg); } catch {}
  }
}
/* ---------- Self-learning shared blocklist + live reputation ---------- */
// auto:<ip> (v6: first 4 groups) is written when an IP is blocked for hostile behaviour on ANY domain; it then blocks on ALL domains.
// Repeat offenders stay blocked longer (1d, 3d, 7d, 30d). autonet:<a.b.c> is an observe-only /24 candidate.
// KV config:auto-exempt = JSON array of lowercase ASN-name fragments never learned (e.g. our own test network).
let autoExemptCache = { at: 0, v: [] };
async function autoExempt(env) {
  if (Date.now() - autoExemptCache.at < 60000) return autoExemptCache.v;
  let v = []; try { const j = await env.INTEL.get("config:auto-exempt", "json"); if (Array.isArray(j)) v = j.map((x) => String(x).toLowerCase()); } catch {}
  autoExemptCache = { at: Date.now(), v }; return v;
}
function autoKey(ip) {
  if (!ip) return "";
  if (ip.includes(":")) { const w = ipv6Words(ip); return w ? "v6:" + w.slice(0, 2).map((x) => x.toString(16)).join(":") : ""; }
  return /^\d+\.\d+\.\d+\.\d+$/.test(ip) && ip !== "0.0.0.0" ? ip : "";
}
const autoCache = new Map();
async function getAutoBlock(env, ip) {
  const key = autoKey(ip); if (!key) return null;
  const now = Date.now(), c = autoCache.get(key);
  if (c && now - c.at < 30000) return c.v;
  let v = null;
  try {
    const a = await env.INTEL.get("auto:" + key, { type: "json", cacheTtl: 60 });
    if (a && Number(a.until) > now) v = a;
    // One tenant can control several IPs in a shared /24. Network candidates are never a global deny.
  } catch {
    // A storage error is not an answer: keep enforcing a block this isolate already knew about, and cache nothing.
    return knownDeny("auto:" + key, now);
  }
  noteDeny("auto:" + key, v, v ? Number(v.until) : 0);
  if (autoCache.size > 2000) autoCache.clear();
  autoCache.set(key, { at: now, v });
  return v;
}
// Last known denies (automatic blocks, block overrides, confirmed bad reputation), used only when a storage read
// fails. Failing closed on what was already known never invents a new block, so it cannot lock anyone out.
const denyMemo = new Map();
function noteDeny(key, v, until) {
  if (v && until > Date.now()) { if (denyMemo.size > 5000) denyMemo.clear(); denyMemo.set(key, { v, until }); }
  else denyMemo.delete(key);
}
function knownDeny(key, now = Date.now()) {
  const m = denyMemo.get(key);
  return m && m.until > now ? m.v : null;
}
const repCache = new Map();
async function getConfirmedRep(env, ip) {
  const now = Date.now(), c = repCache.get(ip);
  if (c && now - c.at < 30000) return c.v;
  let v = null;
  try {
    const r = await env.INTEL.get("rep:" + ip, "json");
    if (Number(r?.score) >= 50) v = r;
  } catch { return knownDeny("rep:" + ip, now); }
  noteDeny("rep:" + ip, v, v ? now + 3600e3 : 0);
  if (repCache.size > 5000) repCache.clear();
  repCache.set(ip, { at: now, v });
  return v;
}
async function learnAuto(env, ip, asorg, reason) {
  const key = autoKey(ip); if (!key || !isPublicLookupIp(ip)) return;
  const lo = String(asorg || "").toLowerCase();
  if ((await autoExempt(env)).some((x) => x && lo.includes(x))) return;
  if (await env.INTEL.get("owner:" + ip, { cacheTtl: 300 }).catch(() => null)) return; // the operator's own address
  const now = Date.now();
  const nk0 = netKey(ip);
  if (nk0 && !(recentSeen.get(nk0) > now - 300000)) { recentSeen.set(nk0, now); if (recentSeen.size > 2000) recentSeen.clear(); await env.INTEL.put("recent:" + nk0, JSON.stringify({ ip, at: now }), { expirationTtl: 3600 }).catch(() => {}); }
  const prev = await env.INTEL.get("auto:" + key, "json").catch(() => null);
  if (prev && now - Number(prev.last) < 600000) return; // same episode
  const hits = ((prev && prev.hits) || 0) + 1;
  const days = hits >= 5 ? 30 : hits >= 3 ? 7 : hits >= 2 ? 3 : 1;
  await env.INTEL.put("auto:" + key, JSON.stringify({ until: now + days * 86400e3, hits, days, reason: String(reason).slice(0, 160), first: prev ? prev.first : now, last: now, asorg: String(asorg || "").slice(0, 60) }), { expirationTtl: days * 86400 + 3600 });
  // Network blocks are promoted only by learnNetworks after distinct-IP evidence.
}
async function learnNetworks(env) {
  if (!env.DB) return;
  const rows = (await env.DB.prepare("SELECT DISTINCT ip, asorg FROM events WHERE action='block' AND ts > ? AND ip LIKE '%.%' AND ip NOT LIKE '%:%' AND (reasons LIKE '%probe%' OR reasons LIKE '%exploit%' OR reasons LIKE '%feed:%' OR reasons LIKE '%trap host%') LIMIT 3000").bind(Date.now() - 7 * 86400e3).all().catch(() => ({ results: [] }))).results || [];
  const ex = await autoExempt(env), by = new Map();
  for (const r of rows) {
    if (!/^\d+\.\d+\.\d+\.\d+$/.test(r.ip) || !isPublicLookupIp(r.ip)) continue;
    const lo = String(r.asorg || "").toLowerCase(); if (ex.some((x) => x && lo.includes(x))) continue;
    const k = r.ip.split(".").slice(0, 3).join("."); if (!by.has(k)) by.set(k, new Set()); by.get(k).add(r.ip);
  }
  for (const [k, ips] of by) if (ips.size >= 3) await env.INTEL.put("autonet:" + k, JSON.stringify({ until: Date.now() + 7 * 86400e3, reason: ips.size + " blocked IPs in this /24", n: ips.size }), { expirationTtl: 8 * 86400 });
}
// Live reputation (AbuseIPDB) for borderline visitors only. Inactive until secret ABUSEIPDB_KEY exists. Cached 24h, daily budget 900.
async function liveRep(env, ip) {
  if (!env.ABUSEIPDB_KEY || !isPublicLookupIp(ip)) return null;
  const ck = "rep:" + ip;
  try {
    const c = await env.INTEL.get(ck, { type: "json", cacheTtl: 300 }); if (c) return c.none ? null : c;
    // A shared Durable Object reserves one account-wide quota slot atomically.
    if (!env.RATE || !await env.RATE.get(env.RATE.idFromName("abuseipdb-budget")).reserveExternal("check", ip, 900)) return null;
    const r = await fetch("https://api.abuseipdb.com/api/v2/check?maxAgeInDays=30&ipAddress=" + encodeURIComponent(ip), { headers: { Key: env.ABUSEIPDB_KEY, Accept: "application/json" }, signal: AbortSignal.timeout(1500) });
    if (!r.ok) return null;
    const d = (await r.json()).data || {};
    const out = { score: Number(d.abuseConfidenceScore) || 0, reports: Number(d.totalReports) || 0, usage: String(d.usageType || "").slice(0, 40), tor: !!d.isTor };
    await env.INTEL.put(ck, JSON.stringify(out.score > 0 || out.reports > 0 ? out : { none: 1 }), { expirationTtl: 86400 });
    return out;
  } catch { return null; }
}
// Report only locally observed, repeated web probes. Never report an IP for its UA,
// bot score, hosting provider, feed membership, or a challenge alone.
async function confirmedReportEvidence(env, ip, request, evidence) {
  if (!env.DB || !(evidence.probe || evidence.suspiciousText)) return null;
  const target = new URL(request.url), now = Date.now();
  const paths = new Set([evidence.pathKey]);
  try {
    // Scoring can group IPv6 addresses by /64. Reporting must use this exact IP,
    // actual blocked incidents, and distinct targets from the last five minutes.
    const rows = (await env.DB.prepare("SELECT path,reasons FROM events WHERE ip=? AND host=? AND ts>? AND ts<=? AND action='block' AND status=403 AND suspicious=1 AND COALESCE(verified_bot,0)=0 AND COALESCE(verified_bot_category,'')='' ORDER BY ts DESC LIMIT 100")
      .bind(ip,target.hostname,now-300000,now).all()).results || [];
    for (const row of rows) {
      const saved=String(row.path||""), raw=saved.replace(/^[A-Z]+ /, "");
      if (!raw.startsWith("/")) continue;
      const prior=requestEvidence(new URL(raw,target.origin),saved.split(" ",1)[0]||"GET");
      if (prior.probe || prior.suspiciousText || /threat:(?:probe path|exploit-like path)/.test(String(row.reasons||""))) paths.add(prior.pathKey);
    }
  } catch { return null; }
  return paths.size >= 2 ? { count:paths.size, host:target.hostname, observedAt:new Date(now).toISOString() } : null;
}
async function reportConfirmedScanner(env, ip, evidence, behavior, sc, request, crawler) {
  if (env.ABUSEIPDB_REPORT_ENABLED !== "true" || !env.ABUSEIPDB_KEY || !env.RATE ||
      !isPublicLookupIp(ip) || !evidence.suspicious ||
      behavior.distinctProbes < 2 || sc.confidence < 65 || sc.threatScore < 45 ||
      crawler === "verified" || request.cf?.botManagement?.verifiedBot === true || request.cf?.verifiedBotCategory) return;
  // Decide from local incident evidence; neither local lists nor AbuseIPDB history are a report gate.
  const observed=await confirmedReportEvidence(env,ip,request,evidence);
  if (!observed) return;
  const previous=await env.INTEL.get("abuse-report:"+ip,"json").catch(()=>null);
  if (previous?.state === "reported" && Date.now() - previous.at < 86400000) return;
  if (!await env.RATE.get(env.RATE.idFromName("abuseipdb-budget")).reserveExternal("report",ip,100)) return;
  const indicator=evidence.probe ? "web application probe path" : "exploit-like input pattern";
  const comment="At " + observed.observedAt + ", this IP made at least " + observed.count +
    " distinct blocked web application probe requests within five minutes against " + observed.host +
    " over HTTPS (port 443). The observed " + request.method + " request matched a " + indicator + " and was blocked with HTTP 403.";
  await submitAbuseReport(env,ip,comment,observed.observedAt);
}
async function submitAbuseReport(env,ip,comment,timestamp) {
  // Do not publish raw paths, queries, headers or bodies.
  const body=new URLSearchParams({ip,categories:"21",comment,timestamp});
  let state="unconfirmed", status=null;
  try {
    const response=await fetch("https://api.abuseipdb.com/api/v2/report",{method:"POST",headers:{Key:env.ABUSEIPDB_KEY,Accept:"application/json","content-type":"application/x-www-form-urlencoded"},body,signal:AbortSignal.timeout(3000)});
    status=response.status;
    const result=response.ok ? await response.json().catch(()=>null) : null;
    state=response.ok && canonicalClientIp(result?.data?.ipAddress)===ip ? "reported" : response.ok ? "unconfirmed" : "failed";
  } catch {}
  await env.INTEL.put("abuse-report:"+ip,JSON.stringify({state,status,at:Date.now(),category:21}),{expirationTtl:172800}).catch(()=>{});
  return {state,status};
}
/* ---------- Crawler verification, tripwires, honeypot ---------- */
const CRAWLER_SRC = { google: ["https://developers.google.com/static/search/apis/ipranges/googlebot.json", "https://developers.google.com/static/search/apis/ipranges/special-crawlers.json", "https://developers.google.com/static/search/apis/ipranges/user-triggered-fetchers.json"], bing: ["https://www.bing.com/toolbox/bingbot.json"], apple: ["https://search.developer.apple.com/applebot.json"] };
const CRAWLER_UA = [["google", /Googlebot|Google-InspectionTool|GoogleOther|AdsBot-Google|Storebot-Google|Mediapartners-Google|Google-Read-Aloud|FeedFetcher-Google/i], ["bing", /bingbot|BingPreview|adidxbot|msnbot/i], ["apple", /Applebot/i]];
async function refreshCrawlerRanges(env) {
  const out = {};
  for (const [k, urls] of Object.entries(CRAWLER_SRC)) {
    const cidrs = [];
    for (const u of urls) { try { const r = await fetch(u, { headers: { "user-agent": "scotthome-threat-gateway/2.0" }, cf: { cacheTtl: 0 } }); if (!r.ok) continue; const j = await r.json(); for (const p of j.prefixes || []) { const c = p.ipv4Prefix || p.ipv6Prefix; if (c) cidrs.push(c); } } catch {} }
    if (cidrs.length) out[k] = cidrs;
  }
  if (!Object.keys(out).length) return;
  const prev = (await env.INTEL.get("crawler:ranges", "json").catch(() => null)) || {};
  await env.INTEL.put("crawler:ranges", JSON.stringify({ ...prev, ...out, at: Date.now() }));
}
let crawlerCache = { at: 0, v: null };
function v6big(ip) { const w = ipv6Words(ip); if (!w) return null; let x = 0n; for (const n of w) x = (x << 32n) | BigInt(n); return x; }
async function crawlerRanges(env) {
  const now = Date.now(); if (crawlerCache.v && now - crawlerCache.at < 600000) return crawlerCache.v;
  const raw = (await env.INTEL.get("crawler:ranges", "json").catch(() => null)) || {};
  const v = {};
  for (const [k, list] of Object.entries(raw)) {
    if (!Array.isArray(list)) continue; v[k] = { v4: [], v6: [] };
    for (const c of list) {
      const [a, b] = String(c).split("/"); if (!a) continue;
      if (a.includes(":")) { const x = v6big(a), bits = Number(b); if (x !== null && Number.isInteger(bits) && bits >= 0 && bits <= 128) v[k].v6.push([x >> BigInt(128 - bits), bits]); }
      else { const r = cidrToRange(a, b); if (r) v[k].v4.push(r); }
    }
  }
  crawlerCache = { at: now, v }; return v;
}
async function crawlerVerdict(env, ua, ip) {
  let key = ""; for (const [k, re] of CRAWLER_UA) if (re.test(ua)) { key = k; break; }
  if (!key) return null;
  const r = (await crawlerRanges(env))[key];
  if (!r || (!r.v4.length && !r.v6.length)) return null; // ranges unknown: fail open
  if (ip.includes(":")) { const x = v6big(ip); if (x === null) return "spoofed"; return r.v6.some(([net, bits]) => (x >> BigInt(128 - bits)) === net) ? "verified" : "spoofed"; }
  const n = ip4ToInt(ip); if (n === null) return "spoofed";
  return r.v4.some(([s, e]) => n >= s && n <= e) ? "verified" : "spoofed";
}
// Trap hosts only. Paths listed in robots.txt are bait: only crawlers that harvest robots.txt or follow hidden links ever touch them.
const TRIP_RE = /^\/(admin-backup|private-uploads|staging-old|db-dumps|internal-api-v1|secrets|gcloud-keys|aws-keys|firebase-admin|credentials-backup|config-old|backups|wp-backup)(\/|$)/i;
const earlySeen = new Map();
const HONEY_RE = /^\/(wp-login\.php|wp-admin\/?|administrator\/?)$/i;
const ROBOTS_TXT = ["User-agent: *", "Disallow: /admin-backup/", "Disallow: /private-uploads/", "Disallow: /staging-old/", "Disallow: /db-dumps/", "Disallow: /internal-api-v1/", "Disallow: /secrets/", "Disallow: /gcloud-keys/", "Disallow: /aws-keys/", "Disallow: /firebase-admin/", "Disallow: /credentials-backup/", "Disallow: /config-old/", "Disallow: /backups/", "Disallow: /wp-backup/"].join(String.fromCharCode(10)) + String.fromCharCode(10);
async function sha256Short(s) {
  const d = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(s)));
  return [...new Uint8Array(d)].slice(0, 8).map((x) => x.toString(16).padStart(2, "0")).join("");
}
async function honeypot(request, env, ctx, url, ip, ua, cf, record, detectorDecision = "unknown") {
  const headers = { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-robots-tag": "noindex, nofollow" };
  let err = "";
  if (request.method === "POST") {
    let user = "", pwd = "";
    try { const bytes = request.body ? await boundedBody(request, 16 * 1024) : new Uint8Array(0); if (!bytes) { record("reject", 413, { detector_decision:"reject", delivery:"rejected", origin_contacted:0, suspicious:1 }); return new Response("Request body too large", { status:413, headers:{"cache-control":"no-store"} }); } const p = new URLSearchParams(new TextDecoder().decode(bytes)); user = (p.get("log") || p.get("username") || p.get("user") || "").slice(0, 60); pwd = (p.get("pwd") || p.get("password") || p.get("pass") || "").slice(0, 40); } catch {}
    ctx.waitUntil(env.INTEL.put("honey:" + Date.now() + ":" + Math.random().toString(36).slice(2, 7), JSON.stringify({ ts: Date.now(), ip, cc: cf.country || "", asorg: String(cf.asOrganization || "").slice(0, 60), host: url.hostname, ua: ua.slice(0, 120), user, pwdHash: pwd ? await sha256Short(pwd) : "", pwdLen: pwd.length }), { expirationTtl: 14 * 86400 }).catch(() => {}));
    ctx.waitUntil(learnAuto(env, ip, cf.asOrganization || "", "honeypot login attempt").catch(() => {}));
    record("decoy", 200, { detector_decision:detectorDecision, delivery:"decoy", origin_contacted:0, suspicious:1, mitigationSource:"Threat Gateway · fake login response" });
    err = user ? '<div id="login_error"><strong>Error:</strong> The password you entered for the username <strong>' + esc(user) + '</strong> is incorrect.</div>' : '<div id="login_error"><strong>Error:</strong> The username field is empty.</div>';
  } else record("decoy", 200, { detector_decision:detectorDecision, delivery:"decoy", origin_contacted:0, suspicious:1, mitigationSource:"Threat Gateway · fake login response" });
  const html = '<!DOCTYPE html><html lang="en-US"><head><meta charset="UTF-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Log In</title><style>body{background:#f0f0f1;font:14px sans-serif}#login{width:320px;margin:8% auto}form{background:#fff;padding:24px;border:1px solid #c3c4c7}input{width:100%;box-sizing:border-box;margin:6px 0 14px;padding:6px}#login_error{border-left:4px solid #d63638;background:#fff;padding:12px;margin:0 0 16px}</style></head><body class="login"><div id="login"><h1 style="text-align:center">Log In</h1>' + err + '<form name="loginform" id="loginform" action="/wp-login.php" method="post"><label>Username or Email Address<input type="text" name="log"></label><label>Password<input type="password" name="pwd"></label><input type="submit" name="wp-submit" value="Log In"><input type="hidden" name="redirect_to" value="/wp-admin/"></form></div></body></html>';
  return new Response(request.method === "HEAD" ? null : html, { status: 200, headers });
}
/* ---------- Campaigns, self-tuning feed weights, morning digest ---------- */
let TUNE = {};
let tuneCache = { at: 0, v: {} };
async function getTune(env) {
  const now = Date.now(); if (now - tuneCache.at < 300000) return tuneCache.v;
  const j = await env.INTEL.get("tune:weights", "json").catch(() => null);
  tuneCache = { at: now, v: (j && j.m) || {} }; return tuneCache.v;
}
let campCache = { at: 0, v: { ua: [], asn: [], tls: [] } };
async function campaigns(env) {
  const now = Date.now(); if (now - campCache.at < 60000) return campCache.v;
  const [u, a, tl] = await Promise.all([env.INTEL.get("camp:ua", "json").catch(() => null), env.INTEL.get("camp:asn", "json").catch(() => null), env.INTEL.get("camp:tls", "json").catch(() => null)]);
  campCache = { at: now, v: { ua: Array.isArray(u) ? u : [], asn: Array.isArray(a) ? a : [], tls: Array.isArray(tl) ? tl : [] } }; return campCache.v;
}
// A tool or network seen behind several different blocked IPs is a campaign: block it on sight.
async function learnCampaigns(env) {
  if (!env.DB) return;
  const ex = await autoExempt(env);
  const rows = (await env.DB.prepare("SELECT ip, ua, asorg, ja4 FROM events WHERE action='block' AND ts > ? AND (reasons LIKE '%probe%' OR reasons LIKE '%exploit%' OR reasons LIKE '%trap host%' OR reasons LIKE '%tripwire%' OR reasons LIKE '%honeypot%' OR reasons LIKE '%feed:%') LIMIT 5000").bind(Date.now() - 7 * 86400e3).all().catch(() => ({ results: [] }))).results || [];
  const uas = new Map(), asns = new Map(), tlsm = new Map();
  for (const r of rows) {
    const lo = String(r.asorg || "").toLowerCase();
    if (ex.some((x) => x && lo.includes(x))) continue;
    const ua = normUa(r.ua);
    const fp = String(r.ja4 || ""); if (/^tls:/.test(fp)) { if (!tlsm.has(fp)) tlsm.set(fp, new Set()); tlsm.get(fp).add(r.ip); }
    if (ua.length >= 6 && !/^Mozilla\/5\.0 \(/.test(ua) && !CRAWLER_UA.some(([, re]) => re.test(ua))) { const k = ua.toLowerCase().slice(0, 100); if (!uas.has(k)) uas.set(k, new Set()); uas.get(k).add(r.ip); }
    if (lo && !/cloudflare|google|microsoft|amazon|anthropic|apple|akamai|fastly|comcast|verizon|at&t|spectrum|charter/.test(lo)) { if (!asns.has(lo)) asns.set(lo, new Set()); asns.get(lo).add(r.ip); }
  }
  const ua = [...uas].filter(([, s]) => s.size >= 3).map(([k]) => k).slice(0, 200);
  const asn = [...asns].filter(([, s]) => s.size >= 5).map(([k]) => k).slice(0, 100);
  const humanFp = new Set(((await env.DB.prepare("SELECT DISTINCT ja4 FROM events WHERE action IN ('verified','pass') AND ja4 LIKE 'tls:%' AND ts > ?").bind(Date.now() - 7 * 86400e3).all().catch(() => ({ results: [] }))).results || []).map((x) => x.ja4));
  const tls = [...tlsm].filter(([k, s]) => s.size >= 3 && !humanFp.has(k)).map(([k]) => k).slice(0, 200);
  await env.INTEL.put("camp:tls", JSON.stringify(tls), { expirationTtl: 8 * 86400 });
  await env.INTEL.put("camp:ua", JSON.stringify(ua), { expirationTtl: 8 * 86400 });
  await env.INTEL.put("camp:asn", JSON.stringify(asn), { expirationTtl: 8 * 86400 });
}
// Daily: weigh each feed by how often its hits coincide with hostile behaviour (probes, exploits, tripwires).
async function tuneFeeds(env) {
  const prev = await env.INTEL.get("tune:weights", "json").catch(() => null);
  if (prev && prev.at && Date.now() - prev.at < 20 * 3600e3) return;
  const r = await fetch("https://api.cloudflare.com/client/v4/accounts/" + ACCOUNT_ID + "/analytics_engine/sql", { method: "POST", headers: { authorization: "Bearer " + env.CF_OPS_TOKEN }, body: "SELECT blob7 AS reasons, count() AS n FROM threat_gateway_requests WHERE timestamp > NOW() - INTERVAL '14' DAY AND blob7 LIKE '%feed:%' GROUP BY blob7 LIMIT 3000", signal: AbortSignal.timeout(20000) });
  if (!r.ok) throw new Error("tune AE " + r.status);
  const rows = (await r.json()).data || [];
  const t = {}, h = {};
  for (const row of rows) {
    const rs = String(row.reasons || ""), n = Number(row.n) || 0;
    const hostile = /probe path|exploit-like|tripwire|honeypot|decoy|multiple distinct probe/i.test(rs);
    for (const m of rs.matchAll(/feed:([a-z0-9_]+)/g)) { t[m[1]] = (t[m[1]] || 0) + n; if (hostile) h[m[1]] = (h[m[1]] || 0) + n; }
  }
  const m = {}, stats = {};
  for (const id of Object.keys(t)) { if (t[id] < 15) continue; const p = (h[id] || 0) / t[id]; m[id] = Math.round(Math.min(1.3, 0.8 + 0.6 * p) * 100) / 100; stats[id] = [t[id], h[id] || 0]; }
  await env.INTEL.put("tune:weights", JSON.stringify({ at: Date.now(), m, stats }));
}
async function morningDigest(env) {
  const d = new Date(); if (d.getUTCHours() !== 13 || d.getUTCMinutes() >= 30 || !env.DB) return;
  const today = d.toISOString().slice(0, 10);
  if ((await env.INTEL.get("digest:last")) === today) return;
  const since = Date.now() - 86400e3;
  const q = async (s) => (await env.DB.prepare(s).bind(since).all().catch(() => ({ results: [] }))).results || [];
  const tot = await q(`SELECT action, COUNT(*) n, COUNT(DISTINCT ip) ips FROM events WHERE ts > ? AND COALESCE(asorg,'') NOT LIKE '%Anthropic%' AND ${MONITOR_D1} GROUP BY action`);
  const top = await q(`SELECT ip, MAX(country) cc, MAX(asorg) org, COUNT(*) n, MAX(reasons) reasons FROM events WHERE ts > ? AND action='block' AND COALESCE(asorg,'') NOT LIKE '%Anthropic%' AND ${MONITOR_D1} GROUP BY ip ORDER BY n DESC LIMIT 3`);
  const get = (a) => tot.find((x) => x.action === a) || { n: 0, ips: 0 };
  const blocked = get("block"), chal = get("challenge");
  const honey = await env.INTEL.list({ prefix: "honey:", limit: 200 }).then((l) => l.keys.filter((k) => Number(k.name.split(":")[1]) > since).length).catch(() => 0);
  const camp = await campaigns(env);
  const mode = await env.INTEL.get("attack:mode").then((v) => !!v).catch(() => false);
  const facts = "Last 24 hours. Blocked requests: " + blocked.n + " from " + blocked.ips + " IPs (all got a 403 and never reached the sites). Challenged: " + chal.n + ". Top blocked sources: " + (top.map((x) => (/^[A-Z]{2}$/.test(x.cc || "") ? x.cc : "unknown") + " " + String(x.org || "").replace(/[^A-Za-z0-9 .,&-]/g, "").slice(0, 28) + " x" + Math.max(0, Number(x.n) || 0) + " (" + String(x.reasons || "").replace(/\s*\+\d+/g, "").replace(/[^A-Za-z0-9 :,/._-]/g, "").slice(0, 50) + ")").join("; ") || "none") + ". Honeypot login attempts captured: " + honey + ". Known attacker tools and networks being auto-blocked: " + (camp.ua.length + camp.asn.length) + ". Attack mode active: " + (mode ? "yes" : "no") + ".";
  let text = "";
  try { const ai = await meteredAI(env, "emerging", { messages: [{ role: "system", content: "You write a short morning security text message for a website owner. Plain English, at most 55 words, no markdown, no emojis. Say how many requests were blocked and anything notable. Use only the facts given and do not invent anything." }, { role: "user", content: redactForInference(facts) }], max_tokens: 130 }); text = String((ai && ai.response) || "").trim(); } catch {}
  if (text.length < 20) text = "Blocked " + blocked.n + " requests from " + blocked.ips + " IPs and challenged " + chal.n + " in the last 24h. " + honey + " honeypot logins captured. Attack mode: " + (mode ? "on" : "off") + ".";
  await sendBark(env, "Threat Gateway morning report: " + text.slice(0, 430));
  await env.INTEL.put("digest:last", today, { expirationTtl: 172800 });
}
/* ---------- Bypass-attempt detection: block dodging, disguised requests, ignoring the challenge ---------- */
const recentSeen = new Map();
const INTERNAL_IP_RE = /(?:^|[\s,=\["])(?:127\.|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|0\.0\.0\.0|::1(?![\w:])|localhost)/i;
function disguiseSignals(request, url) {
  const h = request.headers, out = []; let pts = 0;
  const raw = String(request.url || ""), st = raw.indexOf("/", raw.indexOf("//") + 2);
  const pq = st >= 0 ? raw.slice(st).split("#")[0] : "", pathOnly = pq.split("?")[0];
  if (/%2e%2e|%252e|\.\.;|%c0%af|%c1%9c|%2e\.|\.%2e/i.test(pathOnly)) { pts += 40; out.push("encoded path traversal"); }
  else if (/%00/i.test(pq)) { pts += 40; out.push("null byte in URL"); }
  else if (/%25[0-9a-f]{2}/i.test(pathOnly)) { pts += 30; out.push("double-encoded path"); }
  else if (/%5c|\\/i.test(pathOnly)) { pts += 25; out.push("backslash path trick"); }
  else if (pathOnly.includes("/./")) { pts += 20; out.push("dot-segment path"); }
  else if (pathOnly.includes("//")) { pts += 15; out.push("repeated slashes in path"); }
  for (const n of ["x-forwarded-for", "x-real-ip", "x-client-ip", "x-originating-ip", "x-remote-ip", "x-remote-addr", "x-cluster-client-ip", "x-custom-ip-authorization", "true-client-ip", "forwarded"]) {
    const v = h.get(n); if (v && INTERNAL_IP_RE.test(v)) { pts += 40; out.push("spoofed internal client IP in " + n); break; }
  }
  if (h.get("x-original-url") || h.get("x-rewrite-url") || h.get("x-override-url")) { pts += 40; out.push("URL-rewrite header"); }
  const xfh = (h.get("x-forwarded-host") || h.get("x-host") || h.get("x-http-host-override") || "").toLowerCase();
  if (xfh && xfh.split(":")[0] !== url.hostname.toLowerCase()) { pts += 25; out.push("host header override"); }
  const mo = (h.get("x-http-method-override") || h.get("x-method-override") || "").toUpperCase();
  if (mo && mo !== request.method.toUpperCase()) { pts += 30; out.push("method override header"); }
  return { pts: Math.min(70, pts), why: out };
}
// Short plain-English attack summary for SMS alerts: rules first, Workers AI polishes it, 3s cap.
// Why each list flags an IP, in plain words (used in alerts so the text says what the list reported, not just its name).
const FEED_WHY = { spamhaus_drop: "hijacked/criminal network", spamhaus_drop_v6: "hijacked/criminal network", feodo: "botnet command server", threatfox: "malware infrastructure", botvrij: "malware indicator", dshield: "reported attacker (SANS DShield)", isc_top: "top internet attacker (SANS ISC)", et_compromised: "compromised machine", et_block: "known attacker", cins: "known attacker", binarydefense: "known attacker", ipsum3: "on 3+ blocklists", firehol_l1: "attacker list", firehol_l2: "attacker list", firehol_l3: "attacker list (30d)", firehol_abusers_1d: "abuser in last 24h", firehol_webserver: "attacks web servers", firehol_webclient: "abusive web client", mass_scanner: "internet-wide scanner", mass_scanner_cidr: "internet-wide scanner", blocklist_de: "reported for attacks", bl_apache: "reported attacking web servers", bl_bots: "reported bot attacks", bl_login: "reported login brute force", greensnow: "brute-force source", bruteforceblocker: "SSH brute-force source", stopforumspam_7d: "spam bot", botscout_1d: "spam bot", sblam: "spam source", tor_exit: "Tor exit node", spam_bots: "spam bot", nerd_bad: "bad reputation across many sources (CESNET NERD)", honeypot_web: "caught abusing websites (Project Honey Pot)", brute_force: "brute-force source", open_proxies: "open proxy", vpn_ranges: "VPN/proxy network" };
function listedFor(reasons) {
  const out = [];
  for (const m of String(reasons || "").matchAll(/feed:([a-z0-9_]+)/g)) { const w = FEED_WHY[m[1]]; if (w && !out.includes(w)) out.push(w); }
  return out.slice(0, 3).join(", ");
}
function attackKind(i) {
  const t = ((i.path || "") + " " + (i.reasons || "") + " " + (i.ua || "")).toLowerCase();
  if (/\.env|credentials|secrets|aws|\.git|config\.env|backup/.test(t)) return "hunting for leaked secrets/config files";
  if (/wp-|xmlrpc|wordpress/.test(t)) return "probing for WordPress admin/install pages";
  if (/union select|etc\/passwd|\.\.\/|cmd=|exploit|cgi-bin|stok=/.test(t)) return "trying an injection/exploit payload";
  if (/phpmyadmin|adminer|server-status|actuator/.test(t)) return "probing for admin/database panels";
  if (/multiple distinct probe|fan-out/.test(t)) return "sweeping many paths looking for weak spots";
  if (/feed:/.test(t)) return "a known bad IP from threat blocklists";
  if (/no user-agent|bot-like|automation/.test(t)) return "an automated bot with no real browser";
  return "suspicious scanning";
}
async function attackSummary(env, i) {
  const why = listedFor(i.reasons);
  const fallback = "Attacker is " + attackKind(i) + "." + (why ? " Existing threat feed: " + why + "." : "");
  if (!env.AI) return fallback;
  try {
    const p = new Promise((resolve) => setTimeout(() => resolve(fallback), 3000));
    const run = meteredAI(env, "critical", { max_tokens: 60, messages: [
      { role: "system", content: "You write one short plain-English sentence (max 22 words) for a text-message alert saying what kind of attack this is and what the attacker wants. No greeting, no hedging, no markdown." },
      // Request paths, headers and network names are written by the requester, so only fixed local categories reach the model.
      { role: "user", content: "Attack category: " + attackKind(i) + "\nThreat-list categories: " + (why || "none") + "\nWrite a short summary using only these categories." } ] })
      .then((r) => { const t = String((r && (r.response || r.result || "")) || "").replace(/\s+/g, " ").trim(); return t && t.length < 220 ? t : fallback; }).catch(() => fallback);
    return await Promise.race([run, p]);
  } catch { return fallback; }
}
function alertText(i, summary) {
  const status = i.action === "block" ? "MITIGATED - blocked with 403, nothing reached your site." : i.action ? "NOT BLOCKED - only " + i.action + "." : "Blocked.";
  return status + " " + (i.ip || "?") + " (" + [i.country, i.asorg].filter(Boolean).join(", ") + ") on " + i.host + ". " + summary + " Gateway score " + (i.score != null ? i.score : "?") + "/100. gw.scotthome.xyz";
}
function queueSendblueAlert(env, ctx, host, reason, info) {
  if (!env.RATE || !barkReady(env)) return;
  ctx.waitUntil((async () => {
    const now = Date.now(), gate = env.RATE.get(env.RATE.idFromName("gateway-alert-budget-v1"));
    const ok = await gate.reserveIncident(host, now).catch(() => false);
    if (!ok) return;
    let state = "accepted";
    try { const i = info ? { ...info, host } : { host, reasons: reason }; await sendBark(env, alertText(i, await attackSummary(env, i))); }
    catch { state = "submission-failed"; }
    await env.INTEL.put("alert:last", JSON.stringify({host, reason, state, at:now}),{expirationTtl:7*86400}).catch(() => {});
  })().catch(() => {}));
}

/* ---------- Learning layer ---------- */
let learnCache = { at: 0, v: null };
async function getLearn(env) {
  const now = Date.now();
  if (learnCache.v && now - learnCache.at < 60e3) return learnCache.v;
  const v = (await env.INTEL.get("learn", "json").catch(() => null)) || {};
  learnCache = { at: now, v };
  return v;
}
function netKey(ip) {
  if (!ip) return "";
  if (ip.includes(":")) { const w = ipv6Words(ip); return w ? "v6:" + w[0].toString(16) + ":" + w[1].toString(16) : ""; }
  const p = ip.split(".");
  return p.length === 4 ? p[0] + "." + p[1] + "." + p[2] : "";
}
const ownerSeen = new Map();
function markOwner(env, ctx, ip) {
  if (!isPublicLookupIp(ip) || Date.now() - (ownerSeen.get(ip) || 0) < 3600e3) return;
  ownerSeen.set(ip, Date.now());
  ctx.waitUntil(env.INTEL.put("owner:" + ip, "1", { expirationTtl: 14 * 86400 }).catch(() => {}));
}
async function cfGraphql(token, query) {
  const r = await fetch("https://api.cloudflare.com/client/v4/graphql", { method: "POST", headers: { authorization: "Bearer " + token, "content-type": "application/json" }, body: JSON.stringify({ query }) });
  const j = await r.json().catch(() => ({}));
  if (!r.ok || j.errors) throw new Error("graphql " + r.status + " " + JSON.stringify(j.errors || "").slice(0, 160));
  return j.data;
}
async function kvJson(env, key, dflt) { return (await env.INTEL.get(key, "json").catch(() => null)) || dflt; }
async function learnFromTraffic(env) {
  const now = Date.now(), from = new Date(now - 60 * 60000).toISOString(), to = new Date(now - 60000).toISOString();
  const cfg = await kvJson(env, "cfg", { private: [] });
  const byIp = new Map(), nets = new Map(), notes = [];
  let coverage = 0;
  if (env.CF_API_TOKEN) {
    const query = zone => `query{viewer{zones(filter:{zoneTag:${JSON.stringify(zone)}}){firewallEventsAdaptiveGroups(limit:1000,filter:{datetime_geq:"${from}",datetime_lt:"${to}",action:"block",source:"firewallManaged"},orderBy:[count_DESC]){count dimensions{clientIP clientRequestHTTPHost action source}}}}}`;
    try {
      const results=await Promise.allSettled(CF_ZONE_IDS.map(zone=>cfGraphql(env.CF_API_TOKEN,query(zone))));
      const available=results.flatMap(r=>r.status==="fulfilled"?(r.value?.viewer?.zones||[]):[]);
      if (results.some(r=>r.status==="rejected")) notes.push(" some managed WAF zones unavailable".trim());
      for (const zone of available) {
        if (!Array.isArray(zone.firewallEventsAdaptiveGroups)) continue;
        coverage++;
        if (zone.firewallEventsAdaptiveGroups.length >= 1000) notes.push("at least one zone reached its query cap");
        for (const { count, dimensions: row } of zone.firewallEventsAdaptiveGroups) {
          const n = Number(count);
          if (row?.action !== "block" || row.source !== "firewallManaged" || !Number.isFinite(n) || n < 1 || !isPublicLookupIp(row.clientIP)) continue;
          const item = byIp.get(row.clientIP) || { hits: 0, hosts: new Set() };
          item.hits += n;
          if (row.clientRequestHTTPHost) item.hosts.add(row.clientRequestHTTPHost);
          byIp.set(row.clientIP, item);
        }
      }
    } catch { notes.push("managed WAF evidence unavailable"); }
  } else notes.push("Cloudflare read token is not configured");
  const badIps = Object.create(null), badNets = Object.create(null);
  let accepted = 0;
  for (const [ip, e] of [...byIp].filter(([,e]) => e.hits >= 5).sort((a,b) => b[1].hits - a[1].hits).slice(0,250)) {
    if (await env.INTEL.get("owner:" + ip).catch(() => null)) continue;
    const override = await getOverride(env, ip);
    if (override?.action === "allow") continue;
    badIps[ip] = { until: now + 75 * 60000, why: "managed WAF evidence", hits: e.hits, hosts: e.hosts.size };
    accepted++;
    const k = netKey(ip);
    if (!k) continue;
    const n = nets.get(k) || { ips: 0, hits: 0 };
    n.ips++; n.hits += e.hits; nets.set(k,n);
  }
  for (const [k,n] of nets) if (n.ips >= 3 && n.hits >= 25) badNets[k] = { until: now + 75 * 60000, ...n };
  const learn = { at: now, badNets, asnRep: {}, feedMult: {}, private: Array.isArray(cfg.private) ? cfg.private : [] };
  const last = { at: now, badIps: accepted, badNets: Object.keys(badNets).length, asnRep: 0, feedTuned: 0,
    mode: "observe-only", evidence: "managed-waf-blocks", evidenceAvailable: coverage > 0, coverage, expectedZones: CF_ZONE_IDS.length, notes };
  await Promise.all([env.INTEL.put("learn", JSON.stringify(learn)), env.INTEL.put("learn:ips", JSON.stringify(badIps))]);
  await env.INTEL.put("learn:last", JSON.stringify(last));
  learnCache = { at: 0, v: null };
  return last;
}

/* ---------- Attack drill (removable) ---------- */

let CF_ZONE_IDS = ["516a0fb7d7534c446b61bba4077e3bf9","00a8558fea97e5286e20834ea00203de","c84cb192192d61117152ee95a682f900","4a152b839d882bfc1e260ebfdb875c26"];

function isCloudflareMonitorEdge(d) {
  if (d.clientRequestHTTPHost !== "play.scotthome.xyz" || Number(d.clientAsn) !== 13335) return false;
  if (d.clientRequestPath === "/__gw/healthz") return /Cloudflare-Healthchecks\/1\.0/i.test(String(d.userAgent || ""));
  // The old monitor had no reliable User-Agent in our stored events. Its
  // observed root request was blocked by the verified-bot policy.
  return d.clientRequestPath === "/" &&
    (Number(d.edgeResponseStatus) === 403 || String(d.action || "").toLowerCase() === "block");
}

async function cloudflareEdgeSummary(env, range) {
  if (!env.CF_API_TOKEN) return { configured: false, error: "Cloudflare read-only token is not configured." };
  const hours = range === "7d" ? 168 : 24, now = Date.now(), from = new Date(now - hours * 3600000).toISOString(), to = new Date(now).toISOString();
  const cacheKey = "cf-edge-summary:v2:" + (range === "7d" ? "7d" : "24h");
  const cached = await env.INTEL.get(cacheKey, "json").catch(() => null);
  if (cached && cached.from === from.slice(0, 13)) return cached;
  const query = "query($zone:String!,$from:DateTime!,$to:DateTime!){viewer{zones(filter:{zoneTag:$zone}){firewallEventsAdaptiveGroups(limit:1000,filter:{datetime_geq:$from,datetime_lt:$to},orderBy:[count_DESC]){count dimensions{action source clientCountryName clientIP clientAsn clientRequestHTTPHost clientRequestPath userAgent}}}}}";
  const actions = {}, sources = {}, countries = {}; let events = 0, zones = 0, deniedZones = [], windowsOk = 0;
  const windows = range === "7d" ? 7 : 1;
  for (const zoneTag of CF_ZONE_IDS) {
    let zoneOk = false;
    for (let w = 0; w < windows; w++) {
      const windowTo = new Date(now - w * 86400000 - 1000).toISOString(), windowFrom = new Date(now - (w + 1) * 86400000).toISOString();
      const res = await fetch("https://api.cloudflare.com/client/v4/graphql", { method: "POST", headers: { "authorization": "Bearer " + env.CF_API_TOKEN, "content-type": "application/json" }, body: JSON.stringify({ query, variables: { zone: zoneTag, from: windowFrom, to: windowTo } }) });
      const body = await res.json().catch(() => ({}));
      if (!res.ok || body.errors || !body.data) { if (!zoneOk) deniedZones.push(zoneTag); break; }
      zoneOk = true; windowsOk++;
      for (const zone of (body.data.viewer?.zones || [])) for (const row of (zone.firewallEventsAdaptiveGroups || [])) {
        const n = Number(row.count || 0), d = row.dimensions || {}, action = String(d.action || "unknown").toLowerCase(), source = String(d.source || "unknown"), country = String(d.clientCountryName || "unknown");
        if (isCloudflareMonitorEdge(d) || String(d.clientRequestPath || "") === "/__diag") continue;
        events += n; actions[action] = (actions[action] || 0) + n; sources[source] = (sources[source] || 0) + n; countries[country] = (countries[country] || 0) + n;
      }
    }
    if (zoneOk) zones++;
  }
    const isMitigation = k => /block|challenge|captcha|js_challenge|managed_challenge/i.test(k);
  const mitigated = Object.keys(actions).filter(isMitigation).reduce((n,k) => n + actions[k], 0);
  const sort = o => Object.keys(o).map(k => ({ k, n: o[k] })).sort((a,b) => b.n - a.n).slice(0, 8);
  const out = { configured: true, ok: windowsOk > 0, partial: windowsOk < windows * CF_ZONE_IDS.length, windowsOk, windowsExpected: windows * CF_ZONE_IDS.length, from: from.slice(0, 13), to, events, mitigated, actions: sort(actions), sources: sort(sources), countries: sort(countries), zones: zones, skippedZones: deniedZones.length, checkedAt: Date.now() };
  if (out.ok) await env.INTEL.put(cacheKey, JSON.stringify(out), { expirationTtl: 60 }).catch(() => {});
  return out;
}

async function cloudflareForensics(env, range) {
  if (!env.CF_API_TOKEN) return { configured: false, error: "Cloudflare read-only token is not configured." };
  const hours = range === "7d" ? 168 : 24, now = Date.now(), from = new Date(now - hours * 3600000).toISOString(), to = new Date(now).toISOString();
  const cacheKey = "cf-forensics:v2:" + (range === "7d" ? "7d" : "24h"), cached = await env.INTEL.get(cacheKey, "json").catch(() => null);
  if (cached && cached.from === from.slice(0, 13)) return cached;
  const query = "query($zone:String!,$from:DateTime!,$to:DateTime!){viewer{zones(filter:{zoneTag:$zone}){httpRequestsAdaptiveGroups(limit:1000,filter:{datetime_geq:$from,datetime_leq:$to},orderBy:[count_DESC]){count dimensions{clientIP clientCountryName clientAsn clientASNDescription clientRequestHTTPHost clientRequestPath clientRequestHTTPMethodName userAgent coloCode edgeResponseStatus securityAction securitySource verifiedBotCategory}}}}}";
  const attackQuery = "query($zone:String!,$from:DateTime!,$to:DateTime!){viewer{zones(filter:{zoneTag:$zone}){firewallEventsAdaptiveGroups(limit:1000,filter:{datetime_geq:$from,datetime_leq:$to},orderBy:[count_DESC]){count dimensions{action source clientCountryName clientIP clientAsn clientRequestHTTPHost clientRequestPath userAgent}}}}}";
  const basicQuery = "query($zone:String!,$from:DateTime!,$to:DateTime!){viewer{zones(filter:{zoneTag:$zone}){httpRequestsAdaptiveGroups(limit:1000,filter:{datetime_geq:$from,datetime_leq:$to},orderBy:[count_DESC]){count dimensions{clientIP clientCountryName clientAsn clientRequestHTTPHost clientRequestPath clientRequestHTTPMethodName userAgent coloCode edgeResponseStatus securityAction securitySource verifiedBotCategory}}}}}";
  const byIp = {}, byPath = {}, byCountry = {}, byAsn = {}, byHost = {}, mitigated = {}, skipped = [];
  let events = 0, attackEvents = 0, availableZones = 0, attackZones = 0, capped = false;
  const add = (map, key, n) => { key = String(key || "unknown"); map[key] = (map[key] || 0) + n; };
  const authHeaders = { "authorization": "Bearer " + env.CF_API_TOKEN, "content-type": "application/json" };
  const deadline = AbortSignal.timeout(3300);
  const request = async (q, variables) => {
    try {
      const res = await fetch("https://api.cloudflare.com/client/v4/graphql", { method: "POST", headers: authHeaders, body: JSON.stringify({ query: q, variables }), signal: deadline });
      const data = await res.json();
      return res.ok && !data.errors && data.data ? data.data.viewer?.zones?.[0] : null;
    } catch { return null; }
  };
  const pairs = await Promise.all(CF_ZONE_IDS.map(async (zone) => {
    const vars = { zone, from, to };
    const recent = { zone, from: new Date(now - 86400000 + 60000).toISOString(), to };
    const [http, firewall] = await Promise.all([request(query,vars).then(x => x || request(basicQuery,vars)), request(attackQuery,recent)]);
    return { zone, http, firewall };
  }));
  for (const { zone: zoneTag, http, firewall } of pairs) {
    if (!http) skipped.push(zoneTag); else availableZones++;
    if (firewall) attackZones++;
    if ((http?.httpRequestsAdaptiveGroups?.length || 0) >= 1000 || (firewall?.firewallEventsAdaptiveGroups?.length || 0) >= 1000) capped = true;
    for (const row of (http?.httpRequestsAdaptiveGroups || [])) {
      const n = Number(row.count || 0), d = row.dimensions || {}, ip = String(d.clientIP || "unknown"), path = String(d.clientRequestPath || ""), ua = String(d.userAgent || "");
      if (isCloudflareMonitorEdge(d) || path === "/__diag" || path === "/__diag/") continue;
      events += n; add(byHost, d.clientRequestHTTPHost, n);
      if (d.clientRequestHTTPHost === "play.scotthome.xyz") continue; // Keep ordinary public-app activity aggregate only.
      add(byPath, path, n); add(byCountry, d.clientCountryName, n); add(byAsn, d.clientAsn || "unknown", n);
      if (!byIp[ip]) byIp[ip] = { ip, n: 0, country: d.clientCountryName || "unknown", asn: d.clientAsn || "unknown", asorg: d.clientASNDescription || "", colo: d.coloCode || "", hosts: {}, paths: {}, methods: {}, agents: {}, actions: {} };
      byIp[ip].n += n; add(byIp[ip].hosts, d.clientRequestHTTPHost, n); add(byIp[ip].paths, path, n); add(byIp[ip].methods, d.clientRequestHTTPMethodName, n); add(byIp[ip].agents, ua || "unknown", n); add(byIp[ip].actions, d.securityAction || "unknown", n);
    }
    for (const row of (firewall?.firewallEventsAdaptiveGroups || [])) {
        const n = Number(row.count || 0), d = row.dimensions || {}, ip = String(d.clientIP || "unknown"), action = String(d.action || "unknown").toLowerCase();
        if (isCloudflareMonitorEdge(d) || String(d.clientRequestPath || "") === "/__diag") continue;
        if (!/^(block|challenge|managed_challenge|js_challenge)$/.test(action)) continue;
        attackEvents += n; add(mitigated, action, n);
        if (ip !== "unknown") {
          if (!byIp[ip]) byIp[ip] = { ip, n: 0, country: d.clientCountryName || "unknown", asn: d.clientAsn || "unknown", asorg: d.clientASNDescription || "", colo: "", hosts: {}, paths: {}, methods: {}, agents: {}, actions: {} };
          byIp[ip].mitigated = (byIp[ip].mitigated || 0) + n; byIp[ip].lastAction = action; byIp[ip].source = d.source || "Cloudflare firewall";
        }
    }
  }
  const top = map => Object.keys(map).map(k => ({ k, n: map[k] })).sort((a,b) => b.n - a.n).slice(0, 12);
  const topIps = Object.values(byIp).sort((a,b) => (b.mitigated||0)-(a.mitigated||0) || b.n-a.n).slice(0, 40).map(x => ({ ip:x.ip, n:x.n, mitigated:x.mitigated||0, country:x.country, asn:x.asn, asorg:x.asorg||"", colo:x.colo||"", source:x.source||"", action:x.lastAction||"", hosts:top(x.hosts).slice(0,3), paths:top(x.paths).slice(0,3), methods:top(x.methods).slice(0,2), agents:top(x.agents).slice(0,2), actions:top(x.actions).slice(0,3) }));
  const out = { configured:true, ok:availableZones > 0 || attackZones > 0, partial:availableZones < CF_ZONE_IDS.length || attackZones < CF_ZONE_IDS.length || capped, capped, attackZones, expectedZones:CF_ZONE_IDS.length, from:from.slice(0,13), to, events, attackEvents, availableZones, skippedZones:skipped.length, uniqueIps:Object.keys(byIp).length, topIps, topPaths:top(byPath), topCountries:top(byCountry), topAsns:top(byAsn), topHosts:top(byHost), mitigations:top(mitigated), attackWindow:"last ~24h", requestWindow:range === "7d" ? "7d" : "24h", checkedAt:Date.now() };
  if (out.ok) await env.INTEL.put(cacheKey, JSON.stringify(out), { expirationTtl:60 }).catch(() => {});
  return out;
}

// HOURS on UTC boundaries. Existing rolling snapshots have a different meaning; never reuse that table.
const EDGE_HOUR = 3600000;
const EDGE_LATENESS_MS = 10 * 60000;
const EDGE_GROUP_LIMIT = 1000;
const EDGE_MITIGATIONS = new Set(["block","challenge","js_challenge","managed_challenge"]);
const EDGE_HOUR_DDL = "CREATE TABLE IF NOT EXISTS cf_edge_hour_v1 (zone TEXT NOT NULL, bucket INTEGER NOT NULL, events INTEGER NOT NULL, mitigations INTEGER NOT NULL, sampled INTEGER NOT NULL, groups TEXT NOT NULL, observed INTEGER NOT NULL, PRIMARY KEY(zone,bucket)) WITHOUT ROWID";
const EDGE_COVERAGE_DDL = "CREATE TABLE IF NOT EXISTS cf_edge_hour_source_v1 (zone TEXT PRIMARY KEY NOT NULL, status TEXT NOT NULL, requested_from INTEGER NOT NULL, requested_to INTEGER NOT NULL, observed INTEGER NOT NULL) WITHOUT ROWID";
const EDGE_HOUR_PUT = "INSERT INTO cf_edge_hour_v1 (zone,bucket,events,mitigations,sampled,groups,observed) VALUES (?,?,?,?,?,?,?) ON CONFLICT(zone,bucket) DO UPDATE SET events=excluded.events,mitigations=excluded.mitigations,sampled=excluded.sampled,groups=excluded.groups,observed=excluded.observed WHERE excluded.observed >= cf_edge_hour_v1.observed";
const EDGE_COVERAGE_PUT = "INSERT INTO cf_edge_hour_source_v1 (zone,status,requested_from,requested_to,observed) VALUES (?,?,?,?,?) ON CONFLICT(zone) DO UPDATE SET status=excluded.status,requested_from=excluded.requested_from,requested_to=excluded.requested_to,observed=excluded.observed WHERE excluded.observed >= cf_edge_hour_source_v1.observed";
const EDGE_HOURLY_QUERY = "query EdgeHours($zone:String!,$from:DateTime!,$to:DateTime!){viewer{zones(filter:{zoneTag:$zone}){firewallEventsAdaptiveGroups(limit:1000,filter:{datetime_geq:$from,datetime_lt:$to},orderBy:[datetimeHour_ASC]){count avg{sampleInterval} dimensions{datetimeHour action source}}}}}";
function normalizeEdgeHours(groups,from,to) {
  if (!Array.isArray(groups)) return {status:"unavailable"};
  if (groups.length >= EDGE_GROUP_LIMIT) return {status:"capped"};
  const hours = new Map(), seen = new Set();
  for (let ts=from;ts<to;ts+=EDGE_HOUR) hours.set(ts,{bucket:ts,events:0,mitigations:0,sampled:false,groups:[]});
  for (const group of groups) {
    const dim=group?.dimensions, row=hours.get(Date.parse(dim?.datetimeHour)), n=Number(group?.count);
    const action=dim?.action, source=dim?.source, sample=Number(group?.avg?.sampleInterval);
    if (!row || group.count == null || !Number.isSafeInteger(n) || n<0 || typeof action!=="string" || typeof source!=="string" || !action || !source || action.length>64 || source.length>64) return {status:"invalid"};
    const key=JSON.stringify([row.bucket,action,source]);
    if(seen.has(key)) return {status:"invalid"};
    seen.add(key);
    row.events+=n;
    if (EDGE_MITIGATIONS.has(action)) row.mitigations+=n;
    row.sampled ||= !(sample === 1);
    row.groups.push([action,source,n]);
  }
  return {status:"ok",hours:[...hours.values()]};
}
async function readEdgeHoursFromCloudflare(env,zone,from,to) {
  try {
    const r=await fetch("https://api.cloudflare.com/client/v4/graphql",{
      method:"POST",headers:{authorization:"Bearer "+env.CF_API_TOKEN,"content-type":"application/json"},
      signal:AbortSignal.timeout(8500),body:JSON.stringify({query:EDGE_HOURLY_QUERY,variables:{zone,from:new Date(from).toISOString(),to:new Date(to).toISOString()}})});
    const j=await r.json();
    if (!r.ok || j.errors || j?.data?.viewer?.zones?.length!==1) return {status:"unavailable"};
    return normalizeEdgeHours(j.data.viewer.zones[0].firewallEventsAdaptiveGroups,from,to);
  } catch {return {status:"unavailable"};}
}
async function ingestEdgeHours(env,now=Date.now()) {
  if (!env.DB || !env.CF_API_TOKEN) return;
  const to=Math.floor((now-EDGE_LATENESS_MS)/EDGE_HOUR)*EDGE_HOUR, from=to-6*EDGE_HOUR;
  await env.DB.batch([env.DB.prepare(EDGE_HOUR_DDL),env.DB.prepare(EDGE_COVERAGE_DDL)]);
  return Promise.allSettled(CF_ZONE_IDS.map(async zone=>{
    const result=await readEdgeHoursFromCloudflare(env,zone,from,to);
    const writes=(result.hours||[]).map(h=>env.DB.prepare(EDGE_HOUR_PUT).bind(zone,h.bucket,h.events,h.mitigations,h.sampled?1:0,JSON.stringify(h.groups),now));
    writes.push(env.DB.prepare(EDGE_COVERAGE_PUT).bind(zone,result.status,from,to,now));
    return env.DB.batch(writes);
  }));
}
async function readEdgeHourlyDashboard(env,range,now=Date.now()) {
  const expected=CF_ZONE_IDS.length, to=Math.floor((now-EDGE_LATENESS_MS)/EDGE_HOUR)*EDGE_HOUR, from=to-(range==="7d"?168:24)*EDGE_HOUR;
  const [bucketResult,sourceResult]=await env.DB.batch([
    env.DB.prepare("SELECT bucket,COUNT(*) zones,SUM(events) events,SUM(mitigations) mitigations,MAX(sampled) sampled,MIN(observed) oldest FROM cf_edge_hour_v1 WHERE bucket >= ? AND bucket < ? GROUP BY bucket ORDER BY bucket").bind(from,to),
    env.DB.prepare("SELECT status,COUNT(*) zones,MIN(observed) oldest FROM cf_edge_hour_source_v1 GROUP BY status")]);
  const byBucket=new Map(bucketResult.results.map(x=>[Number(x.bucket),x]));
  const rows=[];
  for(let t=from;t<to;t+=EDGE_HOUR){
    const r=byBucket.get(t), zones=Number(r?.zones||0);
    rows.push({bucket:t,zones,expectedZones:expected,coverage:zones===expected?"full":zones?"partial":"missing",
      events:r?Number(r.events):null,mitigations:r?Number(r.mitigations):null,sampled:r?!!r.sampled:null,asOf:r?Number(r.oldest):null});
  }
  return {kind:"firewall-event-buckets-v1",from,to,expectedZones:expected,sourceCoverage:sourceResult.results,rows};
}

async function persistCloudflareSnapshot(env, cf) {
  if (!env.DB || !cf || !cf.ok || cf.partial || cf.requestWindow !== "24h") return;
  const bucket = Math.floor(Date.now() / 3600000) * 3600000;
  const top = (v) => JSON.stringify(Array.isArray(v) ? v.slice(0, 12) : []);
  await env.DB.prepare("INSERT INTO cf_hourly (bucket,events,mitigated,unique_ips,top_ips,top_countries,top_paths,actions,updated_at) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(bucket) DO UPDATE SET events=excluded.events, mitigated=excluded.mitigated, unique_ips=excluded.unique_ips, top_ips=excluded.top_ips, top_countries=excluded.top_countries, top_paths=excluded.top_paths, actions=excluded.actions, updated_at=excluded.updated_at").bind(bucket, Number(cf.events || 0), Number(cf.attackEvents || 0), Number(cf.uniqueIps || (Array.isArray(cf.topIps) ? cf.topIps.length : 0)), top(cf.topIps), top(cf.topCountries), top(cf.topPaths), top(cf.mitigations), Date.now()).run().catch(() => {});
  await env.DB.prepare("DELETE FROM cf_hourly WHERE bucket < ?").bind(Date.now() - 30 * 86400000).run().catch(() => {});
}

function fallbackIpAnalysis(input) {
  const s=input.summary||{}, threat=Number(s.threatScore||0), auto=Number(s.automationScore||0), behavior=Number(s.behaviorScore||0), flags=(input.flags||[]).join(", "), parts=[];
  if (threat) parts.push("Threat signals contributed "+threat+" points.");
  if (auto) parts.push("Automation signals contributed "+auto+" points.");
  if (behavior) parts.push("The request pattern contributed "+behavior+" behavior points.");
  if (flags) parts.push("External intelligence flagged "+flags+".");
  if (!parts.length) parts.push("No strong threat, automation, or abnormal-behavior signal was recorded.");
  const score=Number(s.maxScore||0), verdict=score>=70?"High threat score":score>=40?"Suspicious signals":"Low risk in observed traffic";
  return verdict+". "+parts.join(" ")+" Observed "+Number(s.hits||0)+" request(s) from "+String(input.network||"this network")+".";
}

async function generateIpAnalysis(env, input) {
  const fallback=fallbackIpAnalysis(input);
  if (!env.AI) return { text: fallback, source: "signal summary" };
  try {
    const prompt="Explain this web-security decision in plain English for a non-expert. Do not identify a person, do not claim intent, and do not invent facts. Use 2 or 3 short sentences. Mention the strongest signals and the recorded delivery outcome. Decoy means a local fake response, not origin access. Do not infer delivery from score alone. Data: "+JSON.stringify({decision:input.decision,score:input.summary?.maxScore,threat:input.summary?.threatScore,automation:input.summary?.automationScore,behavior:input.summary?.behaviorScore,hits:input.summary?.hits,mitigated:input.summary?.mitigated,network:input.network,flags:input.flags,reasons:input.reasons});
    const answer=await meteredAI(env,"dashboard",{messages:[{role:"system",content:"You are a careful security dashboard explainer. Be factual, concise, and clear."},{role:"user",content:redactForInference(prompt)}],max_tokens:180,temperature:0.2});
    const text=String(answer?.response||"").trim();
    if (text) return { text, source: "Workers AI" };
  } catch (e) { console.error("IP AI failure", String(e?.message||e).slice(0,160)); }
  return { text: fallback, source: "signal summary" };
}

function isNoiseTelemetry(request) {
  // User-Agent and URL are caller-controlled. Keep evidence until a monitor is authenticated.
  return false;
}

const ATTACK_INTELLIGENCE_PANEL = String.raw`<style id="gateway-analyst-style">
.ga{--ga-line:var(--ln,rgba(255,255,255,.08));--ga-muted:var(--mu,#8a95a4);--ga-text:var(--tx,#e9edf2);--ga-surface:var(--p2,#10151c);color:var(--ga-text);background:var(--p,#0b0f14);border:1px solid var(--ga-line);border-radius:14px;padding:14px 20px;margin:0;min-width:0;font:13px/1.45 var(--sf,system-ui)}
.ga-head{display:flex;justify-content:space-between;align-items:flex-start;gap:16px;margin-bottom:8px}.ga-title{font-size:15px;font-weight:650;letter-spacing:-.01em}.ga-sub{font-size:12px;color:var(--ga-muted);margin-top:3px}.ga-head-right{display:flex;align-items:center;gap:12px}
.ga-live{display:inline-flex;align-items:center;gap:7px;color:#83d9aa;background:rgba(77,211,150,.08);border:1px solid rgba(77,211,150,.2);border-radius:999px;padding:4px 9px;font-size:11px;white-space:nowrap}.ga-live:before{content:"";width:6px;height:6px;border-radius:50%;background:#59d79d;box-shadow:0 0 8px #59d79d}
.ga-numbers{display:flex;align-items:center;gap:14px;flex-wrap:wrap;padding:7px 0 9px;border-top:1px solid var(--ga-line);color:var(--ga-muted);font-size:11px}.ga-numbers b{color:var(--ga-text);font-weight:700;font-variant-numeric:tabular-nums;margin-right:3px}.ga-numbers .ga-origin b{color:var(--amb,#e9bc6b)}
.ga-body{display:grid;grid-template-columns:minmax(230px,.78fr) minmax(0,1.22fr);gap:12px}.ga-feed,.ga-focus{border:1px solid var(--ga-line);border-radius:10px;background:var(--ga-surface);min-width:0}.ga-feed{display:flex;flex-direction:column;overflow:hidden}.ga-feed-top{display:flex;justify-content:space-between;align-items:center;padding:10px 12px;border-bottom:1px solid var(--ga-line);font-size:11px;font-weight:650}.ga-feed-top span{color:var(--ga-muted);font-weight:400}
.ga-items{overflow:auto;max-height:198px;scrollbar-color:#344657 transparent}.ga-item{width:100%;display:grid;grid-template-columns:3px minmax(0,1fr) auto;align-items:center;gap:10px;text-align:left;background:none;border:0;border-bottom:1px solid var(--ga-line);padding:7px 12px;color:var(--ga-text);font:inherit;cursor:pointer;min-height:46px}.ga-item:last-child{border-bottom:0}.ga-item:hover,.ga-item[aria-pressed="true"]{background:rgba(112,190,235,.075)}.ga-item:focus-visible,.ga-action:focus-visible,.ga-toggle:focus-visible{outline:2px solid var(--cy,#72c9e7);outline-offset:-2px}
.ga-mark{height:27px;border-radius:4px;background:var(--cy,#72c9e7)}.ga-mark.warn{background:var(--amb,#e9bc6b)}.ga-mark.high{background:var(--red,#ff5c66)}.ga-item-main{min-width:0}.ga-item-main strong{display:block;font-size:11.5px;text-transform:capitalize;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.ga-item-main small{display:block;color:var(--ga-muted);font-size:10.5px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.ga-item-count{font-size:12px;font-weight:700;font-variant-numeric:tabular-nums}
.ga-feed-foot{margin-top:auto;padding:8px 12px;border-top:1px solid var(--ga-line);display:flex;justify-content:space-between;align-items:center;gap:8px;color:var(--ga-muted);font-size:10.5px}.ga-toggle{background:transparent;border:0;color:var(--cy,#72c9e7);font:600 11px var(--sf,system-ui);cursor:pointer;padding:4px}
.ga-focus{padding:12px 15px;min-height:210px}.ga-kicker{color:var(--cy,#72c9e7);font-size:10px;font-weight:750;letter-spacing:.1em;text-transform:uppercase}.ga-focus h3{font-size:17px;line-height:1.2;letter-spacing:-.02em;text-transform:capitalize;margin:4px 0 3px}.ga-target{font-size:11px;color:var(--ga-muted);margin-bottom:8px}.ga-facts{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:8px}.ga-fact{border:1px solid var(--ga-line);background:#0b1016;border-radius:7px;padding:5px 8px;color:var(--ga-muted);font-size:10.5px;white-space:nowrap}.ga-fact b{color:var(--ga-text);font-size:12px;margin-right:3px}.ga-outcome{border-left:2px solid var(--red,#ff5c66);background:rgba(255,92,102,.055);padding:7px 9px;border-radius:0 6px 6px 0;margin-bottom:7px;color:var(--ga-text);font-size:11.5px}.ga-outcome.warn{border-color:var(--amb,#e9bc6b);background:rgba(233,188,107,.06)}.ga-evidence{color:var(--ga-muted);font-size:11.5px;line-height:1.5;overflow-wrap:anywhere}.ga-evidence strong{color:var(--ga-text);font-weight:600}.ga-evidence code{color:#a3ccdc;font:11px var(--mf,monospace)}.ga-actions{display:flex;align-items:center;gap:12px;margin-top:9px}.ga-action{border:1px solid rgba(111,193,235,.34);border-radius:8px;background:linear-gradient(110deg,#153045,#192532);color:#d5f1ff;padding:7px 11px;font:600 11.5px var(--sf,system-ui);cursor:pointer}.ga-action:hover{border-color:var(--cy,#72c9e7);background:#1b3a50}.ga-action:disabled{opacity:.65;cursor:wait}.ga-actions small{color:var(--ga-muted);font-size:10.5px}
.ga-report{margin-top:12px;border:1px solid rgba(96,194,237,.25);background:radial-gradient(circle at 0 0,rgba(48,151,205,.19),transparent 55%),#101a24;border-radius:9px;padding:12px 13px;box-shadow:inset 2px 0 #64cbed}.ga-report-top{display:flex;justify-content:space-between;align-items:center;gap:12px;color:#9edaff;font-size:10px;letter-spacing:.09em;text-transform:uppercase;font-weight:750}.ga-report-top span{color:var(--ga-muted);font-weight:500;letter-spacing:0;text-transform:none}.ga-report-grid{display:grid;grid-template-columns:minmax(0,1.4fr) minmax(170px,.6fr);gap:14px;margin-top:11px}.ga-report-label{font-size:9px;letter-spacing:.08em;text-transform:uppercase;color:#81a8bb;font-weight:750}.ga-report-body,.ga-report-next{font-size:12px;line-height:1.55;margin-top:4px}.ga-report-next{color:#bad4e2;border-left:1px solid rgba(150,205,230,.16);padding-left:14px}.ga-report-foot{font-size:10px;color:var(--ga-muted);margin-top:9px}.ga-report.loading .ga-report-body{height:32px;max-width:75%;border-radius:5px;background:linear-gradient(90deg,#1b2b37,#254458,#1b2b37);background-size:200% 100%;animation:ga-pulse 1.5s ease-in-out infinite;color:transparent}@keyframes ga-pulse{to{background-position-x:-200%}}
.ga-proof{margin-top:5px;color:var(--ga-muted);font-size:11px}.ga-proof summary{cursor:pointer;color:var(--cy,#72c9e7);width:max-content}.ga-proof .ga-evidence{padding:3px 0 0 10px}.ga-how{border-top:1px solid var(--ga-line);margin-top:8px;padding-top:7px;color:var(--ga-muted);font-size:11px}.ga-how summary{cursor:pointer;list-style:none;width:max-content;color:var(--cy,#72c9e7)}.ga-how summary::-webkit-details-marker{display:none}.ga-how p{margin:8px 0 0;max-width:850px;line-height:1.55}
@media(max-width:800px){.ga-body{grid-template-columns:1fr}.ga-items{max-height:172px}.ga-focus{min-height:0}.ga-head{gap:8px}.ga-sub{max-width:340px}.ga-numbers{gap:8px 13px}}@media(max-width:480px){.ga{padding:15px}.ga-head-right{align-self:flex-start}.ga-live{font-size:0;padding:7px}.ga-live:before{width:7px;height:7px}.ga-numbers{font-size:10px}.ga-actions{align-items:flex-start;flex-direction:column;gap:5px}.ga-report-grid{grid-template-columns:1fr}.ga-report-next{border-left:0;border-top:1px solid rgba(150,205,230,.16);padding:9px 0 0}}
</style><script>
(function attackIntelligencePanel(){
  const main=document.querySelector(".tg .wrap");
  const panel=document.createElement("section");panel.className=(main?"panel ":"")+"ga";panel.setAttribute("aria-label","Attack analyst");
  const make=(parent,tag,className,text)=>{const el=document.createElement(tag);if(className)el.className=className;if(text!=null)el.textContent=String(text);parent.append(el);return el};
  const head=make(panel,"header","ga-head");
  const titleBox=make(head,"div");make(titleBox,"div","ga-title","Attack analyst");make(titleBox,"div","ga-sub","Observed patterns and outcomes across your sites");
  const headRight=make(head,"div","ga-head-right");make(headRight,"span","ga-live","Observe only");
  const numbers=make(panel,"div","ga-numbers");const status=make(numbers,"span",null,"Reading recorded activity…");status.setAttribute("role","status");
  const body=make(panel,"div","ga-body");
  const feed=make(body,"div","ga-feed"),feedTop=make(feed,"div","ga-feed-top");make(feedTop,"strong",null,"Incident patterns");make(feedTop,"span",null,"24 hours");
  const items=make(feed,"div","ga-items");const feedFoot=make(feed,"div","ga-feed-foot");const feedNote=make(feedFoot,"span",null,"Worker observations only");const toggle=make(feedFoot,"button","ga-toggle","View all");toggle.type="button";toggle.hidden=true;
  const focus=make(body,"article","ga-focus");
  const how=make(panel,"details","ga-how");make(how,"summary",null,"How this analyst works  ↗");
  make(how,"p",null,"Gateway rules record suspicious requests. The analyst labels path and signal patterns, groups them by site and technique after quiet periods, then counts IPs, unique paths, blocks, challenges and origin contact. Workers AI only writes an on-demand explanation from bounded facts. It does not inspect request bodies, decide blocks, or change rules.");
  if(main)main.insertBefore(panel,main.querySelector(":scope > .panel"));else document.body.prepend(panel);
  const controller=new AbortController(),timer=setTimeout(()=>controller.abort(),8000);
  fetch("/api/incidents",{credentials:"same-origin",signal:controller.signal})
    .then(r=>{if(!r.ok)throw Error("HTTP "+r.status);return r.json()})
    .then(data=>{
      if(!data.available){status.textContent=data.reason||"Incident evidence unavailable.";return}
      const rows=data.incidents||[];
      numbers.replaceChildren();
      const stat=(n,label,cls="")=>{const el=make(numbers,"span",cls);make(el,"b",null,Number(n).toLocaleString());el.append(" "+label)};
      stat(rows.length,"groups");stat(rows.reduce((n,r)=>n+Number(r.blocked||0),0),"blocked in shown groups");
      stat(rows.reduce((n,r)=>n+Number(r.originContacted||0),0),"reached origin","ga-origin");
      if(!rows.length){make(focus,"p","ga-evidence","No classified suspicious requests in the available records.");feedNote.textContent="No recent patterns";return}
      const featured=[...rows].sort((a,b)=>(Number(b.originContacted>0)-Number(a.originContacted>0))||b.requests-a.requests||b.last-a.last)[0];
      const ordered=[featured,...rows.filter(r=>r.id!==featured.id)];
      let expanded=false,selected=featured;
      const time=ms=>new Date(ms).toLocaleString(undefined,{month:"short",day:"numeric",hour:"numeric",minute:"2-digit"});
      const tone=r=>r.originContacted||r.type==="possible exploit"?"high":r.type==="secret-file probe"||r.type==="software probing"?"warn":"";
      function renderFeed(){
        items.replaceChildren();
        const shown=expanded?ordered:ordered.slice(0,3);
        for(const row of shown){
          const button=make(items,"button","ga-item");button.type="button";button.setAttribute("aria-pressed",String(row.id===selected.id));
          make(button,"span","ga-mark "+tone(row));
          const label=make(button,"span","ga-item-main");make(label,"strong",null,row.type);make(label,"small",null,row.host+" · "+time(row.last));
          make(button,"span","ga-item-count",row.requests);
          button.onclick=()=>{selected=row;renderFeed();renderFocus(row)};
        }
        toggle.hidden=ordered.length<=3;
        toggle.textContent=expanded?"Show less":"View all "+ordered.length;
        feedNote.textContent=(data.truncatedGroups?data.truncatedGroups+" older groups omitted · ":"")+"Worker observations";
      }
      function renderFocus(row){
        focus.replaceChildren();
        make(focus,"div","ga-kicker",row.originContacted?"Review origin activity":row.requests>=5?"Most active pattern":"Recorded pattern");
        make(focus,"h3",null,row.type);
        make(focus,"div","ga-target",row.host+" · "+row.target+" · last seen "+time(row.last));
        const facts=make(focus,"div","ga-facts");
        for(const [value,label] of [[row.requests,"requests"],[row.distinctIps,"IPs"],[row.distinctPaths??"—","paths"]]){
          const chip=make(facts,"span","ga-fact");make(chip,"b",null,value);chip.append(" "+label);
        }
        if(row.durationMs>=1000){const chip=make(facts,"span","ga-fact");make(chip,"b",null,row.durationMs<60000?"<1":Math.ceil(row.durationMs/60000));chip.append(" "+(row.durationMs<60000?"minute":"minutes"))}
        const result=row.originContacted?row.originContacted+" reached origin · check origin logs":row.originUnknown?row.originUnknown+" origin outcomes unknown":row.blocked===row.requests?"All recorded requests blocked before origin":"No confirmed origin contact";
        make(focus,"div","ga-outcome"+(row.originContacted?" warn":""),result);
        const clues=(row.targetHints||[]).filter(x=>x.name!=="other routes");
        if(clues.length){const evidence=make(focus,"div","ga-evidence");make(evidence,"strong",null,"Target clues: ");evidence.append(clues.slice(0,3).map(x=>x.name+" ("+x.count+")").join(" · "))}
        else {const evidence=make(focus,"div","ga-evidence");make(evidence,"strong",null,"Observed: ");evidence.append(row.evidence)}
        if(row.samplePaths?.length||row.relatedTechniques?.length){const proof=make(focus,"details","ga-proof");make(proof,"summary",null,"Recorded evidence");
          if(row.samplePaths?.length){const paths=make(proof,"div","ga-evidence");make(paths,"strong",null,"Sample paths: ");paths.append(row.samplePaths.slice(0,2).join(" · "))}
          if(row.relatedTechniques?.length){const related=make(proof,"div","ga-evidence");make(related,"strong",null,"Also seen: ");related.append(row.relatedTechniques.join(", ")+" from overlapping IPs; shared IPs do not prove one actor.")}}
        const actions=make(focus,"div","ga-actions");
        const ask=make(actions,"button","ga-action","✦  Explain this pattern");ask.type="button";
        make(actions,"small",null,"AI explains recorded facts; rules stay in control.");
        ask.onclick=async()=>{
          ask.disabled=true;
          const report=make(focus,"div","ga-report loading");
          const reportTop=make(report,"div","ga-report-top");make(reportTop,"strong",null,"✦  Analyst readout");const source=make(reportTop,"span",null,"Workers AI");
          const grid=make(report,"div","ga-report-grid"),interpret=make(grid,"div");make(interpret,"div","ga-report-label","Interpretation");
          const result=make(interpret,"div","ga-report-body","Reading grouped signals…");result.setAttribute("role","status");
          const next=make(grid,"div");make(next,"div","ga-report-label","Next check");make(next,"div","ga-report-next",row.suggestion);
          try{
            const response=await fetch("/api/incident-analysis",{method:"POST",credentials:"same-origin",headers:{"content-type":"application/json"},body:JSON.stringify({id:row.id})});
            const answer=await response.json();if(!response.ok)throw Error(answer.error||"HTTP "+response.status);
            report.classList.remove("loading");
            source.textContent=answer.source==="Workers AI"?"Workers AI":"Signal summary";
            result.textContent=answer.text||"No explanation returned.";
            make(report,"div","ga-report-foot","Model sees grouped target labels and counts. It cannot see request bodies or change rules.");
          }catch(error){report.classList.remove("loading");source.textContent="Unavailable";result.textContent="Could not explain this incident: "+error.message;ask.disabled=false}
        };
      }
      toggle.onclick=()=>{expanded=!expanded;renderFeed()};
      renderFeed();renderFocus(featured);
    }).catch(error=>{status.textContent="Incident evidence unavailable ("+error.message+").";})
    .finally(()=>clearTimeout(timer));
})();
</script>`;

async function dashboard(request, env, ctx) {
  const dashboardIp = resolveGatewayClient(request).ip;
  if (!dashboardIp) return clientIdentityResponse();
  const actor = await verifyAccessJWT(request);
  if (!actor) return new Response("Forbidden", { status: 403 });
  const url = new URL(request.url);
  const readOnly = request.method === "GET" || request.method === "HEAD";
  const analysisOnly = request.method === "POST" && (url.pathname === "/api/ip-analysis" || url.pathname === "/api/incident-analysis");
  const expectedAdmin = String(env.OPERATOR_EMAIL || "").trim().toLowerCase();
  const isOperator = !!expectedAdmin && String(actor.email || "").trim().toLowerCase() === expectedAdmin;
  if (url.pathname.startsWith("/api/") && !readOnly) {
    if (!analysisOnly && !isOperator) return Response.json({ error:"This account is a read-only viewer." }, { status:403, headers:{"cache-control":"no-store"} });
    const origin = request.headers.get("origin");
    if (origin !== url.origin) return Response.json({ error:"Open the dashboard before making changes." }, { status:403, headers:{"cache-control":"no-store"} });
  }
  // Only the operator's own address is exempted from automatic blocks; a read-only viewer gets no exemption.
  if (isOperator) markOwner(env, ctx, dashboardIp);
  let lookupIp=null, lookupExternal;
  if (url.pathname === "/api/ip") {
    if (request.method !== "GET") return Response.json({ error:"Method not allowed." }, { status:405, headers:{"cache-control":"no-store", allow:"GET"} });
    lookupIp = canonicalClientIp((url.searchParams.get("ip") || "").trim());
    if (!lookupIp || !isPublicLookupIp(lookupIp)) return Response.json({ error:"Only a public IPv4 or IPv6 address can be looked up." }, { status:400 });
    // A viewer may read intelligence the operator already gathered, but cannot start new provider lookups.
    lookupExternal = await env.INTEL.get("ipintel:v3:" + lookupIp, "json").catch(() => null);
    if (!lookupExternal && !isOperator) return Response.json({ error:"Fresh IP lookups require operator access." }, { status:403, headers:{"cache-control":"no-store"} });
    // A fresh lookup spends provider quota, so it must come from the dashboard itself, never from another site's
    // link or image tag riding on the operator's sign-in.
    const site = request.headers.get("sec-fetch-site"), origin = request.headers.get("origin");
    if (!lookupExternal && (site ? site !== "same-origin" : !!origin && origin !== url.origin)) return Response.json({ error:"Open the dashboard to look up a new address." }, { status:403, headers:{"cache-control":"no-store"} });
  }
  let analysisIp=null, analysisExternal;
  if (url.pathname === "/api/ip-analysis" && request.method === "POST") {
    const bytes=await boundedBody(request,2048);
    if (!bytes) return Response.json({error:"Analysis request too large."},{status:413});
    let body; try {body=JSON.parse(new TextDecoder().decode(bytes));} catch {return Response.json({error:"Invalid request."},{status:400});}
    analysisIp=canonicalClientIp(typeof body?.ip==="string"?body.ip.trim():null);
    if (!analysisIp || !isPublicLookupIp(analysisIp)) return Response.json({error:"Only a public IP can be analyzed."},{status:400});
    analysisExternal = await env.INTEL.get("ipintel:v3:" + analysisIp, "json").catch(() => null);
    if (!analysisExternal && !isOperator) return Response.json({ error:"Fresh IP lookups require operator access." }, { status:403, headers:{"cache-control":"no-store"} });
  }
  const expensive = (url.pathname === "/api/stats" || url.pathname === "/api/incidents" || url.pathname === "/api/threat-memory" || url.pathname === "/api/intel" || url.pathname === "/api/ip" && !lookupExternal) && request.method === "GET" || (url.pathname === "/api/ip-analysis" || url.pathname === "/api/incident-analysis") && request.method === "POST";
  if (expensive) {
    if (!env.RATE || typeof actor.sub !== "string" || !actor.sub || actor.sub.length>128) return Response.json({error:"Dashboard quota unavailable."},{status:503,headers:{"cache-control":"no-store"}});
    try {
      const quota = env.RATE.get(env.RATE.idFromName("dashboard-cost:all"));
      if (!await quota.reserveDashboard(actor.sub,url.pathname,url.pathname === "/api/ip" && !lookupExternal || url.pathname === "/api/ip-analysis" && !analysisExternal)) return Response.json({error:"Dashboard quota reached."},{status:429,headers:{"retry-after":"60","cache-control":"no-store"}});
    } catch { return Response.json({error:"Dashboard quota unavailable."},{status:503,headers:{"cache-control":"no-store"}}); }
  }
  if (url.pathname.startsWith("/api/") && env.RATE && isPublicLookupIp(dashboardIp)) {
    const apiLimit = url.pathname === "/api/abuse-report" ? 6 : url.pathname === "/api/ip" ? 20 : url.pathname === "/api/refresh" ? 3 : url.pathname === "/api/key-test" ? 2 : 120;
    const apiHits = await env.RATE.get(env.RATE.idFromName(dashboardIp + "|dashboard:" + url.pathname)).hit().catch(() => apiLimit + 1);
    if (apiHits > apiLimit) return Response.json({ error: "Dashboard API rate limit exceeded." }, { status: 429, headers: { "retry-after": "60", "cache-control": "no-store" } });
  }

  if (url.pathname === "/api/key-test" && request.method === "POST") return Response.json(await testKeys(env), { headers:{"cache-control":"no-store"} });
  if (url.pathname === "/api/detector-pause" && request.method === "POST") {
    const body = await request.json().catch(() => null);
    if (!PRO_HOSTS.has(body?.host) || ![0,15,30].includes(body?.minutes)) return Response.json({ error:"Choose the public app and 0, 15, or 30 minutes." }, { status:400, headers:{"cache-control":"no-store"} });
    const cfg = await kvJson(env, "cfg", {}), next = { ...(cfg.detectorOff||{}) };
    if (body.minutes) next[body.host] = Date.now() + body.minutes * 60000; else delete next[body.host];
    await env.INTEL.put("cfg", JSON.stringify({ ...cfg, detectorOff:next }));
    return Response.json({ host:body.host, resumeAt:next[body.host]??null, state:"saved; edge policy unchanged" }, { headers:{"cache-control":"no-store"} });
  }
  if (url.pathname === "/api/waf/approve-wide" && request.method === "POST") {
    const answer=(body,status=200)=>Response.json(body,{status,headers:{"cache-control":"no-store"}});
    const bytes=await boundedBody(request,512);
    let body=null; try { body=bytes?JSON.parse(new TextDecoder().decode(bytes)):null; } catch {}
    const key=listGuardKey(typeof body?.range==="string"?body.range:"");
    if (!key || typeof body?.approve!=="boolean") return answer({error:"Choose a broad range and approve or withdraw."},400);
    const store=await kvJson(env,WIDE_APPROVALS_KEY,{}), ranges={...(store.ranges||{})};
    if (body.approve) {
      // Only a range the last list update actually held for review can be approved, so this cannot add arbitrary networks.
      const sync=await kvJson(env,"waf_sync",{}), waiting=(sync.delta?.wideRanges||[]).find(x=>listGuardKey(x.ip)===key);
      if (!waiting) return answer({error:"That range is not waiting for review."},409);
      ranges[key]={ip:waiting.ip,feed:waiting.feed,at:Date.now()};
    } else if (ranges[key]) delete ranges[key]; else return answer({error:"That range is not approved."},409);
    await env.INTEL.put(WIDE_APPROVALS_KEY,JSON.stringify({ranges}));
    return answer({range:body.range,approved:body.approve,state:body.approve?"approved; added at the next list update":"approval withdrawn; it stays on the list only while already there"});
  }
  if (url.pathname === "/api/shadow-policy" && request.method === "GET") return Response.json(await shadowPolicySummary(env), { headers:{"cache-control":"no-store"} });
  if (url.pathname === "/api/incidents" && request.method === "GET") {
    try { return Response.json(await readAttackIncidents(env),{headers:{"cache-control":"no-store"}}); }
    catch { return Response.json({error:"Incident evidence unavailable."},{status:503,headers:{"cache-control":"no-store"}}); }
  }
  if (url.pathname === "/api/threat-memory" && request.method === "GET") {
    try { return Response.json(await readThreatMemory(env),{headers:{"cache-control":"no-store"}}); }
    catch { return Response.json({error:"Threat memory unavailable."},{status:503,headers:{"cache-control":"no-store"}}); }
  }
  if (url.pathname === "/api/intel" && request.method === "GET") {
    try { return Response.json(await readIntelligence(env),{headers:{"cache-control":"no-store"}}); }
    catch { return Response.json({error:"Intelligence unavailable."},{status:503,headers:{"cache-control":"no-store"}}); }
  }
  if (url.pathname === "/api/intel" && request.method === "POST") {
    const bytes=await boundedBody(request,2048), body=bytes ? itParse(new TextDecoder().decode(bytes),null) : null;
    let result=null;
    try { if (body) result=await intelligenceAction(env,body); }
    catch { return Response.json({error:"Change was not saved."},{status:503,headers:{"cache-control":"no-store"}}); }
    if (!result) return Response.json({error:"Invalid intelligence request."},{status:400,headers:{"cache-control":"no-store"}});
    return Response.json(result,{status:result.error?409:200,headers:{"cache-control":"no-store"}});
  }
  if (url.pathname === "/api/incident-analysis" && request.method === "POST") {
    const bytes=await boundedBody(request,256);
    if (!bytes) return Response.json({error:"Invalid incident request."},{status:400});
    let body;try{body=JSON.parse(new TextDecoder().decode(bytes));}catch{return Response.json({error:"Invalid incident request."},{status:400});}
    if (typeof body?.id!=="string" || !/^inc-[a-z0-9]+-[a-z0-9]+$/.test(body.id) || body.id.length>64) return Response.json({error:"Invalid incident ID."},{status:400});
    let report;try{report=await readAttackIncidents(env);}catch{return Response.json({error:"Incident evidence unavailable."},{status:503});}
    const incident=report.incidents?.find(x=>x.id===body.id);
    if(!incident) return Response.json({error:"Incident expired or is no longer in the latest observations."},{status:404,headers:{"cache-control":"no-store"}});
    return Response.json(await explainAttackIncident(env,incident),{headers:{"cache-control":"no-store"}});
  }
  if (url.pathname === "/api/health" && request.method === "GET") {
    const [meta, sync, learning, lastAlert, feedStatus, wideApprovals] = await Promise.all(["meta","waf_sync","learn:last","alert:last","status",WIDE_APPROVALS_KEY].map(k => kvJson(env,k,null)));
    const rangeView = x => { const ip = String(x?.ip || ""), k = listGuardKey(ip); return k ? { range: ip, feed: String(x.feed || "").slice(0, 40), addresses: k.startsWith("4:") ? 2 ** (32 - Number(k.split("/").at(-1))) : null } : null; };
    const shrinkHeld = Object.entries(feedStatus || {}).filter(([, f]) => f && Number(f.shrinkHolds) > 0).map(([id, f]) => String(f.name || id).slice(0, 60)).slice(0, 10);
    const stale = at => !at || Date.now() - at > 75 * 60000;
    const cfg = await kvJson(env,"cfg",{});
    return Response.json({
      lastAlert: lastAlert ? {host:lastAlert.host,state:lastAlert.state,at:lastAlert.at} : null,
      canOperate: !!expectedAdmin && String(actor.email || "").trim().toLowerCase() === expectedAdmin,
      publicDetectorPausedUntil: Number(cfg.detectorOff?.["play.scotthome.xyz"]) > Date.now() ? Number(cfg.detectorOff["play.scotthome.xyz"]) : null,
      feed: meta ? { at: meta.builtAt, live: meta.live, total: meta.feeds, stale: stale(meta.builtAt), shrinkHeld } : null,
      sync: sync ? { at: sync.at, items: sync.items, ok: sync.ok === true, state: sync.state || "previous-run", delta: sync.delta ? { additions:sync.delta.additions, removals:sync.delta.removals, wideAdds:sync.delta.wideAdds,
        heldAdds:Number(sync.delta.heldAdds)||0, heldRemovals:Number(sync.delta.heldRemovals)||0, heldWide:Number(sync.delta.heldWide)||0, budgeted:sync.delta.budgeted === true,
        wideRanges:(Array.isArray(sync.delta.wideRanges)?sync.delta.wideRanges:[]).slice(0,WIDE_REVIEW_MAX).map(rangeView).filter(Boolean) } : null, stale: stale(sync.at), atCapacity: sync.items >= WAF_LIST_MAX,
        rollbackAt: Number(sync.rollbackAt) || null,
        approvedWide: Object.values(wideApprovals?.ranges || {}).slice(0,WIDE_REVIEW_MAX).map(x => ({ ...rangeView(x), at: Number(x.at) || null })).filter(x => x.range) } : null,
      learning: learning ? { at: learning.at, ips: learning.badIps, networks: learning.badNets, stale: stale(learning.at), evidenceAvailable: learning.evidenceAvailable === true, coverage: learning.coverage, expectedZones: learning.expectedZones } : null
    }, { headers: { "cache-control": "no-store" } });
  }
  if (url.pathname === "/api/stats" && request.method === "GET") {
    const range = url.searchParams.get("range");
    const cap = (promise, label) => new Promise((resolve) => {
      const fallback = { configured: true, ok: false, unavailable: true, error: label + " unavailable" };
      const timer = setTimeout(() => resolve(fallback), 4000);
      promise.then(resolve, () => resolve(fallback)).finally(() => clearTimeout(timer));
    });
    const [data, edge, forensic, hourly] = await Promise.all([stats(env, range), cap(cloudflareEdgeSummary(env, range), "Edge summary"), cap(cloudflareForensics(env, range), "Edge forensics"), readEdgeHourlyDashboard(env, range).catch(() => null)]);
    data.cfHourlyEdge = hourly;
    data.cfEdge = edge; data.cfForensics = forensic;
    if (range !== "7d" && forensic.ok) ctx.waitUntil(persistCloudflareSnapshot(env, forensic).catch(() => {}));
    return Response.json(data, { headers: { "cache-control": "no-store" } });
  }
  if (url.pathname === "/api/ip-analysis" && request.method === "POST") {
    const detail=await getIPDetails(env,analysisIp,ctx,analysisExternal), last=detail.events[0];
    const input={ip:analysisIp,decision:last?.delivery||last?.action||"observed",summary:detail.summary,network:String(detail.cloudflare.asorg||detail.external?.rdap?.name||"this network").slice(0,120),flags:Object.entries(detail.external?.geo?.security||{}).filter(([,v])=>v===true).map(([k])=>k).slice(0,6),reasons:String(last?.reasons||"").slice(0,300)};
    return Response.json(await generateIpAnalysis(env,input),{headers:{"cache-control":"no-store"}});
  }
  if (url.pathname === "/api/ip") return Response.json(await getIPDetails(env, lookupIp, ctx, lookupExternal), { headers: { "cache-control": "no-store" } });
  if (url.pathname === "/api/abuse-report" && request.method === "POST") {
    const answer=(body,status=200)=>Response.json(body,{status,headers:{"cache-control":"no-store"}});
    const bytes=await boundedBody(request,2048);
    if (!bytes) return answer({error:"Report request too large."},413);
    let body; try { body=JSON.parse(new TextDecoder().decode(bytes)); } catch { return answer({error:"Invalid report request."},400); }
    const ip=canonicalClientIp(body?.ip);
    if (!ip || !isPublicLookupIp(ip) || typeof body?.reviewedComment !== "string") return answer({error:"Open the IP details and review the report first."},400);
    if (!env.RATE || !env.ABUSEIPDB_KEY) return answer({error:"AbuseIPDB reporting is not configured."},503);
    const previous=await env.INTEL.get("abuse-report:"+ip,"json").catch(()=>undefined);
    if (previous===undefined) return answer({error:"Report history is unavailable; nothing was submitted."},503);
    if (previous?.state==="reported" && Date.now()-Number(previous.at)<86400000) return answer({state:"already_reported",error:"Already accepted in the last 24 hours."},409);
    const reportRows=await readManualReportEvidence(env,ip);
    if (!reportRows) return answer({error:"Evidence lookup failed; nothing was submitted."},503);
    const reviewed=manualAbuseReport(ip,reportRows.results||[],previous);
    if (!reviewed || reviewed.comment!==body.reviewedComment) return answer({error:"Evidence changed or is no longer sufficient. Reopen the IP details and review it again."},409);
    if (!await env.RATE.get(env.RATE.idFromName("abuseipdb-budget")).reserveExternal("report",ip,100)) return answer({error:"Already attempted today, or the report limit was reached."},429);
    const result=await submitAbuseReport(env,ip,reviewed.comment,reviewed.timestamp);
    if (result.state==="reported") return answer({state:"reported"});
    return answer({state:result.state,error:result.status===429?"AbuseIPDB rate-limited the request.":result.status?"AbuseIPDB did not confirm acceptance (HTTP "+result.status+").":"Submission could not be confirmed. Check My Reports before retrying."},502);
  }
  if (url.pathname === "/api/config" && request.method === "POST") { const b = await request.json().catch(() => ({})); const priv = (Array.isArray(b.private) ? b.private : []).map(String).filter((h) => /^[a-z0-9.-]{3,100}$/.test(h)).slice(0, 20); const cfg = await kvJson(env, "cfg", {}); await env.INTEL.put("cfg", JSON.stringify({ ...cfg, private: priv.filter(h => !PRO_HOSTS.has(h)) })); const l = await kvJson(env, "learn", {}); l.private = priv.filter(h => !PRO_HOSTS.has(h)); await env.INTEL.put("learn", JSON.stringify(l)); learnCache = { at: 0, v: null }; return Response.json({ private: l.private }, { headers: { "cache-control": "no-store" } }); }
  if (url.pathname === "/api/learn" && request.method === "POST") return Response.json(await learnFromTraffic(env), { headers: { "cache-control": "no-store" } });
  if (url.pathname === "/api/drill" && request.method === "POST") {
    const r = runSecuritySelfTest();
    return Response.json({ simulatedOnly: true, summary: r.summary, sms: false, writes: false }, { headers: { "cache-control": "no-store" } });
  }
  if (url.pathname === "/api/drill" && request.method === "DELETE") return Response.json({ error:"Legacy production drills are frozen. No records were removed." }, { status:410, headers:{ "cache-control":"no-store" } });
  if (url.pathname === "/api/drill" && request.method === "GET") return Response.json({ active: (await env.INTEL.get("drill:active", "json").catch(() => null)) || [] }, { headers: { "cache-control": "no-store" } });
  if (url.pathname === "/api/attack-mode") {
    const nowA = Date.now();
    if (request.method === "GET") {
      const [m, o] = await Promise.all([env.INTEL.get("attack:mode", "json").catch(() => null), env.INTEL.get("attack:off", "json").catch(() => null)]);
      const live = !!(m && Number(m.until) > nowA);
      return Response.json({ active: live, mode: live ? m : null, pausedUntil: o && Number(o.until) > nowA ? Number(o.until) : null }, { headers: { "cache-control": "no-store" } });
    }
    if (request.method === "POST") {
      const b = await request.json().catch(() => null);
      if (!b || typeof b.on !== "boolean") return Response.json({ error: "Send {on:true|false}." }, { status: 400 });
      if (b.on) {
        const hours = Math.min(12, Math.max(1, Number(b.hours) || 3));
        await env.INTEL.put("attack:mode", JSON.stringify({ until: nowA + hours * 3600e3, reason: "turned on manually", since: nowA, last: nowA, level: 2, hosts: [], manual: true }), { expirationTtl: hours * 3600 + 3600 });
        await env.INTEL.delete("attack:off").catch(() => {});
      } else {
        await env.INTEL.delete("attack:mode").catch(() => {});
        await env.INTEL.put("attack:off", JSON.stringify({ until: nowA + 2 * 3600e3 }), { expirationTtl: 2 * 3600 + 600 });
      }
      attackModeCache = { at: 0, v: null };
      return Response.json({ ok: true, on: b.on }, { headers: { "cache-control": "no-store" } });
    }
  }
  if (url.pathname === "/api/override" && request.method === "POST") {
    const b = await request.json().catch(() => null);
    const ip = canonicalClientIp(typeof b?.ip === "string" ? b.ip.trim() : null);
    const action = b && b.action;
    const ttl = Number(b && b.ttl);
    if (!ip || !isPublicLookupIp(ip) || !["allow", "block"].includes(action) || !([900, 3600, 86400].includes(ttl) || (ttl === 0 && action === "block"))) return Response.json({ error: "Invalid override. Use a public IP, allow/block, and a 15-minute, 1-hour, or 24-hour TTL." }, { status: 400 });
    const override = { ip, action, expiresAt: ttl === 0 ? 4102444800000 : Date.now() + ttl * 1000, permanent: ttl === 0, createdAt: Date.now() };
    await env.INTEL.put("override:" + ip, JSON.stringify(override), ttl === 0 ? undefined : { expirationTtl: ttl });
    overrideCache.delete(ip);
    return Response.json(override, { headers: { "cache-control": "no-store" } });
  }
    if (url.pathname === "/api/self-test" && request.method === "POST") return Response.json(runSecuritySelfTest(), { headers: { "cache-control": "no-store" } });
  if (url.pathname === "/api/test-sms" && request.method === "POST") return Response.json({ error:"Production test SMS is disabled. The offline scanner test sends no messages." }, { status:410, headers:{ "cache-control":"no-store" } });
  if (url.pathname === "/api/refresh" && request.method === "POST") {
    const meta = (await updateFeeds(env)).meta;
    return Response.json({ ...meta, waf: { state:"scheduled", detail:"Active WAF list remains unchanged until scheduled verification." } }, { headers:{"cache-control":"no-store"} });
  }
  let page = DASH;
  if (url.pathname !== "/classic") page = (await loadDashCC(env)) || DASH;
  const healthWidget = "<script>(function dashboardHealthCard(){const panel=document.createElement(\"section\"),h=document.createElement(\"strong\"),status=document.createElement(\"p\");h.textContent=\"Threat Gateway health\";status.setAttribute(\"role\",\"status\");status.textContent=\"Checking feed and sync status…\";panel.append(h,status);panel.style.cssText=\"margin:12px;padding:12px;border:1px solid currentColor;border-radius:8px;font:inherit\";document.body.prepend(panel);const ts=(v)=>v?new Date(v).toLocaleString():\"not reported\";const item=(text)=>{const p=document.createElement(\"div\");p.textContent=text;panel.append(p)};const a=new AbortController(),tid=setTimeout(()=>a.abort(),6000);fetch(\"/api/health\",{credentials:\"same-origin\",signal:a.signal}).then(r=>{if(!r.ok)throw Error(\"HTTP \"+r.status);return r.json()}).then(d=>{status.textContent=\"Learning is observe-only. Candidate counts aren’t live blocks.\";item(d.feed?\"Threat feeds: \"+d.feed.live+\"/\"+d.feed.total+\" current at last refresh · \"+ts(d.feed.at)+(d.feed.stale?\" (status stale)\":\"\")+(d.feed.shrinkHeld&&d.feed.shrinkHeld.length?\" · keeping last good copy of \"+d.feed.shrinkHeld.join(\", \")+\" (list shrank sharply)\":\"\"):\"Threat feeds: status unavailable\");item(d.sync?\"WAF sync: \"+({\"verified-unchanged\":\"up to date\",applied:\"last change applied\",submitted:\"change sent, waiting for Cloudflare\",held:\"change held for review, list unchanged\",failed:\"last update failed, list unchanged\"}[d.sync.state]||(d.sync.ok?\"last operation reported OK\":\"last operation not confirmed\"))+(d.sync.items!=null?\" · \"+d.sync.items+\" entries\":\"\")+\" · \"+ts(d.sync.at)+(d.sync.stale?\" (status stale)\":\"\")+(d.sync.atCapacity?\" · configured capacity reached\":\"\")+(d.sync.delta&&(d.sync.delta.heldAdds||d.sync.delta.heldRemovals)?\" · waiting for a second run to confirm \"+d.sync.delta.heldAdds+\" additions and \"+d.sync.delta.heldRemovals+\" removals\":\"\")+(d.sync.delta&&d.sync.delta.budgeted?\" · moving in small steps\":\"\")+(d.sync.delta&&d.sync.delta.heldWide?\" · \"+d.sync.delta.heldWide+\" broad ranges wait for review\":\"\"):\"WAF sync: status unavailable\");const wide=(d.sync&&d.sync.delta&&d.sync.delta.wideRanges)||[],ok=(d.sync&&d.sync.approvedWide)||[];if(wide.length||ok.length){const box=document.createElement(\"div\");box.style.cssText=\"margin:6px 0 6px 12px\";panel.append(box);const row=(r,label,approve)=>{const line=document.createElement(\"div\"),text=document.createElement(\"span\");text.textContent=r.range+\" · \"+(r.feed||\"feed\")+(r.addresses?\" · about \"+r.addresses.toLocaleString()+\" addresses\":\"\")+\" · \"+label;line.append(text);if(d.canOperate){const b=document.createElement(\"button\");b.type=\"button\";b.textContent=approve?\"Approve\":\"Withdraw\";b.style.marginLeft=\"8px\";b.onclick=async()=>{if(approve&&!confirm(\"Add \"+r.range+\" to the Cloudflare firewall list? Every address in it will be blocked at the edge.\"))return;b.disabled=true;try{const x=await fetch(\"/api/waf/approve-wide\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({range:r.range,approve})});const j=await x.json();if(!x.ok)throw Error(j.error||\"HTTP \"+x.status);text.textContent=r.range+\" · \"+j.state}catch(e){text.textContent=r.range+\" · could not save: \"+e.message;b.disabled=false}};line.append(b)}box.append(line)};for(const r of wide)row(r,\"waits for review\",true);for(const r of ok)row(r,\"approved\",false)}item(d.learning&&d.learning.evidenceAvailable?\"Shadow candidates: \"+d.learning.ips+\" IPs, \"+d.learning.networks+\" networks · \"+ts(d.learning.at)+(d.learning.stale?\" (status stale)\":\"\"):\"Shadow candidates: managed WAF evidence unavailable\")}).catch(()=>{status.textContent=\"Health status unavailable. This does not mean there were zero events.\"}).finally(()=>clearTimeout(tid));})();</script>";
  const end = page.lastIndexOf("</body>");
  if (end !== -1) page = page.slice(0,end) + ATTACK_INTELLIGENCE_PANEL + INTELLIGENCE_PANEL + KEY_TEST_PANEL + healthWidget + "<script>(function controlsPanel(){const p=document.createElement(\"section\");p.style.cssText=\"margin:12px;padding:12px;border:1px solid currentColor;border-radius:8px\";const h=document.createElement(\"strong\");h.textContent=\"Public app protection controls\";p.append(h);const status=document.createElement(\"p\");status.setAttribute(\"role\",\"status\");status.textContent=\"Checking…\";p.append(status);document.body.prepend(p);const button=(label,n)=>{const b=document.createElement(\"button\");b.type=\"button\";b.textContent=label;b.onclick=async()=>{if(n && !confirm(\"Pause only the custom Worker scanner for the public app for 15 minutes? Cloudflare edge settings are unchanged.\"))return;try{b.disabled=true;const r=await fetch(\"/api/detector-pause\",{method:\"POST\",credentials:\"same-origin\",headers:{\"content-type\":\"application/json\"},body:JSON.stringify({host:\"play.scotthome.xyz\",minutes:n})});if(!r.ok)throw Error(\"HTTP \"+r.status);const j=await r.json();status.textContent=j.resumeAt?\"Pause saved through \"+new Date(j.resumeAt).toLocaleTimeString()+\". Cloudflare edge settings are unchanged.\":\"Resume saved. Cloudflare edge settings are unchanged.\";}catch(e){status.textContent=\"Could not save: \"+e.message;}finally{b.disabled=false}};p.append(b);};fetch(\"/api/health\",{credentials:\"same-origin\"}).then(r=>{if(!r.ok)throw Error();return r.json()}).then(j=>{const date=j.publicDetectorPausedUntil;status.textContent=(date?\"Custom scanner pause recorded until \"+new Date(date).toLocaleTimeString()+\".\":\"No custom scan pause recorded.\")+\" Edge list: \"+(j.sync?.state||\"not reported\")+\".\";if(j.lastAlert)status.textContent+=\" Last alert: \"+j.lastAlert.state+\" on \"+j.lastAlert.host+\".\";if(j.canOperate){button(\"Pause custom scanner for 15 min\",15);button(\"Resume scanner\",0);}}).catch(()=>{status.textContent=\"Control status unavailable.\"});})();</script>" + "<script>(function shadowCard(){const p=document.createElement(\"section\");p.style.cssText=\"margin:12px;padding:12px;border:1px solid currentColor;border-radius:8px\";const line=(v,tag=\"div\")=>{const n=document.createElement(tag);n.textContent=v;p.append(n);return n;};line(\"Shadow policy comparison\",\"strong\");const status=line(\"Loading…\");status.setAttribute(\"role\",\"status\");document.body.append(p);const label={\"public-play\":\"Music app\",\"machine\":\"API / webhook\",\"browser\":\"Browser pages\",\"background\":\"Background requests\",\"asset\":\"Static assets\"};const timer=new AbortController(),job=setTimeout(()=>timer.abort(),6000);fetch(\"/api/shadow-policy\",{credentials:\"same-origin\",signal:timer.signal}).then(r=>{if(!r.ok)throw Error(\"HTTP \"+r.status);return r.json();}).then(d=>{if(!d.available){status.textContent=\"Data unavailable. The proposed policy is not enforcing.\";return;}const rows=d.rows||[];if(!rows.length){status.textContent=\"No comparable requests recorded yet. No production decisions changed.\";return;}const n=rows.reduce((s,r)=>s+Number(r.n||0),0),diff=rows.filter(r=>r.live!==r.proposed);status.textContent=\"Latest 24 hours · Worker-scored requests only · \"+n.toLocaleString()+\" estimated observations\"+(d.capped?\" · partial\":\"\")+\". Excludes requests stopped at the edge and fast-path traffic.\";const details=document.createElement(\"details\");const summary=document.createElement(\"summary\");summary.textContent=diff.length?\"Show proposal differences\":\"No differences in the observed data\";details.append(summary);for(const r of diff.slice(0,10)){const el=document.createElement(\"div\");el.textContent=(label[r.profile]||r.profile)+\" · \"+r.live+\" → \"+r.proposed+\" · \"+r.reason.replace(/-/g,\" \")+\" · \"+Number(r.n).toLocaleString();details.append(el);}p.append(details);}).catch(()=>{status.textContent=\"Comparison unavailable; no production decisions changed.\"}).finally(()=>clearTimeout(job));})();</script>" + LAYOUT_PANEL + page.slice(end);
  return new Response(page, { headers: { "content-type": "text/html;charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY" } });
}

/* ---------- Health and accuracy ---------- */
// Every 30 minutes: write a heartbeat that the GitHub health check reads, and text you if the gateway is failing open.
async function healthCheck(env) {
  const now = Date.now();
  let errors30m = null;
  if (env.CF_OPS_TOKEN && env.REQ) {
    try { const r = await aeSql(env, "SELECT SUM(_sample_interval) AS n FROM " + AE_DATASET + " WHERE timestamp > NOW() - INTERVAL '30' MINUTE AND blob19 = 'gateway-error-v1'"); errors30m = Number(r[0] && r[0].n) || 0; } catch {}
  }
  let accuracy = null;
  if (env.DB) {
    const rows = (await env.DB.prepare(`SELECT action, SUM(weight) n FROM events WHERE ts > ? AND ${MONITOR_D1} GROUP BY action`).bind(now - 86400e3).all().catch(() => ({ results: [] }))).results || [];
    const by = Object.fromEntries(rows.map((r) => [r.action, Number(r.n) || 0]));
    const challenged = by.challenge || 0, solved = by.verified || 0;
    // Every solved challenge is a real person who was stopped: the solve rate is the false-positive signal.
    accuracy = { allowedEstimate:(by.allow || 0)+(by.pass || 0), challenged, solved, solveRatePct: challenged ? Math.round(1000 * solved / challenged) / 10 : null, blocked:by.block || 0, flagged:by.flag || 0, decoy:by.decoy || 0, errors:by.error || 0, rateLimited:by["rate-limit"] || 0, rejected:by.reject || 0 };
  }
  const meta = await kvJson(env, "meta", null);
  const health = { at: now, errors30m, accuracy, feeds: meta ? { live: meta.live, total: meta.feeds, builtAt: meta.builtAt } : null };
  await env.INTEL.put("health:cron", JSON.stringify(health), { expirationTtl: 7 * 86400 });
  if (errors30m >= 5) {
    const last = Number(await env.INTEL.get("health:alerted")) || 0;
    if (now - last > 6 * 3600e3) {
      await env.INTEL.put("health:alerted", String(now), { expirationTtl: 86400 });
      try { await sendBark(env, "THREAT GATEWAY ERRORS: " + errors30m + " gateway errors in the last 30 min. Check the threat-gateway Worker logs; failed security checks now return a local error."); } catch {}
    }
  }
  return health;
}

/* ---------- Main ---------- */
// Hosts with no real origin: the gateway scores the visitor, then serves the bland placeholder itself.
// KV key "config:trap-hosts" = JSON array of hostnames. Remove a host once it has a real origin.
let trapCache = { at: 0, hosts: new Set() };
async function trapHosts(env) {
  if (Date.now() - trapCache.at < 60000) return trapCache.hosts;
  const v = await env.INTEL.get("config:trap-hosts", "json");
  if (!Array.isArray(v) || !v.every((host) => typeof host === "string" && host.length > 0 && host.length <= 253 && !/[\s/:]/.test(host))) {
    throw new Error("trap host policy unavailable or invalid");
  }
  trapCache = { at: Date.now(), hosts: new Set(v.map((host) => host.toLowerCase())) };
  return trapCache.hosts;
}
let cfgCache = { at: 0, v: {} };
// Countries allowed on normal (non-trap) hosts. cfg.allowCountries overrides the US-only default; an empty list or
// cfg.countryPolicy === "off" turns the country rule off.
function allowedCountrySet(cfg) {
  if (cfg && cfg.countryPolicy === "off") return null;
  const list = Array.isArray(cfg?.allowCountries) ? cfg.allowCountries : ["US"];
  const set = new Set(list.map((c) => String(c).trim().toUpperCase()).filter((c) => /^[A-Z]{2}$/.test(c)));
  return set.size ? set : null;
}
// Overnight the operator is asleep and nobody else should be browsing, so the gateway runs at attack-mode level 0
// strictness: anything already worth a check is blocked and borderline page views are checked. Times are the
// operator's local time; cfg.night = { off, start, end } in whole hours adjusts it.
const NIGHT_TZ = "America/Kentucky/Louisville";
function localHour(now = new Date(), tz = NIGHT_TZ) {
  try { return Number(new Intl.DateTimeFormat("en-US", { timeZone: tz, hour: "numeric", hourCycle: "h23" }).format(now)) % 24; }
  catch { return (now.getUTCHours() + 19) % 24; }
}
function overnightMode(cfg, now = new Date()) {
  const n = (cfg && cfg.night) || {};
  if (n.off) return null;
  const start = Number.isInteger(n.start) ? n.start : 0, end = Number.isInteger(n.end) ? n.end : 7;
  const h = localHour(now);
  const on = start <= end ? h >= start && h < end : h >= start || h < end;
  return on ? { level: 0, reason: "overnight strict mode", auto: true, night: true } : null;
}
async function cfgCached(env) {
  const now = Date.now();
  if (now - cfgCache.at < 30000) return cfgCache.v;
  const v = await kvJson(env, "cfg", {});
  cfgCache = { at: now, v };
  return v;
}
const verdictCache = new Map();
const PLAY_DUMMY_UNTIL = Infinity;
function playDummyResponse(request, url) {
  const headers = {"content-type":"text/html; charset=utf-8","cache-control":"no-store","x-robots-tag":"noindex, nofollow","x-content-type-options":"nosniff","content-security-policy":"default-src 'none'; frame-ancestors 'none'","x-gateway-test-page":"dummy"};
  const view=request.method==="GET"||request.method==="HEAD";
  if (view && url.hostname !== "play.scotthome.xyz" && url.pathname === "/robots.txt") return new Response(request.method==="HEAD"?null:ROBOTS_TXT,{status:200,headers:{"content-type":"text/plain; charset=utf-8","cache-control":"no-store"}});
  const status=view?(url.pathname==="/"?200:404):405;
  if(status===405)headers.allow="GET, HEAD";
  const isPlay=url.hostname==="play.scotthome.xyz";
  const text=esc(status===200?(isPlay?"Temporary test page":url.hostname.replace(/^www\./,"")):status===404?"Not found":"Method not allowed");
  const html='<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>'+text+'</title><h1>'+text+'</h1>'+(status===200?'<p>'+(isPlay?'The music app is temporarily offline for a security test.':'This site is under construction.')+'</p>'+(isPlay?'':'<a href="/staging-old/" hidden tabindex="-1" aria-hidden="true">staging</a>'):'')+'</html>';
  return new Response(request.method==="HEAD"?null:html,{status,headers});
}


function recordGatewayControlEvent(request, env, ctx, action, status, reason, details = {}) {
  const url = new URL(request.url), cf = request.cf || {};
  try {
    logEvent(ctx, env, {
      ts: Date.now(), ip: resolveGatewayClient(request).ip || "",
      country: cf.country || "", asn: cf.asn || 0, asorg: cf.asOrganization || "",
      host: url.hostname, path: (request.method + " " + url.pathname).slice(0, 200),
      ua: (request.headers.get("user-agent") || "").slice(0, 200),
      score: 0, action, reasons: reason, weight: 1, ...cfIntel(request),
      method: request.method, status, threat_score: 0, automation_score: 0, behavior_score: 0,
      confidence: 0, fingerprint: "", hdrs: "", mitigationSource: "Threat Gateway · " + action,
      detector_decision: action, delivery: action === "error" ? "error" : action === "reject" ? "rejected" : action === "decoy" ? "decoy" : "blocked",
      origin_contacted: 0, suspicious: 1, coverage_code: reason,
      policy_version: GATEWAY_POLICY_VERSION, ray_id: request.headers.get("cf-ray") || "",
      ...details
    });
  } catch (e) { console.error("gateway control logging failed", e && e.message); }
}
async function fetchGatewayOrigin(request, trace) {
  trace.originContacted = true;
  return fetch(request);
}

const gateway = {
  async fetch(request, env, ctx) {
    applyConfig(env);
    const trace = { originContacted: false, detectorDecision: "unknown" };
    try {
      return await gateway.handle(request, env, ctx, trace);
    } catch (e) {
      console.error("gateway error, request failed closed", e && e.message);
      try { if (env.REQ) env.REQ.writeDataPoint({ indexes: ["gateway-error"], blobs: [new URL(request.url).hostname, String((e && e.message) || e).slice(0, 200), "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "gateway-error-v1"], doubles: [1] }); } catch {}
      const dashboardFailure = new URL(request.url).hostname === env.DASH_HOST;
      const status = dashboardFailure ? 500 : 503;
      recordGatewayControlEvent(request, env, ctx, "error", status, "gateway handler failed closed", {
        detector_decision: trace.detectorDecision, origin_contacted: trace.originContacted ? 1 : 0
      });
      return new Response(dashboardFailure ? "Dashboard error" : "Security checks temporarily unavailable. Please retry.", {
        status, headers: { "cache-control": "no-store", "retry-after": "30", "content-type": "text/plain; charset=utf-8" }
      });
    }
  },
  async handle(request, env, ctx, trace = { originContacted: false, detectorDecision: "unknown" }) {
    const url = new URL(request.url);
    const client = resolveGatewayClient(request);
    if (!client.ip) {
      recordGatewayControlEvent(request, env, ctx, "reject", 403, "client identity unavailable", {
        ip: "", coverage_code: client.reason
      });
      return clientIdentityResponse();
    }
    const ip = client.ip;
    if (url.hostname === env.DASH_HOST) return dashboard(request, env, ctx);
    // Cloudflare's own health checks can be classified as verified bots. The
    // dedicated monitor checks the same synthetic page as / without granting
    // crawler access to any other route or filling the incident log.
    if (url.hostname === "play.scotthome.xyz" && url.pathname === "/__gw/healthz" &&
        !url.search && request.method === "GET" &&
        typeof env.HEALTHCHECK_TOKEN === "string" && env.HEALTHCHECK_TOKEN.length >= 32 &&
        request.headers.get("x-gateway-healthcheck") === env.HEALTHCHECK_TOKEN) {
      return playDummyResponse(request, new URL("https://play.scotthome.xyz/"));
    }
    const isTrap = (await trapHosts(env)).has(url.hostname.toLowerCase());
    const dummyActive=(url.hostname==="play.scotthome.xyz" && Date.now()<PLAY_DUMMY_UNTIL) || isTrap;
    const ua = request.headers.get("user-agent") || "";
    const normalizedPaths = inspectionVariants(url.pathname).map((path) => path.replace(/\\/g, "/").replace(/\/{2,}/g, "/"));
    const honeyPath = isTrap && normalizedPaths.some((path) => HONEY_RE.test(path));
    const tripwire = isTrap && normalizedPaths.some((path) => TRIP_RE.test(path));
    const overrideForRequest = await getOverride(env, ip);
    const initialEvidence = requestEvidence(url, request.method);
    const acmeValidation = !dummyActive && /^(GET|HEAD)$/.test(request.method) &&
      /^\/\.well-known\/acme-challenge\/[A-Za-z0-9_-]+$/.test(url.pathname) &&
      !url.search && !initialEvidence.suspicious;
    // The operator, signed in through Cloudflare Access, is never scored as a stranger on their own apps. Their apps
    // stream, poll and post (editors, websockets, uploads), which the anonymous-visitor rules would otherwise block.
    if (!isTrap && overrideForRequest?.action !== "block" && await verifiedOperator(request, env)) {
      trace.detectorDecision = "allow";
      markOwner(env, ctx, ip);
      clearOwnerAutoBlock(env, ctx, ip);
      const response = await fetchGatewayOrigin(request, trace);
      if (!isNoiseTelemetry(request)) {
        recordGatewayControlEvent(request, env, ctx, "allow", response.status, "verified operator (Cloudflare Access session)", {
          detector_decision: "allow", delivery: "origin", origin_contacted: 1, suspicious: 0, coverage_code: "operator-session",
          mitigationSource: "Threat Gateway · operator session"
        });
      }
      return response;
    }
    // Anyone else Cloudflare Access has signed in to these apps has already proved who they are, so they are not asked to
    // solve a challenge. Probe, exploit and body checks still apply to them.
    const accessGuest = !isTrap && await accessSignedIn(request, env);
    const botPolicy = automatedClientPolicy(request);
    // Enforce identified automation before clearance endpoints, a detector pause,
    // cached assets, or decoy selection. Only an explicit operator override can
    // authorize it; caller-supplied auth headers and route names cannot.
    if (botPolicy.blocked && !acmeValidation && overrideForRequest?.action !== "allow") {
      trace.detectorDecision = "block";
      const suspicious = initialEvidence.suspicious || honeyPath || tripwire;
      recordGatewayControlEvent(request, env, ctx, "block", 403, botPolicy.reason, {
        score: BLOCK_AT, automation_score: BLOCK_AT, suspicious: suspicious ? 1 : 0,
        threat_score: initialEvidence.probe || honeyPath || tripwire ? 45 : 0,
        coverage_code: "url-complete;body-unread-policy-block", hdrs: headerSnapshot(request),
        mitigationSource: "Threat Gateway · automated client blocked"
      });
      if (suspicious) noteVisitor(ctx, env, request, ip, 1);
      cancelInspectionBody(request);
      return blockResponse(url.hostname, ip, request.headers.get("cf-ray") || "", {}, request.cf?.country);
    }
    const cfgEarly = await cfgCached(env);
    // Normal sites are US-only. Trap hosts stay open to everyone so they keep collecting intelligence.
    const allowedCountries = allowedCountrySet(cfgEarly);
    if (allowedCountries && !isTrap && !acmeValidation && overrideForRequest?.action !== "allow" &&
        !allowedCountries.has(String(request.cf?.country || "").toUpperCase())) {
      trace.detectorDecision = "block";
      const suspicious = initialEvidence.suspicious || honeyPath || tripwire;
      recordGatewayControlEvent(request, env, ctx, "block", 403, "outside the allowed countries (sites are US-only)", {
        suspicious: suspicious ? 1 : 0, threat_score: initialEvidence.probe ? 45 : 0,
        coverage_code: "url-complete;body-unread-policy-block", mitigationSource: "Threat Gateway · country policy"
      });
      if (suspicious) noteVisitor(ctx, env, request, ip, 1);
      if (suspicious) ctx.waitUntil(learnAuto(env, ip, request.cf?.asOrganization || "", "probe from outside the allowed countries").catch(() => {}));
      cancelInspectionBody(request);
      return blockResponse(url.hostname, ip, request.headers.get("cf-ray") || "", {}, request.cf?.country);
    }
    TUNE = await getTune(env);
    if (url.pathname === "/__gw/verify" && request.method === "POST") return verify(request, env, ip, ctx);
    if (url.pathname === "/__gw/human" && request.method === "POST") return humanBeacon(request, env, ip, ctx);

    const inspection = await inspectRequest(request, { signedIn: accessGuest });
    if (inspection.rejectStatus) {
      recordGatewayControlEvent(request, env, ctx, "reject", inspection.rejectStatus, inspection.rejectReason, {
        coverage_code: inspection.coverage
      });
      return new Response("Request rejected: " + inspection.rejectReason, {
        status: inspection.rejectStatus, headers: { "cache-control": "no-store", "content-type": "text/plain; charset=utf-8" }
      });
    }
    request = inspection.request;
    const evidenceForRequest = inspection.evidence;
    // Fingerprinting a CMS on a host that deliberately has no application is security evidence.
    if (isTrap && (honeyPath || tripwire || normalizedPaths.some((path) => /^\/(?:typo3(?:\/|$)|language\/[^/]+\/[^/]+\.xml$)/i.test(path)))) {
      evidenceForRequest.probe = true;
      evidenceForRequest.suspicious = true;
      evidenceForRequest.reconnaissance = true;
    }
    if (acmeValidation && !evidenceForRequest.suspicious && overrideForRequest?.action !== "block") {
      trace.detectorDecision = "allow";
      const response = await fetchGatewayOrigin(request, trace);
      recordGatewayControlEvent(request, env, ctx, "allow", response.status, "ACME validation route", {
        detector_decision: "allow", delivery: "origin", origin_contacted: 1, suspicious: 0, coverage_code: inspection.coverage
      });
      return response;
    }
    const isAsset = ASSET_RE.test(url.pathname) && !evidenceForRequest.suspicious;
    const isNavFast = !isAsset && (request.headers.get("sec-fetch-mode") === "navigate" || (request.headers.get("accept") || "").includes("text/html"));
    const probeLike = evidenceForRequest.suspicious;
    const now0 = Date.now();
    const cfg = await cfgCached(env);
    const disabledUntil = Number(cfg.detectorOff?.[url.hostname]);
    if (disabledUntil > now0 && PRO_HOSTS.has(url.hostname)) {
      const verifiedOverride = overrideForRequest;
      if (verifiedOverride?.action === "block") {
        recordGatewayControlEvent(request, env, ctx, "block", 403, "manual block during detector pause");
        return new Response("Forbidden", { status:403, headers:{"cache-control":"no-store"} });
      }
      // Pausing behavioral scoring never disables direct probe or input checks.
      if (evidenceForRequest.suspiciousText || evidenceForRequest.abnormalMethod ||
          (evidenceForRequest.suspicious && verifiedOverride?.action !== "allow")) {
        recordGatewayControlEvent(request, env, ctx, "block", 403, "unsafe request during detector pause", { coverage_code: inspection.coverage });
        return new Response("Forbidden", { status:403, headers:{"cache-control":"no-store"} });
      }
      trace.detectorDecision = "paused";
      const response = dummyActive ? playDummyResponse(request,url) : await fetchGatewayOrigin(request, trace);
      recordGatewayControlEvent(request, env, ctx, dummyActive ? "decoy" : "allow", response.status, "operator detector pause", {
        detector_decision: "paused", delivery: dummyActive ? "decoy" : "origin", origin_contacted: dummyActive ? 0 : 1,
        suspicious: evidenceForRequest.suspicious ? 1 : 0, coverage_code: inspection.coverage
      });
      return response;
    }
    const verdictKey = url.hostname + "|" + ip;
    const earlyAuto = await getAutoBlock(env, ip);
    const cachedV = isAsset && !dummyActive ? verdictCache.get(verdictKey) : null;
    // A cached clean score is not proof that a later unverified request is safe.
    // Reuse it only for signed clearance, after checking the current automatic block.
    // The cached permit also lapses when the threat lists are rebuilt or the address gains confirmed bad reputation.
    if (cachedV && cachedV.until > now0 && !probeLike && !earlyAuto && !overrideForRequest &&
        cachedV.gen === intel.builtAt && !(await getConfirmedRep(env, ip)) &&
        (request.method === "GET" || request.method === "HEAD") &&
        (await checkPass(env, request, ip) || await checkHuman(env, request, ip))) {
      if (++cachedV.hits <= VERDICT_MAX_HITS) {
        trace.detectorDecision = "allow";
        const response = await fetchGatewayOrigin(isNavFast && !cachedV.human && request.method === "GET" && env.TURNSTILE_INVISIBLE_SITEKEY ? freshNav(request) : request, trace);
        if (!isNoiseTelemetry(request)) logEvent(ctx, env, { ...cachedV.event, host: url.hostname, ts: now0, path: (request.method + " " + url.pathname).slice(0, 200), action: "allow", status: response.status, detector_decision: "allow", delivery: "origin", origin_contacted: 1, suspicious: 0, coverage_code: inspection.coverage, policy_version: GATEWAY_POLICY_VERSION, ray_id: request.headers.get("cf-ray") || "", mitigationSource: "Threat Gateway · permitted (cached verdict)" });
        return isNavFast && !cachedV.human ? maybeInjectHuman(env, request, response, true, false) : response;
      }
      verdictCache.delete(verdictKey);
    }
    if (earlyAuto && !honeyPath) {
      const seen = earlySeen.get(ip), nowE = Date.now();
      if (seen && nowE - seen < 60000) {
        const ov = overrideForRequest;
        if (!(ov && ov.action === "allow")) {
          recordGatewayControlEvent(request, env, ctx, "block", 403, "existing temporary security block", { coverage_code: inspection.coverage });
          return new Response("Forbidden", { status: 403, headers: { "cache-control": "no-store" } });
        }
      } else { if (earlySeen.size > 5000) earlySeen.clear(); earlySeen.set(ip, nowE); }
    }
    const identityAddress=ip.includes(":")?(ipv6Words(ip)?.slice(0,2).join(":")||""):(ip4ToInt(ip)??""); // IPv6 tracked per /64: one subscriber, rotating addresses
    const behaviorKey="ip:"+url.hostname+"|"+identityAddress;
    const emptyBehavior = { eventId: "", minute: 0, fiveMinute: 0, uniquePaths: 0, uniqueHosts: 0, uniqueUas: 0, uniqueIps: 0, probes: 0, nonGet: 0, badStatuses: 0, notFound: 0 };
    const identity = await getIdentity(env, request);
    const [index, passed, behavior, identityBehavior, override, human, learn, autoBlock] = await Promise.all([
      getIndex(env, ctx),
      checkPass(env, request, ip),
      isAsset || !env.RATE || identityAddress==="" || ip==="0.0.0.0" ? emptyBehavior : env.RATE.get(env.RATE.idFromName(behaviorKey)).observe({ ip, path: evidenceForRequest.pathKey, probe: evidenceForRequest.probe || evidenceForRequest.suspiciousText, host: url.hostname, ua, method: request.method, asset: isAsset }).catch(() => emptyBehavior),
      isAsset || !env.RATE || !identity.key ? emptyBehavior : env.RATE.get(env.RATE.idFromName("fp:" + identity.key)).observe({ ip, path: evidenceForRequest.pathKey, probe: evidenceForRequest.probe || evidenceForRequest.suspiciousText, host: url.hostname, ua, method: request.method, asset: isAsset }).catch(() => emptyBehavior),
      overrideForRequest,
      accessGuest || checkHuman(env, request, ip),
      getLearn(env),
      earlyAuto,
    ]);
    const sc = score(request, ip, index, isAsset, behavior, null, identityBehavior, identity, human, learn, false, evidenceForRequest);
    const cf = request.cf || {};
    const edge = cfIntel(request);
    const ray = request.headers.get("cf-ray") || "";
    const isNav = !isAsset && (request.headers.get("sec-fetch-mode") === "navigate" || (request.headers.get("accept") || "").includes("text/html"));
    const baseReasonCount = sc.reasons.length;
    const baseEvent = { ts: Date.now(), ip, country: cf.country || "", asn: cf.asn || 0, asorg: cf.asOrganization || "", host: url.hostname, path: (request.method + " " + url.pathname).slice(0, 200), ua: ua.slice(0, 200), score: sc.score, action: "", reasons: sc.reasons.join(", ").slice(0, 400), weight: 1, ...edge, method: request.method, status: null, threat_score: sc.threatScore, automation_score: sc.automationScore, behavior_score: sc.behaviorScore, confidence: sc.confidence, fingerprint: identity.key || "", hdrs: headerSnapshot(request), coverageCode:(index.available ? "index-present" : "index-unavailable")+(index.stale?"-cached":""), coverage_code: inspection.coverage + ";" + (index.available ? "index-present" : "index-unavailable"), suspicious: evidenceForRequest.suspicious ? 1 : 0, policy_version: GATEWAY_POLICY_VERSION, ray_id: ray, origin_contacted: 0, mitigationSource: "" };
    const record = (deliveryAction, status, details = {}) => {
      if (!isNoiseTelemetry(request)) logEvent(ctx, env, {
        ...baseEvent, score: sc.score,
        reasons: sc.reasons.slice(baseReasonCount).concat(sc.reasons.slice(0, baseReasonCount)).join(", ").slice(0, 400),
        action: deliveryAction, status, detector_decision: action,
        delivery: deliveryAction === "decoy" ? "decoy" : deliveryAction === "block" ? "blocked" : deliveryAction === "challenge" ? "challenged" : deliveryAction === "rate-limit" ? "rate-limited" : "origin",
        origin_contacted: trace.originContacted ? 1 : 0,
        mitigationSource: deliveryAction === "block" ? "Cloudflare Threat Gateway · blocked" : deliveryAction === "challenge" ? "Cloudflare Turnstile · challenge" : deliveryAction === "rate-limit" ? "Threat Gateway · rate limit" : deliveryAction === "decoy" ? "Threat Gateway · local decoy" : deliveryAction === "pass" ? "Cloudflare Threat Gateway · cleared" : "Threat Gateway · permitted",
        ...details
      });
    };
    const setOutcomes = (status) => { if (env.RATE) { if (behavior.eventId) ctx.waitUntil(env.RATE.get(env.RATE.idFromName(behaviorKey)).setOutcome(behavior.eventId, status, action === "challenge").catch(() => {})); if (identity.key && identityBehavior.eventId) ctx.waitUntil(env.RATE.get(env.RATE.idFromName("fp:" + identity.key)).setOutcome(identityBehavior.eventId, status).catch(() => {})); } };
    const profile = routePolicyProfile(url.hostname,url.pathname,isAsset,isNav);
    const burstBudget = profile==="machine" ? 480 : profile==="background" ? 420 : 360;
    let action = "allow";
    if (override && override.action === "block") { action = "block"; sc.reasons.push("manual block override"); }
    else if (override && override.action === "allow") { action = "allow"; sc.reasons.push("manual allow override"); }
    else if (evidenceForRequest.suspiciousText || evidenceForRequest.abnormalMethod) {
      action = "block"; sc.reasons.push("request inspection: unsafe content or method");
    }
    else if (sc.hardBlock || sc.score >= BLOCK_AT) action = "block";
    else if (shouldChallengeFlaggedBrowser(request,url.hostname,sc,isAsset,passed,human) && await scannerFeedFresh(env)) { action="challenge"; sc.reasons.push("challenge:recent scanner feed and hosting network"); }
    else if (!evidenceForRequest.suspicious && behavior.minute>burstBudget) { action="rate-limit"; sc.reasons.push("volume:route burst limit"); }
    // Navigation headers select the verification presentation, never an allow exemption.
    else if (sc.score >= CHALLENGE_AT) action = (passed || human) && !evidenceForRequest.suspicious ? "pass" : "challenge";
    if (tripwire && !(override && override.action === "allow")) { action = "block"; sc.reasons.push("tripwire: followed a robots.txt trap path"); }
    const crawler = await crawlerVerdict(env, ua, ip);
    if (crawler === "spoofed" && !(override && override.action === "allow")) { action = "block"; sc.reasons.push("spoofed crawler: claims a search-engine bot but the IP is not in its published ranges"); }
    if (!isAsset && action !== "block" && !(override && override.action === "allow") && !passed && !human) {
      const camp = await campaigns(env), uaL = normUa(ua).toLowerCase().slice(0, 100), aso = String(cf.asOrganization || "").toLowerCase();
      if (uaL && camp.ua.includes(uaL) && evidenceForRequest.suspicious) { action = "block"; sc.reasons.push("campaign signature corroborated by this request's probe"); }
      else if (aso && camp.asn.includes(aso)) {
        if (sc.score >= 25) { action = "block"; sc.reasons.push("campaign network: many attacking IPs came from this network"); }
        else if (sc.score >= 10 && action === "allow" && request.method === "GET") { action = "challenge"; sc.reasons.push("campaign network: many attacking IPs came from this network"); }
      }
    }
    if (!isAsset && action !== "block" && !(override && override.action === "allow") && !passed && !human && crawler !== "verified" && /^tls:/.test(edge.ja4 || "")) {
      const campT = await campaigns(env);
      if (campT.tls.includes(edge.ja4)) {
        const whyT = "campaign TLS fingerprint: same TLS client seen behind several attacking IPs";
        if (sc.score >= 10) { action = "block"; sc.reasons.push(whyT); }
        else if (action === "allow" && isNav && request.method === "GET") { action = "challenge"; sc.reasons.push(whyT); }
      }
    }
    if (action !== "block" && autoBlock && !(override && override.action === "allow")) { action = "block"; sc.reasons.push("auto-learned block (" + (autoBlock.hits || 1) + "x, " + String(autoBlock.reason || "").slice(0, 80) + ")"); }
    if (action !== "block" && (passed || human) && !(override && override.action === "allow")) {
      const knownRep=await getConfirmedRep(env, ip);
      if (knownRep) { action="block"; sc.reasons.push("confirmed reputation remains in force after clearance"); }
    }
    if (action !== "block" && evidenceForRequest.suspicious && !(override && override.action === "allow")) {
      const cloudClient = !!cf.asOrganization && HOSTING_RE.test(cf.asOrganization);
      if (cloudClient || sc.score >= 25 || passed || human) { action = "block"; sc.reasons.push(cloudClient ? "cloud-hosted client probing sensitive paths" : "probe path from a flagged client"); }
    }
    if (!isAsset && action !== "block" && !(override && override.action === "allow") && crawler !== "verified" && !passed && !human) {
      let bump = 0; const why = [];
      const net = netKey(ip);
      if (net) { const rec = await env.INTEL.get("recent:" + net, { type: "json", cacheTtl: 60 }).catch(() => null); if (rec && rec.ip !== ip) { bump += 35; why.push("block dodging: another IP in " + net + " was blocked recently"); } }
      if ((behavior.uniqueUas || 0) >= 3 && ((behavior.probes || 0) >= 1 || (behavior.badStatuses || 0) >= 2 || sc.score >= 12)) { bump += 30; why.push("block dodging: " + behavior.uniqueUas + " different User-Agents from one IP"); }
      const dis = disguiseSignals(request, url);
      if (dis.pts) { bump += dis.pts; why.push("disguised request: " + dis.why.join(", ")); }
      { const tzk = autoKey(ip); const tzm = tzk ? await env.INTEL.get("tzmm:" + tzk, { cacheTtl: 60 }).catch(() => null) : null; if (tzm) { bump += 15; why.push("timezone mismatch: " + tzm + " (likely VPN/proxy)"); } }
      if ((behavior.challenged || 0) >= 5) { bump += 60; why.push("ignoring the challenge: " + behavior.challenged + " unanswered in 5 min"); }
      if (bump) {
        sc.score = Math.min(100, sc.score + bump); sc.reasons.push(...why);
        if (sc.score >= BLOCK_AT) action = "block";
        else if (action === "allow" && sc.score >= CHALLENGE_AT) action = isNav && request.method === "GET" ? "challenge" : "block";
      }
    }
    // Hardening from observed attacks. Probe/exploit paths with a URL-style user-agent are hostile on every host.
    // Trap hosts (no real visitors) get strict handling: hostile path, URL UA, no UA, elevated score, or strong blocklist hits.
    if (action !== "block" && !(override && override.action === "allow")) {
      const urlUa = /^https?:\/\//i.test(ua);
      if (urlUa && evidenceForRequest.suspicious) { action = "block"; sc.reasons.push("hardening: URL user-agent on probe path"); }
      else if ((await trapHosts(env)).has(url.hostname.toLowerCase())) {
        const strongFeed = sc.reasons.some((r) => /^feed:(spamhaus_drop|firehol_l1|et_block|dshield)/.test(String(r)));
        const noUa = !ua.trim();
        if ((url.pathname !== "/" && (evidenceForRequest.suspicious || urlUa)) || noUa || strongFeed || sc.score >= CHALLENGE_AT) { action = "block"; sc.reasons.push("trap host: hostile or unverified visitor"); }
      }
    }
    // Known-bad network plus automation evidence is blocked on every host (a clean browser on a dirty IP is untouched).
    if (!isAsset && action !== "block" && !(override && override.action === "allow") && evidenceForRequest.suspicious) {
      const rs = sc.reasons.map(String);
      const feeds = new Set(rs.filter((r) => /^feed:/.test(r)).map((r) => r.split(",")[0]));
      const strongFeed = rs.some((r) => /^feed:(spamhaus_drop|firehol_l1|et_block|dshield|feodo|bruteforceblocker|binarydefense|et_compromised)/.test(r));
      const autoSig = rs.some((r) => /^automation:(?!cloud hosting)/.test(r));
      if (autoSig && (feeds.size >= 2 || strongFeed)) { action = "block"; sc.reasons.push("hardening: blocklisted network with automation evidence"); }
    }
    if (!isAsset && action !== "block" && !override && sc.score >= 25 && sc.score < 60 &&
        (evidenceForRequest.suspicious || sc.automationScore >= 30 || sc.behaviorScore >= 20) && env.ABUSEIPDB_KEY) {
      const rep = await liveRep(env, ip);
      if (rep) {
        const why = "abuseipdb " + rep.score + "% confidence, " + rep.reports + " reports" + (rep.usage ? ", " + rep.usage : "");
        if (rep.score >= 50) { action = "block"; sc.reasons.push("live reputation: " + why); }
        else if (rep.score >= 25 && action === "allow" && isNav && request.method === "GET") { action = "challenge"; sc.reasons.push("live reputation: " + why); }
      }
    }
    if (!isAsset && (action === "allow" || action === "challenge" || action === "pass") && !(override && override.action === "allow") && crawler !== "verified") {
      const am = await attackModeState(env) || (!isTrap && !passed && !human ? overnightMode(cfg) : null);
      if (am) {
        const lvl = Number(am.level) || 0, why = "attack mode L" + lvl + ": " + am.reason;
        const machine = profile === "machine" || profile === "background";
        const scoped = lvl >= 2 || !am.hosts || !am.hosts.length || am.hosts.includes(url.hostname);
        const cloudClient = !!cf.asOrganization && HOSTING_RE.test(cf.asOrganization);
        const navGet = isNav && request.method === "GET";
        if (lvl === 0) {
          // Overnight strict mode blocks real evidence, not where someone connects from. A page view whose score rests
          // only on a VPN, iCloud Private Relay or a datacenter network is asked to pass a check instead.
          const networkOnly = Number.isFinite(sc.nonNetworkScore) && sc.nonNetworkScore < 12;
          if (sc.score >= 25 && !(navGet && networkOnly)) { action = "block"; sc.reasons.push(why); }
          else if (navGet && sc.score >= 12 && action === "allow") { action = "challenge"; sc.reasons.push(why); }
        } else if (lvl >= 2 && cloudClient && !machine) { action = "block"; sc.reasons.push(why + " (cloud-hosted client)"); }
        else if (sc.score >= (scoped ? 15 : 20)) { action = "block"; sc.reasons.push(why); }
        else if (!machine && navGet && (scoped || sc.score >= 8) && action === "allow") { action = "challenge"; sc.reasons.push(why); }
        else if (!machine && !navGet && scoped && sc.score >= 8) { action = "block"; sc.reasons.push(why); }
      }
    }
    // Let established crawler/operator policy resolve first. Remaining non-navigation
    // requests cannot complete an interactive check and must not reach the origin.
    if (action === "challenge" && !(isNav && request.method === "GET")) {
      action = "block"; sc.reasons.push("verification required for unverified non-navigation request");
    }
    // One odd path from someone who already passed a check is blocked on its own, but does not lock that address out of
    // every site: scanners almost never pass a check, and app quirks look like a single probe.
    const singleSlip = (passed || human) && !isTrap && evidenceForRequest.probe && !evidenceForRequest.suspiciousText &&
      !evidenceForRequest.abnormalMethod && (behavior.distinctProbes || 0) < 2;
    if (action === "block" && !isAsset && !autoBlock && !override && !singleSlip) {
      const rs = sc.reasons.map(String);
      const LEARN_RE = /probe path|exploit-like|trap host|listed attacker|multiple distinct probe|URL user-agent|decoy|blocklisted network|spoofed crawler|tripwire|honeypot|cloud-hosted client|block dodging|disguised request|ignoring the challenge/i;
      // Save the reasons that earned the block first, so a later look at the automatic block shows why it was learned.
      const why = [...rs.filter((r) => LEARN_RE.test(r)), ...rs.filter((r) => !LEARN_RE.test(r))];
      if (evidenceForRequest.suspicious || sc.hardBlock || rs.some((r) => LEARN_RE.test(r))) ctx.waitUntil(learnAuto(env, ip, cf.asOrganization || "", why.slice(0, 4).join("; ")).catch(() => {}));
    }
    if (!isAsset && !isNoiseTelemetry(request)) {
      recordShadowPolicy(env,url.hostname,profile,action,evaluateShadowPolicy(action,profile,sc,evidenceForRequest,behavior,override,passed||human));
    }
    if (["allow","pass","challenge"].includes(action) && !override && !passed && !human && crawler !== "verified") {
      try {
        const policy = matchAdaptivePolicy(await activePolicies(env), { ip, host:url.hostname, path:url.pathname });
        if (policy?.action === "block") { action = "block"; sc.reasons.push("adaptive:" + policy.id + " temporary block"); }
        else if (policy?.action === "rate-limit" && env.RATE && await env.RATE.get(env.RATE.idFromName("adaptive:" + policy.id + ":" + ip)).hit() > IT_RATE_LIMIT) { action = "rate-limit"; sc.reasons.push("adaptive:" + policy.id + " temporary rate limit"); }
      } catch { console.error("adaptive policy check failed"); }
    }
    trace.detectorDecision = action;
    if (action === "block" && !isAsset && !override && !passed && !human && sc.reasons.some((r) => LS_BOT_EVIDENCE.test(String(r)))) noteVisitor(ctx, env, request, ip, 1);
    if (action === "rate-limit") {
      setOutcomes(429); record(action,429);
      return new Response("Too many requests. Retry in 60 seconds.", { status:429, headers:{"retry-after":"60","cache-control":"no-store"} });
    }
    if (action === "block") { setOutcomes(403); record(action, 403); if (!override) ctx.waitUntil(reportConfirmedScanner(env,ip,evidenceForRequest,behavior,sc,request,crawler).catch(()=>{})); if (!isAsset && sc.hardBlock && !override) queueSendblueAlert(env, ctx, url.hostname, "strong scanner or threat-intelligence evidence", { action: "block", ip, country: cf.country || "", asorg: cf.asOrganization || "", path: request.method + " " + url.pathname, ua, score: sc.score, reasons: sc.reasons.join("; ") }); return blockResponse(url.hostname, ip, ray, sc, cf.country); }
    if (action === "challenge") { setOutcomes(403); record(action, 403); return challengeResponse(env, url.hostname, url.pathname + url.search, ray, sc); }
    // A decoy cannot turn a denial into a successful fake login response.
    if (honeyPath && !autoBlock && override?.action === "allow") return honeypot(request, env, ctx, url, ip, ua, cf, record, action);
    if (dummyActive) {
      const page=playDummyResponse(request,url);
      record("decoy",page.status,{ detector_decision: action, delivery: "decoy", origin_contacted: 0 }); // Local synthetic responses are distinct from origin permits.
      return page;
    }
    const response = await fetchGatewayOrigin(isNav && !human && request.method === "GET" && action === "allow" && env.TURNSTILE_INVISIBLE_SITEKEY ? freshNav(request) : request, trace);
    setOutcomes(response.status);
    record(action, response.status);
    if (action === "allow" && !override && index.available && sc.score < 20 && !probeLike && response.ok) {
      if (verdictCache.size >= VERDICT_MAX) verdictCache.delete(verdictCache.keys().next().value);
      verdictCache.set(verdictKey, { until: Date.now() + VERDICT_TTL_MS, hits: 0, human, gen: index.builtAt, event: { ...baseEvent, reasons: (human ? "verified human browser" : "cached clean verdict"), score: sc.score } });
    }
    const withHuman = maybeInjectHuman(env, request, response, isNav, human);
    return maybeSetDeviceCookie(env, request, withHuman, action, isNav, identity.device);
  },

  async scheduled(event, env, ctx) {
    applyConfig(env);
    ctx.waitUntil(healthCheck(env).catch((e) => console.error("health check failed", e && e.message)));
    ctx.waitUntil(learnCampaigns(env).catch((e) => console.error("campaign learning failed", e && e.message)));
    ctx.waitUntil(tuneFeeds(env).catch((e) => console.error("feed tuning failed", e && e.message)));
    ctx.waitUntil(morningDigest(env).catch((e) => console.error("digest failed", e && e.message)));
    ctx.waitUntil(refreshCrawlerRanges(env).catch((e) => console.error("crawler ranges failed", e && e.message)));
    ctx.waitUntil(learnNetworks(env).catch((e) => console.error("network learning failed", e && e.message)));
    ctx.waitUntil(evaluateAttackMode(env).catch((e) => console.error("attack mode eval failed", e && e.message)));
    ctx.waitUntil(ingestEdgeHours(env).catch(() => console.error("edge hourly sync failed")));
    ctx.waitUntil((async () => {
      await updateFeeds(env).catch((e) => console.error("feed refresh failed", e && e.message));
      await learnFromTraffic(env).catch((e) => console.error("learn failed", e && e.message));
      await syncWafList(env).catch((e) => console.error("waf sync failed", e && e.message));
      try { const cf = await cloudflareForensics(env, "24h"); await persistCloudflareSnapshot(env, cf); }
      catch (e) { console.error("snapshot failed", e && e.message); }
      // Catch up on a backlog faster: a few batches per run, stopping as soon as one is short.
      for (let i = 0; i < 6; i++) { const r = await updateThreatMemory(env).catch((e) => { console.error("threat memory failed", e && e.message); return null; }); if (!r || !r.backlog) break; }
      await runIntelligence(env).catch((e) => console.error("intelligence failed", e && e.message));
      if (env.DB) await env.DB.prepare("DELETE FROM events WHERE ts < ?").bind(Date.now() - 7 * 86400e3).run();
    })());
  },
};
export default gateway;
export { isDotFolderAsset, accessSignedIn, acceptableSummary, overnightMode, allowedCountrySet, localHour, score, runSecuritySelfTest, requestEvidence, headerSnapshot, tzOffsetMin, tlsFp, normUa, disguiseSignals, d1Weight, sha256Short, classifyAttackEvent, summarizeAttackIncidents, explainAttackIncident, updateThreatMemory, readThreatMemory, campaignConfidence, runIntelligence, testKeys, readIntelligence, intelligenceAction, robustZ, scoreHour, detectPatterns, assessCampaign, matchAdaptivePolicy, redactForInference, investigateWithAI, jevCheck, trainModel, normalizeSettings, activePolicies, visitorTokens, scoreVisitor, learnVisitor, readLearned };

export class RateLimiter extends DurableObject {
  constructor(ctx, env) { super(ctx, env); this.events = []; }
  record(input) {
    const now = Date.now();
    const path = String((input && input.path) || "/").slice(0, 200);
    const host = String((input && input.host) || "").slice(0, 120);
    const ua = String((input && input.ua) || "").slice(0, 180);
    const method = String((input && input.method) || "GET").toUpperCase();
    const ip = String((input && input.ip) || "");
    const probe = input?.probe === true;
    const eventId = Date.now().toString(36) + "-" + Math.random().toString(36).slice(2);
    this.events.push({ eventId, ts: now, path, host, ua, method, ip, probe, asset: !!(input && input.asset), status: null });
    this.events = this.events.filter((e) => e.ts > now - 300000).slice(-500);
    return this.metrics(eventId, now);
  }
  metrics(eventId, now) {
    const recent = this.events.filter((e) => e.ts > now - 300000);
    const nonAssets = recent.filter((e) => !e.asset);
    return { eventId, challenged: nonAssets.filter((e) => e.challenged).length, minute: recent.filter((e) => e.ts > now - 60000).length, fiveMinute: recent.length, uniquePaths: new Set(nonAssets.map((e) => e.path)).size, uniqueHosts: new Set(nonAssets.map((e) => e.host)).size, uniqueUas: new Set(nonAssets.map((e) => e.ua).filter(Boolean)).size, uniqueIps: new Set(nonAssets.map((e) => e.ip).filter(Boolean)).size, probes: nonAssets.filter((e) => e.probe).length, distinctProbes: new Set(nonAssets.filter((e) => e.probe).map((e) => e.host + "|" + e.path)).size, nonGet: nonAssets.filter((e) => e.method !== "GET" && e.method !== "HEAD").length, badStatuses: nonAssets.filter((e) => [401,403,404,405,429,500,502,503].includes(e.status)).length, notFound: nonAssets.filter((e) => e.status === 404).length, distinctMissing: new Set(nonAssets.filter((e) => e.status === 404).map((e) => e.host + "|" + e.path)).size };
  }
  setOutcome(eventId, status, challenged) { const e = this.events.find((x) => x.eventId === eventId); if (e) { e.status = Number(status) || null; if (challenged) e.challenged = true; } return true; }
  async reserveIncident(host, now) {
    if (typeof host!=="string" || !/^[a-z0-9.-]{1,100}$/.test(host) || !Number.isFinite(now)) return false;
    return this.ctx.storage.transaction(async txn => {
      const state=await txn.get("alert-budget-v1") || [];
      const live=state.filter(x=>now-x.at<30*60000);
      if(live.some(x=>x.host===host) || live.filter(x=>now-x.at<10*60000).length>=3)return false;
      await txn.put("alert-budget-v1",[...live,{host,at:now}]);
      return true;
    });
  }
  async reserveExternal(kind, ip, limit) {
    if (!/^(check|report)$/.test(kind) || !isPublicLookupIp(ip) || !Number.isInteger(limit) || limit < 1 || limit > 1000) return false;
    const day=new Date().toISOString().slice(0,10), key="external:"+kind;
    return this.ctx.storage.transaction(async txn=>{
      const old=await txn.get(key), state=old?.day===day?old:{day,count:0,ips:{},prefixes:{}};
      const prefix=ip.includes(":") ? autoKey(ip) : ip.split(".").slice(0,3).join(".");
      const networkLimit=kind==="check"?10:5;
      if (state.count>=limit || state.ips[ip] || (state.prefixes?.[prefix]||0)>=networkLimit) return false;
      state.count++; state.ips[ip]=1;
      if (!state.prefixes) state.prefixes={};
      state.prefixes[prefix]=(state.prefixes[prefix]||0)+1;
      await txn.put(key,state);
      return true;
    });
  }
  // Daily inference budget. Critical work may also draw on the emergency reserve.
  async reserveInference(category, cost) {
    if (!["critical","emerging","dashboard"].includes(category) || !Number.isInteger(cost) || cost < 1 || cost > 1000) return false;
    const day=new Date().toISOString().slice(0,10);
    return this.ctx.storage.transaction(async txn=>{
      const old=await txn.get("inference-v1"), state=old?.day===day?old:{day,used:{critical:0,emerging:0,dashboard:0,reserve:0},providers:{}};
      const bucket = state.used[category]+cost <= NEURON_BUDGET[category] ? category : category==="critical" && state.used.reserve+cost <= NEURON_BUDGET.reserve ? "reserve" : null;
      if (!bucket || Object.values(state.used).reduce((n,v)=>n+v,0)+cost > NEURON_DAILY_CAP) return false;
      state.used[bucket]+=cost;
      await txn.put("inference-v1",state);
      return true;
    });
  }
  async reserveProvider(name, limit) { return this.updateProvider(name, p => p.calls < limit && ++p.calls > 0); }
  async recordProvider(name, ok) { return this.updateProvider(name, p => { p.lastOk=ok===true; p.at=Date.now(); if (!ok) p.failures++; return true; }); }
  async updateProvider(name, change) {
    if (name !== "workers-ai" && name !== "jev" && name !== "jev-rule-review" && !STORED_PROVIDERS.some((p) => p.name === name)) return false;
    const day=new Date().toISOString().slice(0,10);
    return this.ctx.storage.transaction(async txn=>{
      const old=await txn.get("inference-v1"), state=old?.day===day?old:{day,used:{critical:0,emerging:0,dashboard:0,reserve:0},providers:{}};
      const p=state.providers[name] ||= {calls:0,failures:0,lastOk:null,at:null};
      if (!change(p)) return false;
      await txn.put("inference-v1",state);
      return true;
    });
  }
  async inferenceStatus() {
    const day=new Date().toISOString().slice(0,10), state=await this.ctx.storage.get("inference-v1");
    return state?.day===day ? state : {day,used:{critical:0,emerging:0,dashboard:0,reserve:0},providers:{}};
  }
  async reserveDashboard(actor, route, fresh=false) {
    if (typeof actor!=="string" || !actor || actor.length>128 || !["/api/stats","/api/ip-analysis","/api/incidents","/api/incident-analysis","/api/threat-memory","/api/intel","/api/ip"].includes(route)) return false;
    const window=Math.floor(Date.now()/60000), limit=route==="/api/stats"||route==="/api/incidents"||route==="/api/threat-memory"?6:route==="/api/intel"?20:route==="/api/ip"?(fresh?6:20):3;
    return this.ctx.storage.transaction(async txn=>{
      const old=await txn.get("dashboard-cost"), state=old?.window===window?old:{window,total:0,users:{}};
      const key=actor+":"+route, mine=Number(state.users[key]||0);
      if(state.total>=30 || mine>=limit) return false;
      // Fresh IP lookups call paid or rate-limited providers, so they share one daily budget across every account.
      const day=new Date().toISOString().slice(0,10);
      const oldDaily=fresh ? await txn.get("dashboard-ip-daily") : null, daily=oldDaily?.day===day?oldDaily:{day,count:0};
      if(fresh && daily.count>=200) return false;
      state.total++; state.users[key]=mine+1;
      await txn.put("dashboard-cost",state);
      if(fresh) await txn.put("dashboard-ip-daily",{day,count:daily.count+1});
      return true;
    });
  }
  observe(input) { return this.record(input); }
  hit() { return this.record({ path: "/dashboard", host: "dashboard", method: "GET", asset: true }).minute; }
}
