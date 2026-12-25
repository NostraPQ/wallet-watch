// The wallet's second watch, run by Nostra's own team. Fetches wallet.nostra.sh like a visitor and compares every file with the newest release
// manifest signed with Nostra's offline release key. Any difference, and the team's Telegram bot is told. Runs anywhere
// EXCEPT the wallet's own server (a GitHub Action, a computer of your own): a taken-over server must not silence it.
// Node 18 or newer and ssh-keygen (OpenSSH 8.2 or newer). No other programs, no packages.
//
//   node check.mjs --manifests <folder or https URL> --signers allowed_signers [--state state.json] [--alert telegram]
//
// --manifests   signed manifests: wallet-<version>.json beside wallet-<version>.json.sig. A URL needs index.txt there
//               (one manifest name a line). Each one is checked against the release key; unsigned ones don't count.
// --signers     the release key, pinned with the checker (ssh-keygen's allowed_signers format). NEVER fetched from the
//               same place as the manifests, and never from the wallet's server.
// --site        default https://wallet.nostra.sh      --state   remembers runs between starts (default: none)
// --alert       stdout (default) or telegram: needs TG_BOT_TOKEN and TG_CHAT_ID in the environment, never in a file here
// --where       a few words for the message: which machine checked (default: the host name)
// --every       seconds between runs; without it the checker runs once (for cron, a systemd timer or an Action)
// Exit code of a single run: 0 all the same, 1 a difference (or the site left on an older release), 2 couldn't check.
import { createHash, randomBytes } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { hostname, tmpdir } from 'node:os';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

export const NAMESPACE = 'nostra-wallet-release', PRINCIPAL = 'nostra-release';
const SLICES = 12;                 // pictures and fonts: one twelfth a run, so all of them within an hour at 5-minute runs
const GRACE = 60 * 60_000;         // a site left on an older signed release: said at once, alarm after an hour
const REMIND = 60 * 60_000;        // an alarm is repeated every hour while it lasts
const RECHECK = 20_000;            // a difference is fetched again once, after 20 s: an upload swaps files one by one. A file
                                   // without an answer is asked for again too, see PATIENCE
const PATIENCE = [1, 2, 3];        // no answer, from GitHub or from the site: asked again after 20, 40 and 60 s, before a run gives up
const AGENT = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
const TIMEOUT = 15_000;            // every fetch, the site's and GitHub's
const SILENT = 3;                  // so many files in a row without an answer: the site isn't answering, stop asking
const LIMIT = 4 * 60_000;          // a whole look at the site. GitHub cuts a run off at 10 minutes, and then nobody is told
const MAX_WHY = 200, MAX_MESSAGE = 3_800; // Telegram refuses a message over 4,096 characters: an alarm must always fit
const pause = ms => new Promise(r => setTimeout(r, ms));
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');

// ---- signed manifests ----
// ssh-keygen checks the signature: the manifest's exact bytes, signed with the release key for this namespace only.
// A retired key carries a valid-before date in allowed_signers, so ssh-keygen refuses it today. It still counts for the
// releases it signed, and only those: the signers file names each by its manifest's SHA-256 ("# old-release <sha256>
// <name>"), and only such a manifest is checked again at the time it says it was made (its bytes are pinned, so that
// time is too). A key whose secret half is lost or leaked can then sign nothing new that this check would take.
const oldReleases = signers => new Set([...readFileSync(signers, 'utf8').matchAll(/^#[ \t]*old-release[ \t]+([0-9a-f]{64})\b/gm)].map(m => m[1]));
const madeAt = text => { try { const d = new Date(JSON.parse(text).made); return Number.isNaN(+d) ? '' : d.toISOString().replace(/[-:T]/g, '').slice(0, 14); } catch { return ''; } };
export function verified(text, sig, signers) {
  const dir = mkdtempSync(path.join(tmpdir(), 'nostra-check-'));
  try {
    writeFileSync(path.join(dir, 'm.sig'), sig);
    const run = (more = []) => spawnSync('ssh-keygen', ['-Y', 'verify', '-f', signers, '-I', PRINCIPAL, '-n', NAMESPACE, ...more, '-s', path.join(dir, 'm.sig')], { input: text, encoding: 'utf8', timeout: 20_000 });
    let r = run();
    if (r.error) throw new Error(`ssh-keygen didn’t run: ${r.error.message}`);
    if (r.status !== 0 && oldReleases(signers).has(sha256(text)) && madeAt(text)) r = run(['-O', `verify-time=${madeAt(text)}`]);
    if (r.error) throw new Error(`ssh-keygen didn’t run: ${r.error.message}`);
    if (r.status !== 0) return null;
  } finally { rmSync(dir, { recursive: true, force: true }); }
  const m = JSON.parse(text);
  if (m.kind !== 'nostra-wallet-release' || m.v !== 1 || !Array.isArray(m.files) || !m.files.length || !m.version || !m.made) return null;
  if (!m.files.every(f => typeof f.path === 'string' && f.path.startsWith('/') && /^[0-9a-f]{64}$/.test(f.sha256))) return null;
  return m;
}
// A failure that says nothing about the manifests (GitHub busy or down, a timeout): this run can't check, and it is
// treated like a site that doesn't answer (said only from the third run in a row), never as an unsigned manifest.
const transient = why => Object.assign(new Error(`couldn’t read the signed manifests (${why})`), { transient: true });
// The text at a URL; '' for a file that isn't there (404), so a manifest without its signature is refused as unsigned.
async function textOnce(url, get, missingOk = true) {
  let r;
  try { r = await get(url, { cache: 'no-store', signal: AbortSignal.timeout(TIMEOUT) }); } catch (e) { throw transient(e.message); }
  if (r.status === 404 && missingOk) return '';
  if (!r.ok) throw transient(`${new URL(url).pathname.split('/').pop()} answered ${r.status}`);
  try { return await r.text(); } catch (e) { throw transient(e.message); }
}
// Every signed manifest found, newest first. Unsigned or wrongly signed ones are listed in `refused`, never used.
// `retry`: milliseconds to wait before asking again when GitHub doesn't answer: 1, 2 and 3 times that, three waits in all
// for the whole run. Default: no.
export async function loadManifests(source, signers, get = fetch, { retry = 0, wait = pause } = {}) {
  const names = [], read = {};
  const waits = retry ? PATIENCE.map(n => n * retry) : [];
  const textAt = async (...ask) => {
    for (;;) {
      try { return await textOnce(...ask); } catch (e) {
        if (!e.transient || !waits.length) throw e;
        const ms = waits.shift();
        console.log(`asked again in ${ms / 1000} s: ${e.message}`);
        await wait(ms);
      }
    }
  };
  if (/^https:\/\//.test(source)) {
    const base = source.replace(/\/+$/, '');
    const index = await textAt(`${base}/index.txt`, get, false);
    for (const name of index.split('\n').map(s => s.trim()).filter(s => /^wallet-[0-9a-z.-]+\.json$/.test(s))) {
      names.push(name);
      read[name] = async () => [await textAt(`${base}/${name}`, get), await textAt(`${base}/${name}.sig`, get)];
    }
  } else {
    for (const name of readdirSync(source).filter(s => /^wallet-[0-9a-z.-]+\.json$/.test(s))) {
      names.push(name);
      read[name] = async () => [readFileSync(path.join(source, name), 'utf8'), existsSync(path.join(source, `${name}.sig`)) ? readFileSync(path.join(source, `${name}.sig`), 'utf8') : ''];
    }
  }
  const good = [], refused = [];
  for (const name of names) {
    try { const [text, sig] = await read[name](); const m = sig ? verified(text, sig, signers) : null; if (m) good.push(m); else refused.push(name); }
    catch (e) { if (e.transient || /ssh-keygen/.test(e.message)) throw e; refused.push(name); }
  }
  good.sort((a, b) => (a.made < b.made ? 1 : a.made > b.made ? -1 : 0));
  return { manifests: good, refused };
}

// ---- the site ----
// What the security policy (CSP) of the page must say, read the way a browser reads it: scripts only from the wallet
// itself or by the hashes of a signed release's inline scripts, workers only from the wallet, connections only to the hosts
// in the manifest, never framed, no <base>, no plugins, no form posts, and nothing that overrides those rules
// (script-src-elem/-attr). A directive given twice counts as a problem (a browser keeps the first one, quietly).
// `known`: the inline-script hashes of every signed release loaded (an older one's may stay in the policy for a while).
const cap = s => (s.length > MAX_WHY ? `${s.slice(0, MAX_WHY - 1)}…` : s);
const MUST = { 'object-src': ["'none'"], 'base-uri': ["'none'", "'self'"], 'form-action': ["'none'", "'self'"] };
function policyProblems(policy, m, known) {
  const out = [], dirs = {};
  for (const part of policy.split(';')) {
    const [k, ...v] = part.trim().split(/\s+/);
    if (!k) continue;
    const name = k.toLowerCase();
    if (Object.hasOwn(dirs, name)) { out.push(`${name} is given twice`); continue; }
    dirs[name] = v;
  }
  const def = dirs['default-src'];
  if (!def || !def.length || def.some(s => s !== "'self'" && s !== "'none'")) out.push(`default-src is ${def?.join(' ') || 'missing'}`);
  for (const k of ['script-src-elem', 'script-src-attr']) if (dirs[k]) out.push(`${k} is set (${dirs[k].join(' ') || 'empty'})`);
  const scripts = dirs['script-src'] ?? def ?? [];
  const odd = scripts.filter(s => s !== "'self'" && !(/^'sha(256|384|512)-[A-Za-z0-9+/=]+'$/.test(s) && known.has(s.slice(1, -1))));
  if (odd.length) out.push(`script-src allows ${odd.join(' ')}`);
  for (const h of m.csp?.['script-hashes'] ?? []) if (!scripts.includes(`'${h}'`)) out.push(`script-src doesn’t allow this release’s page (${h.slice(0, 16)}…)`);
  for (const k of ['worker-src', 'child-src']) {
    const extra = (dirs[k] ?? []).filter(s => s !== "'self'" && s !== 'blob:' && s !== "'none'");
    if (extra.length) out.push(`${k} allows ${extra.join(' ')}`);
  }
  const allowed = new Set(m.csp?.['connect-src'] ?? ["'self'"]), connects = dirs['connect-src'] ?? def ?? [];
  const extra = connects.filter(s => !allowed.has(s));
  if (extra.length) out.push(`connect-src allows ${extra.join(' ')}`);
  const frames = dirs['frame-ancestors'] ?? [];
  if (!(frames.length === 1 && frames[0] === "'none'")) out.push(`frame-ancestors is ${frames.join(' ') || 'missing'}`);
  for (const [k, ok] of Object.entries(MUST)) if (!dirs[k]?.length || dirs[k].some(s => !ok.includes(s))) out.push(`${k} is ${dirs[k]?.join(' ') || 'missing'}`);
  return out.map(cap);
}
// A header may hold several policies (joined with ", "): the browser enforces every one of them, so the page is at least
// as strict as each. One policy that passes every rule is enough; otherwise the first one's problems are said.
export function cspProblems(header, m, known = new Set(m.csp?.['script-hashes'] ?? [])) {
  if (!header) return ['the page has no security policy (CSP)'];
  const each = header.split(',').map(p => policyProblems(p, m, known));
  return each.find(p => !p.length) ?? each[0];
}
// Headers that change what a visitor gets while the bytes stay the same: a Refresh sends the browser elsewhere, a
// Service-Worker-Allowed widens what a service worker may control, a Clear-Site-Data wipes every visitor's wallet files
// and sent-payment journal. None is ever sent by the wallet. A Link header that preloads or
// registers anything isn't either.
const BAD_HEADERS = ['refresh', 'service-worker-allowed', 'clear-site-data'];
const BAD_LINK = /rel\s*=\s*"?[^";,]*\b(preload|modulepreload|prefetch|serviceworker)\b/i;
const PAGES = new Set(['/', '/index.html']);
const SCANNED = /(^\/$|\.(html|js|mjs)$)/;
// What a browser sends for each kind of file. Without it a server could tell this watch from a visitor by its requests
// and give each different bytes, e.g. a changed service worker only to a request with "Service-Worker: script"
//. So: the page as a navigation, the service worker as one, page modules as module scripts, the key
// worker and every module it imports as a worker. (A server can still tell by network address or the TLS handshake;
// a second watcher elsewhere and a run in a real browser cover those.)
export const kindOf = p => {
  const x = p.split('?')[0];
  if (x === '/' || /\.html$/.test(x)) return 'document';
  if (x === '/sw.js') return 'serviceworker';
  if (/\.m?js$/.test(x)) return 'script';
  if (/\.css$/.test(x)) return 'style';
  if (/\.(woff2?|ttf|otf)$/.test(x)) return 'font';
  if (/\.webmanifest$/.test(x)) return 'manifest';
  return 'image';
};
export function browserHeaders(kind, site) {
  const origin = new URL(site).origin, same = { 'sec-fetch-site': 'same-origin', referer: `${origin}/` };
  const base = { 'user-agent': AGENT, 'accept-language': 'en-US,en;q=0.9', 'sec-ch-ua-mobile': '?0', 'sec-ch-ua-platform': '"macOS"' };
  const by = {
    document: { accept: 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8', 'sec-fetch-dest': 'document', 'sec-fetch-mode': 'navigate', 'sec-fetch-site': 'none', 'sec-fetch-user': '?1', 'upgrade-insecure-requests': '1' },
    serviceworker: { ...same, accept: '*/*', 'service-worker': 'script', 'sec-fetch-dest': 'serviceworker', 'sec-fetch-mode': 'same-origin' },
    worker: { ...same, accept: '*/*', 'sec-fetch-dest': 'worker', 'sec-fetch-mode': 'same-origin' },
    script: { ...same, origin, accept: '*/*', 'sec-fetch-dest': 'script', 'sec-fetch-mode': 'cors' },
    style: { ...same, accept: 'text/css,*/*;q=0.1', 'sec-fetch-dest': 'style', 'sec-fetch-mode': 'no-cors' },
    font: { ...same, origin, accept: '*/*', 'sec-fetch-dest': 'font', 'sec-fetch-mode': 'cors' },
    manifest: { ...same, accept: '*/*', 'sec-fetch-dest': 'manifest', 'sec-fetch-mode': 'cors' },
    image: { ...same, accept: 'image/avif,image/webp,image/apng,image/svg+xml,image/*,*/*;q=0.8', 'sec-fetch-dest': 'image', 'sec-fetch-mode': 'no-cors' },
  };
  return { ...base, ...(by[kind] ?? by.image) };
}
// The page itself must keep the protections the wallet's server sends: HTTPS only for a year, and no type sniffing.
function pageHeaderProblems(r) {
  const out = [], hsts = r.headers.get('strict-transport-security') ?? '', age = Number(/max-age=(\d+)/i.exec(hsts)?.[1] ?? 0);
  if (age < 31_536_000) out.push(`strict-transport-security is ${hsts || 'missing'}`);
  if ((r.headers.get('x-content-type-options') ?? '').toLowerCase() !== 'nosniff') out.push(`x-content-type-options is ${r.headers.get('x-content-type-options') || 'missing'}`);
  return out;
}
// Fetches a path like a visitor would (as `kind` of file: see above), and remembers the answer for this run. The text of
// the page and the scripts is kept, to find the exact addresses and modules they load (below).
function fetcher(site, get, until = Infinity) {
  const seen = new Map();
  let silent = 0;
  const one = async (p, again = false, kind = kindOf(p)) => {
    const key = `${kind} ${p}`;
    if (seen.has(key) && !again) return seen.get(key);
    let got;
    if (silent >= SILENT) return { error: 'not asked: the site isn’t answering' };
    if (Date.now() >= until) return { error: 'not asked: out of time' };
    try {
      const r = await get(new URL(p, site).href, { redirect: 'manual', cache: 'no-store', headers: browserHeaders(kind, site), signal: AbortSignal.timeout(TIMEOUT) });
      const link = r.headers.get('link');
      const headers = [...BAD_HEADERS.filter(h => r.headers.get(h) !== null).map(h => `${h}: ${r.headers.get(h)}`), ...(link && BAD_LINK.test(link) ? [`link: ${link}`] : [])];
      if (r.status === 200) {
        const bytes = Buffer.from(await r.arrayBuffer());
        got = { sha: sha256(bytes), csp: r.headers.get('content-security-policy'), headers };
        if (kind === 'document') got.page = pageHeaderProblems(r);
        if (SCANNED.test(p.split('?')[0])) got.text = bytes.toString('utf8');
      } else got = { status: r.status, headers }; // a browser obeys these headers on any answer
    } catch (e) { got = { error: e.message }; }
    silent = got.error ? silent + 1 : 0;
    seen.set(key, got);
    return got;
  };
  // Lets every file that gave no answer be asked for again; the answers that came are kept. Returns which.
  one.retry = () => {
    silent = 0;
    const without = [...seen].filter(([, got]) => got.error).map(([key]) => key);
    for (const key of without) seen.delete(key);
    return without.map(key => key.split(' ')[1]);
  };
  return one;
}
// The addresses with a version (?v=…) that a checked page or script loads: the import map, preloads, and the key worker
// (new Worker('./keys-worker.js?v=…')), which no integrity value covers. Browsers fetch exactly these, so they are
// compared too, with the release's bytes of the same file: a server must not answer differently with a query.
const VERSIONED = /["'`]((?:\.{1,2}\/|\/)[\w./-]+\.(?:m?js|css)\?v=[\w-]+)["'`]/g;
// Workers a checked script starts (new Worker(new URL('./keys-worker.js?v=…', import.meta.url))), and the modules a
// worker imports: browsers fetch all of these as a worker, so they are fetched that way too.
const WORKERS = /new\s+Worker\(\s*new\s+URL\(\s*['"`]([^'"`]+)['"`]/g;
const IMPORTS = /(?:^|[\s;}])(?:import|export)\b[^'"`;]*?\bfrom\s*['"`]([^'"`]+)['"`]|(?:^|[\s;])import\s*\(?\s*['"`]([^'"`]+)['"`]/g;
const resolved = (ref, from, site) => { const u = new URL(ref, new URL(from, site)); return u.origin === new URL(site).origin ? `${u.pathname}${u.search}` : null; };
export const workerRefs = (text, from, site) => [...new Set([...text.matchAll(WORKERS)].map(m => resolved(m[1], from, site)).filter(Boolean))];
// Only what a worker can really load: a path (./, ../ or /). A bare name (@noble/…) can't load without an import map,
// which workers don't have, so it can only be text in a comment; block comments are skipped too.
export const importRefs = (text, from, site) => [...new Set([...text.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(IMPORTS)]
  .map(m => m[1] ?? m[2]).filter(ref => /^(\.{1,2}\/|\/(?!\/))/.test(ref)).map(ref => resolved(ref, from, site)).filter(Boolean))];
export function versionedRefs(text, from, site) {
  const out = new Set(), origin = new URL(site).origin;
  for (const [, ref] of text.matchAll(VERSIONED)) {
    const u = new URL(ref, new URL(from, site));
    if (u.origin === origin) out.add(`${u.pathname}${u.search}`);
  }
  return [...out];
}
// Compares the site with one manifest: every file marked `every`, and this run's twelfth of the others.
// `strays`: paths no release has, which must be a plain 404.
async function compare(m, fetchOne, slice, known = new Set(m.csp?.['script-hashes'] ?? []), strays = []) {
  const rest = m.files.filter(f => !f.every);
  const want = [...m.files.filter(f => f.every), ...rest.filter((_, i) => i % SLICES === slice % SLICES)];
  const byPath = new Map(m.files.map(f => [f.path, f]));
  const differences = [], refs = new Set(), workers = new Set(), site = 'https://wallet.invalid/';
  let reached = 0, checked = want.length;
  const look = (f, p, got, as = '') => {
    const at = as ? `${p} (as a ${as})` : p;
    if (got.status) differences.push({ path: at, why: `answered ${got.status}` });
    else if (got.sha !== f.sha256) differences.push({ path: at, why: `different bytes (sha256 ${got.sha.slice(0, 12)}…, signed ${f.sha256.slice(0, 12)}…)` });
    for (const h of [...(got.headers ?? []).map(h => `sends ${h}`), ...(got.page ?? [])]) differences.push({ path: at, why: cap(h) });
  };
  for (const f of want) {
    const got = await fetchOne(f.path);
    if (got.error) { differences.push({ path: f.path, why: `no answer (${got.error})`, silent: true }); continue; }
    reached++;
    look(f, f.path, got);
    if (PAGES.has(f.path) && !got.status) for (const p of cspProblems(got.csp, m, known)) differences.push({ path: f.path, why: p });
    if (got.text && got.sha === f.sha256) { for (const r of versionedRefs(got.text, f.path, site)) refs.add(r); for (const w of workerRefs(got.text, f.path, site)) workers.add(w); }
  }
  // A path that isn't in the release must be a plain 404: a page, a redirect or a header there reaches visitors too.
  for (const p of strays) {
    if (byPath.has(p)) continue;
    const got = await fetchOne(p);
    if (got.error) { differences.push({ path: p, why: `no answer (${got.error})`, silent: true }); continue; }
    if (got.status !== 404) differences.push({ path: p, why: `not in the release, but answered ${got.status ?? 200}` });
    for (const h of got.headers ?? []) differences.push({ path: p, why: cap(`sends ${h}`) });
  }
  // Every worker and everything it imports, fetched as a worker (the key worker holds the words; no integrity covers it).
  const done = new Set();
  for (let queue = [...workers]; queue.length;) {
    const r = queue.shift();
    if (done.has(r)) continue;
    done.add(r);
    const f = byPath.get(r.split('?')[0]);
    if (!f) { differences.push({ path: r, why: 'loaded by a worker but not in the release' }); continue; }
    checked++;
    const got = await fetchOne(r, false, 'worker');
    if (got.error) { differences.push({ path: r, why: `no answer (${got.error})`, silent: true }); continue; }
    look(f, r, got, 'worker');
    if (got.text && got.sha === f.sha256) queue.push(...importRefs(got.text, r, site));
  }
  for (const r of [...refs].sort()) {
    const f = byPath.get(r.split('?')[0]);
    if (!f) { differences.push({ path: r, why: 'named by the release but not in it' }); continue; }
    checked++;
    const got = await fetchOne(r);
    if (got.error) { differences.push({ path: r, why: `no answer (${got.error})`, silent: true }); continue; }
    look(f, r, got);
  }
  return { differences, reached, checked };
}

// The oldest release the site may be on: "# min-release <version> <made>" in the signers file, raised when a release fixes
// a hole every older one has. A site on an older signed release is an alarm at once, not
// after an hour: it may have been put back on purpose.
export function minRelease(signers) {
  const m = /^#[ \t]*min-release[ \t]+([0-9a-z.-]+)[ \t]+(\S+)/m.exec(readFileSync(signers, 'utf8'));
  return m && !Number.isNaN(Date.parse(m[2])) ? { version: m[1], made: m[2] } : null;
}
// One look at the site. `result.level`: 'same' (the newest signed release), 'older' (an older signed release), 'below-min'
// (older than the minimum), 'differs' (no signed release), 'unreachable' (it couldn't be checked: files without an answer,
// and nothing wrong in the ones that did answer). Silence is never "the same", and never an alarm by itself.
export async function checkSite({ site, manifests, slice = 0, get = fetch, wait = pause, recheck = RECHECK, min = null, limit = LIMIT }) {
  if (!manifests.length) return { level: 'differs', differences: [{ path: '', why: 'no signed manifest to compare with' }], version: '' };
  const until = Date.now() + limit;
  let fetchOne = fetcher(site, get, until);
  const known = new Set(manifests.flatMap(m => m.csp?.['script-hashes'] ?? []));
  // /favicon.ico is asked for by every browser; the other name is new each run, so a server can't know it before.
  const name = randomBytes(6).toString('hex'), strays = ['/favicon.ico', [`/${name}`, `/ui/js/${name}.js`, `/${name}.html`][slice % 3]];
  const tryAll = async () => {
    let first = null;
    for (const [i, m] of manifests.entries()) {
      const r = await compare(m, fetchOne, slice, known, strays);
      if (!r.reached || (r.differences.length && r.differences.every(d => d.silent))) return { level: 'unreachable', differences: r.differences, version: '' };
      if (!r.differences.length) {
        if (min && Date.parse(m.made) < Date.parse(min.made)) return { level: 'below-min', version: m.version, newest: manifests[0].version, minimum: min.version, checked: r.checked, differences: [] };
        return { level: i === 0 ? 'same' : 'older', version: m.version, newest: manifests[0].version, checked: r.checked, differences: [] };
      }
      first ??= r; // what differs is said against the newest release
    }
    return { level: 'differs', version: '', newest: manifests[0].version, differences: first.differences, checked: first.checked };
  };
  // A look with files that gave no answer (and nothing wrong in the others): those files, and only those, are asked for
  // again, after each of the waits, as long as the run has time. Every file must still answer and be right for "the same"; one that differs then is a difference.
  const look = async () => {
    let r = await tryAll();
    const again = new Set();
    for (const n of PATIENCE) {
      if (r.level !== 'unreachable' || !recheck || Date.now() + n * recheck >= until) break;
      await wait(n * recheck);
      for (const path of fetchOne.retry()) again.add(path);
      r = await tryAll();
    }
    return again.size ? { ...r, again: [...again] } : r;
  };
  let result = await look();
  if (result.level === 'differs' && recheck) { // an upload in progress swaps the files one by one: look again once
    const first = result;
    await wait(recheck);
    fetchOne = fetcher(site, get, until);
    result = await look();
    if (result.level === 'unreachable') result = first; // silence doesn't take back a difference that was seen
  }
  return result;
}

// ---- telling the team ----
// What to say, given this run and the runs before (state). Says each change at once, repeats an alarm every hour.
export function decide(result, state = {}, now = Date.now()) {
  const next = { ...state, run: (state.run ?? 0) + 1 };
  // No answer at all: said only from the third run in a row; until then nothing changes.
  if (result.level === 'unreachable') { next.failures = (state.failures ?? 0) + 1; if (next.failures < 3) return { say: '', state: next, bad: false }; } else next.failures = 0;
  let level = result.level, text = '';
  if (level === 'older') {
    next.olderSince = state.olderSince ?? now;
    if (now - next.olderSince >= GRACE) level = 'older-long';
  } else delete next.olderSince;
  const bad = ['differs', 'older-long', 'unreachable', 'below-min'].includes(level);
  const changed = level !== state.level || (level === 'differs' && JSON.stringify(result.differences) !== JSON.stringify(state.differences ?? []));
  const remind = bad && now - (state.told ?? 0) >= REMIND;
  if (level === 'same') text = `Wallet check: wallet.nostra.sh is again exactly the signed release ${result.version}.`;
  if (level === 'older') text = `Wallet check: wallet.nostra.sh is the older signed release ${result.version}, not the newest (${result.newest}). Fine during an upload; an alarm follows in an hour if it stays.`;
  if (level === 'below-min') text = `WALLET ALARM: wallet.nostra.sh is on the signed release ${result.version}, older than the minimum ${result.minimum}: every release before it has a known security hole. Someone may have put an old version back.`;
  if (level === 'older-long') text = `WALLET ALARM: wallet.nostra.sh has been on the older release ${result.version} for over an hour, not the newest signed ${result.newest}. Someone may have put an old version back.`;
  if (level === 'unreachable') text = result.differences?.[0]?.path === '(manifests)' ? `Wallet check: couldn’t read the signed manifests three times in a row (${result.differences[0].why}).` : `Wallet check: wallet.nostra.sh couldn’t be checked three times in a row: ${result.differences?.length ?? 0} files gave no answer (first: ${result.differences?.[0]?.path || '/'}, ${result.differences?.[0]?.why || 'no answer'}).`;
  if (level === 'differs') {
    const list = result.differences.slice(0, 8).map(d => `• ${d.path || '(manifests)'}: ${d.why}`).join('\n');
    text = `WALLET ALARM: wallet.nostra.sh is NOT a signed release (newest signed: ${result.newest || 'none'}). Don’t open it, don’t type any words, until this is explained.\n${list}${result.differences.length > 8 ? `\n…and ${result.differences.length - 8} more` : ''}`;
  }
  if (level === 'same' && !state.level) text = `Wallet watch is on: wallet.nostra.sh is exactly the signed release ${result.version}.`; // the very first run says it works
  const say = changed || remind;
  Object.assign(next, { level, differences: result.differences ?? [] });
  if (say) next.told = now;
  return { say: say ? text : '', state: next, bad };
}
export async function tell(text, { alert = 'stdout', where = hostname(), env = process.env, get = fetch } = {}) {
  const body = text.length > MAX_MESSAGE ? `${text.slice(0, MAX_MESSAGE)}\n…(cut: the rest is in the checker's log)` : text;
  const message = `${body}\n(checked from ${where}, ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC)`;
  if (alert !== 'telegram') { console.log(message); return; }
  const token = env.TG_BOT_TOKEN, chat = env.TG_CHAT_ID;
  if (!token || !chat) throw new Error('--alert telegram needs TG_BOT_TOKEN and TG_CHAT_ID in the environment');
  const r = await get(`https://api.telegram.org/bot${token}/sendMessage`, { signal: AbortSignal.timeout(TIMEOUT), method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chat_id: chat, text: message, disable_web_page_preview: true }) });
  if (!r.ok) throw new Error(`Telegram refused the message (${r.status})`);
}

// ---- the command ----
// What the runs before said. A damaged file counts as none: then an alarm that still lasts is said again, at once.
function readState(file) {
  if (!file || !existsSync(file)) return {};
  try {
    const state = JSON.parse(readFileSync(file, 'utf8'));
    if (state && typeof state === 'object' && !Array.isArray(state)) return state;
  } catch { /* said below */ }
  console.error(`${file} is damaged: starting without what the runs before said`);
  return {};
}
export async function runOnce(o, get = fetch) {
  const state = readState(o.state);
  // GitHub busy or down: this run can't check. Like a site that doesn't answer, said only from the third run in a row.
  let manifests = [], refused = state.refused ?? [], result;
  try { ({ manifests, refused } = await loadManifests(o.manifests, o.signers, get, { retry: o.recheck ?? RECHECK, wait: o.wait })); } catch (e) {
    if (!e.transient) throw e;
    result = { level: 'unreachable', version: '', differences: [{ path: '(manifests)', why: e.message.replace(/^couldn’t read the signed manifests \((.*)\)$/, '$1') }] };
  }
  result ??= await checkSite({ site: o.site, manifests, slice: state.run ?? 0, get, recheck: o.recheck, wait: o.wait, min: minRelease(o.signers) });
  if (refused.length && !manifests.length && result.level !== 'unreachable') result.differences.unshift({ path: '', why: `manifests not signed by the release key: ${refused.join(', ')}` });
  const { say, state: next, bad } = decide(result, state);
  // A manifest beside the signed ones that the release key didn't sign: someone else put it there. Said once.
  const odd = refused.length && JSON.stringify(refused) !== JSON.stringify(state.refused ?? []);
  // What was said is kept only once it reached the team: a failed send is tried again next run, never lost.
  const save = s => { if (o.state) writeFileSync(o.state, JSON.stringify(s, null, 2)); };
  const how = { alert: o.alert, where: o.where, get };
  try { if (say) await tell(say, how); } catch (e) { save({ ...state, run: next.run, failures: next.failures }); throw e; }
  try { if (odd) await tell(`WALLET ALARM: these release manifests are NOT signed by the release key and were ignored: ${refused.join(', ')}. Who put them there?`, how); } catch (e) { save({ ...next, refused: state.refused ?? [] }); throw e; }
  save({ ...next, refused });
  console.log(`${new Date().toISOString()} ${result.level === 'unreachable' ? `couldn’t check (${result.differences?.[0]?.path || ''} ${result.differences?.[0]?.why || ''})` : result.level}${result.version ? ` ${result.version}` : ''}${result.checked ? `, ${result.checked} files` : ''}${result.again?.length ? `, asked again (no answer the first time): ${result.again.slice(0, 5).join(' ')}${result.again.length > 5 ? ` and ${result.again.length - 5} more` : ''}` : ''}${refused.length ? `, refused: ${refused.join(' ')}` : ''}`);
  return result.level === 'unreachable' ? 2 : bad || result.level === 'older' ? 1 : 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  // Exit code 1 means "a difference", so a mistake in the command must end with 2.
  const usage = why => { console.error(`${why}Usage: node check.mjs --manifests <folder or URL> --signers <allowed_signers> [--state file] [--alert telegram] [--every 300]`); process.exit(2); };
  const read = () => { try { return parseArgs(OPTIONS).values; } catch (e) { return usage(`${e.message}\n`); } };
  const OPTIONS = { options: { manifests: { type: 'string' }, signers: { type: 'string' }, site: { type: 'string', default: 'https://wallet.nostra.sh/' }, state: { type: 'string' }, alert: { type: 'string', default: 'stdout' }, where: { type: 'string', default: hostname() }, every: { type: 'string' } } }, o = read();
  if (!o.manifests || !o.signers) usage('');
  if (!['stdout', 'telegram'].includes(o.alert)) usage(`--alert ${o.alert}: stdout or telegram\n`);
  if (o.every !== undefined && !(/^\d+$/.test(o.every) && Number(o.every) >= 1 && Number(o.every) <= 86_400)) usage(`--every ${o.every}: give whole seconds, at most 86400\n`);
  const once = () => runOnce(o).catch(async e => { console.error(`couldn’t check: ${e.message}`); await tell(`Wallet check couldn’t run: ${e.message}`, o).catch(() => {}); return 2; });
  if (!o.every) process.exit(await once());
  for (;;) { await once(); await new Promise(r => setTimeout(r, Math.max(60, Number(o.every)) * 1000)); }
}
