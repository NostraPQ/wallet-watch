// The wallet's independent watch. Fetches wallet.nostra.sh like a visitor and compares every file with the newest release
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
import { createHash } from 'node:crypto';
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
const RECHECK = 20_000;            // a difference is fetched again once, after 20 s: an upload swaps files one by one
const AGENT = 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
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
// Every signed manifest found, newest first. Unsigned or wrongly signed ones are listed in `refused`, never used.
export async function loadManifests(source, signers, get = fetch) {
  const names = [], read = {};
  if (/^https:\/\//.test(source)) {
    const base = source.replace(/\/+$/, '');
    const index = await (await get(`${base}/index.txt`, { cache: 'no-store' })).text();
    for (const name of index.split('\n').map(s => s.trim()).filter(s => /^wallet-[0-9a-z.-]+\.json$/.test(s))) {
      names.push(name);
      read[name] = async () => [await (await get(`${base}/${name}`, { cache: 'no-store' })).text(), await (await get(`${base}/${name}.sig`, { cache: 'no-store' })).text()];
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
    catch (e) { if (/ssh-keygen/.test(e.message)) throw e; refused.push(name); }
  }
  good.sort((a, b) => (a.made < b.made ? 1 : a.made > b.made ? -1 : 0));
  return { manifests: good, refused };
}

// ---- the site ----
// What the security policy (CSP) of the page must say: scripts only from the wallet itself or by the hashes of the
// page's own inline scripts, connections only to the hosts in the manifest, never framed.
export function cspProblems(header, m) {
  if (!header) return ['the page has no security policy (CSP)'];
  const out = [], dirs = Object.fromEntries(header.split(';').map(s => s.trim().split(/\s+/)).filter(p => p[0]).map(([k, ...v]) => [k.toLowerCase(), v]));
  const scripts = dirs['script-src'] ?? dirs['default-src'] ?? [];
  const odd = scripts.filter(s => s !== "'self'" && !/^'sha(256|384|512)-[A-Za-z0-9+/=]+'$/.test(s));
  if (odd.length) out.push(`script-src allows ${odd.join(' ')}`);
  for (const h of m.csp?.['script-hashes'] ?? []) if (!scripts.includes(`'${h}'`)) out.push(`script-src doesn’t allow this release’s page (${h.slice(0, 16)}…)`);
  const allowed = new Set(m.csp?.['connect-src'] ?? ["'self'"]), connects = dirs['connect-src'] ?? dirs['default-src'] ?? [];
  const extra = connects.filter(s => !allowed.has(s));
  if (extra.length) out.push(`connect-src allows ${extra.join(' ')}`);
  const frames = dirs['frame-ancestors'] ?? [];
  if (!(frames.length === 1 && frames[0] === "'none'")) out.push(`frame-ancestors is ${frames.join(' ') || 'missing'}`);
  return out;
}
// Fetches a path like a visitor would, and remembers the answer for this run.
function fetcher(site, get) {
  const seen = new Map();
  const one = async (p, again = false) => {
    if (seen.has(p) && !again) return seen.get(p);
    let got;
    try {
      const r = await get(new URL(p, site).href, { redirect: 'manual', cache: 'no-store', headers: { 'user-agent': AGENT, accept: '*/*' }, signal: AbortSignal.timeout(30_000) });
      got = r.status === 200 ? { sha: sha256(Buffer.from(await r.arrayBuffer())), csp: r.headers.get('content-security-policy') } : { status: r.status };
    } catch (e) { got = { error: e.message }; }
    seen.set(p, got);
    return got;
  };
  return one;
}
// Compares the site with one manifest: every file marked `every`, and this run's twelfth of the others.
async function compare(m, fetchOne, slice) {
  const rest = m.files.filter(f => !f.every);
  const want = [...m.files.filter(f => f.every), ...rest.filter((_, i) => i % SLICES === slice % SLICES)];
  const differences = [];
  let reached = 0;
  for (const f of want) {
    const got = await fetchOne(f.path);
    if (got.error) { differences.push({ path: f.path, why: `no answer (${got.error})` }); continue; }
    reached++;
    if (got.status) differences.push({ path: f.path, why: `answered ${got.status}` });
    else if (got.sha !== f.sha256) differences.push({ path: f.path, why: `different bytes (sha256 ${got.sha.slice(0, 12)}…, signed ${f.sha256.slice(0, 12)}…)` });
    if (f.path === '/' && !got.status && !got.error) for (const p of cspProblems(got.csp, m)) differences.push({ path: '/', why: p });
  }
  return { differences, reached, checked: want.length };
}

// One look at the site. `result.level`: 'same' (the newest signed release), 'older' (an older signed release), 'differs'
// (no signed release), 'unreachable' (no file answered).
export async function checkSite({ site, manifests, slice = 0, get = fetch, wait = ms => new Promise(r => setTimeout(r, ms)), recheck = RECHECK }) {
  if (!manifests.length) return { level: 'differs', differences: [{ path: '', why: 'no signed manifest to compare with' }], version: '' };
  let fetchOne = fetcher(site, get);
  const tryAll = async () => {
    let first = null;
    for (const [i, m] of manifests.entries()) {
      const r = await compare(m, fetchOne, slice);
      if (!r.reached) return { level: 'unreachable', differences: r.differences, version: '' };
      if (!r.differences.length) return { level: i === 0 ? 'same' : 'older', version: m.version, newest: manifests[0].version, checked: r.checked, differences: [] };
      first ??= r; // what differs is said against the newest release
    }
    return { level: 'differs', version: '', newest: manifests[0].version, differences: first.differences, checked: first.checked };
  };
  let result = await tryAll();
  if (result.level === 'differs' && recheck) { // an upload in progress swaps the files one by one: look again once
    await wait(recheck);
    fetchOne = fetcher(site, get);
    result = await tryAll();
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
  const bad = ['differs', 'older-long', 'unreachable'].includes(level);
  const changed = level !== state.level || (level === 'differs' && JSON.stringify(result.differences) !== JSON.stringify(state.differences ?? []));
  const remind = bad && now - (state.told ?? 0) >= REMIND;
  if (level === 'same') text = `Wallet check: wallet.nostra.sh is again exactly the signed release ${result.version}.`;
  if (level === 'older') text = `Wallet check: wallet.nostra.sh is the older signed release ${result.version}, not the newest (${result.newest}). Fine during an upload; an alarm follows in an hour if it stays.`;
  if (level === 'older-long') text = `WALLET ALARM: wallet.nostra.sh has been on the older release ${result.version} for over an hour, not the newest signed ${result.newest}. Someone may have put an old version back.`;
  if (level === 'unreachable') text = 'Wallet check: wallet.nostra.sh didn’t answer three times in a row.';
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
  const message = `${text}\n(checked from ${where}, ${new Date().toISOString().slice(0, 16).replace('T', ' ')} UTC)`;
  if (alert !== 'telegram') { console.log(message); return; }
  const token = env.TG_BOT_TOKEN, chat = env.TG_CHAT_ID;
  if (!token || !chat) throw new Error('--alert telegram needs TG_BOT_TOKEN and TG_CHAT_ID in the environment');
  const r = await get(`https://api.telegram.org/bot${token}/sendMessage`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ chat_id: chat, text: message, disable_web_page_preview: true }) });
  if (!r.ok) throw new Error(`Telegram refused the message (${r.status})`);
}

// ---- the command ----
export async function runOnce(o, get = fetch) {
  const state = o.state && existsSync(o.state) ? JSON.parse(readFileSync(o.state, 'utf8')) : {};
  const { manifests, refused } = await loadManifests(o.manifests, o.signers, get);
  const result = await checkSite({ site: o.site, manifests, slice: state.run ?? 0, get, recheck: o.recheck });
  if (refused.length && !manifests.length) result.differences.unshift({ path: '', why: `manifests not signed by the release key: ${refused.join(', ')}` });
  const { say, state: next, bad } = decide(result, state);
  // A manifest beside the signed ones that the release key didn't sign: someone else put it there. Said once.
  const odd = refused.length && JSON.stringify(refused) !== JSON.stringify(state.refused ?? []);
  next.refused = refused;
  if (o.state) writeFileSync(o.state, JSON.stringify(next, null, 2));
  if (say) await tell(say, { alert: o.alert, where: o.where, get });
  if (odd) await tell(`WALLET ALARM: these release manifests are NOT signed by the release key and were ignored: ${refused.join(', ')}. Who put them there?`, { alert: o.alert, where: o.where, get });
  console.log(`${new Date().toISOString()} ${result.level}${result.version ? ` ${result.version}` : ''}${result.checked ? `, ${result.checked} files` : ''}${refused.length ? `, refused: ${refused.join(' ')}` : ''}`);
  return result.level === 'unreachable' ? 2 : bad || result.level === 'older' ? 1 : 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const { values: o } = parseArgs({ options: { manifests: { type: 'string' }, signers: { type: 'string' }, site: { type: 'string', default: 'https://wallet.nostra.sh/' }, state: { type: 'string' }, alert: { type: 'string', default: 'stdout' }, where: { type: 'string', default: hostname() }, every: { type: 'string' } } });
  if (!o.manifests || !o.signers) { console.error('Usage: node check.mjs --manifests <folder or URL> --signers <allowed_signers> [--state file] [--alert telegram] [--every 300]'); process.exit(2); }
  const once = () => runOnce(o).catch(async e => { console.error(`couldn’t check: ${e.message}`); await tell(`Wallet check couldn’t run: ${e.message}`, o).catch(() => {}); return 2; });
  if (!o.every) process.exit(await once());
  for (;;) { await once(); await new Promise(r => setTimeout(r, Math.max(60, Number(o.every)) * 1000)); }
}
