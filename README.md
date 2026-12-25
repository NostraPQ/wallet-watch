# wallet-watch

A second watch over **wallet.nostra.sh**, the post-quantum wallet that runs in your browser. Nostra's own team runs it, on
GitHub's computers.

About once an hour (GitHub decides when) a GitHub Action fetches the wallet like a visitor and compares every file with the
newest **release manifest**: the list of every file and its SHA-256, signed with Nostra's offline release key. If anything differs, the
Nostra team is told on Telegram by the same run. It runs here on GitHub, not on the wallet's server, so a taken-over server
can't switch it off.

- The manifests and their signatures: https://github.com/NostraPQ/nostra-wallet/tree/main/releases
- How to check the wallet yourself: https://github.com/NostraPQ/nostra-wallet/blob/main/VERIFY.md
- The release key it trusts: `allowed_signers` (fingerprint `SHA256:7tW0y2Qe8t+Oz/LzKRHGU/MNwFOZz1xHyi/wKHz81Wk`)
- Latest wallet release it expects: **19h** (24 Dec 2026). This line changes with every release.

**Release key rotated on 19 Dec 2026: new fingerprint `SHA256:7tW0y2Qe8t+Oz/LzKRHGU/MNwFOZz1xHyi/wKHz81Wk`.** The first
key (`SHA256:6A4dlPKdqmh1Tqs47yC4I50Ixh0QFLd0h8b3umPZorY`) can no longer be used and is retired. It counts only for the
four releases it signed (15b, 15c, 16a, 17a): `allowed_signers` marks it valid before 19 Dec 2026 only and names those
manifests by their SHA-256, and `check.mjs` checks just those at the time they were made. Anything new it signed is
refused.

## Run it yourself

Node.js 18 or newer and OpenSSH 8.2 or newer (already on macOS and Linux). No packages.

    node check.mjs --manifests https://raw.githubusercontent.com/NostraPQ/nostra-wallet/main/releases --signers allowed_signers

- `same 19h`: every file you were served is the signed release 19h (exit code 0).
- `older …`: an older signed release, still at or above the minimum; normal for a few minutes during an update (exit
  code 1).
- `below-min …`: a signed release older than the minimum in `allowed_signers` (19d): an alarm at once (exit code 1).
- `differs`: not a signed release. Don't type your words in the wallet, and tell us (exit code 1).
- Exit code 2: it couldn't check (no answer from the site or from GitHub, also not when asked again), or the command
  has a mistake in it.

Options: `--state <file>` remembers runs, `--every 300` runs every 5 minutes, `--alert telegram` sends alerts (needs
`TG_BOT_TOKEN` and `TG_CHAT_ID` in the environment).

## What it checks
- Every file that runs or shapes the page (HTML, JavaScript, CSS, the web manifest, the service worker) on every run;
  pictures and fonts in turns, a twelfth each run: all of them within about a day.
- Each file asked for the way a browser asks for it (`Sec-Fetch-Dest`, `Sec-Fetch-Mode`, `Origin`, `Referer`): the page
  as a navigation, the service worker with `Service-Worker: script`, page modules as scripts, and the key worker and
  every module it imports as a worker. A server can't hand this watch clean files and browsers changed ones by looking
  at those headers.
- The exact addresses the page loads with a version (`?v=…`): the import map, the preloads and the key worker, which no
  integrity value covers. A server can't answer differently there than at the plain address.
- The page's security policy (on `/` and `/index.html`), read the way a browser reads it: scripts only from the wallet
  itself or by the inline-script hashes of a signed release, workers only from the wallet, connections only to the hosts
  in the manifest, never inside another site's frame, no `<base>`, plugins or form posts. A directive given twice, a
  `script-src-elem`/`-attr` override or a missing `default-src` is a difference.
- No `Refresh`, `Service-Worker-Allowed` or `Clear-Site-Data` header on any file, and no `Link` header that preloads or
  registers anything: each could change what visitors get, or wipe their wallet files, with the same bytes. The page
  must keep HTTPS-only for a year (`Strict-Transport-Security`) and `X-Content-Type-Options: nosniff`.
- A minimum release (`# min-release` in `allowed_signers`, now 19d: every release before it has a known security hole).
  The site on an older signed release is an alarm at once, not after an hour.
- Only manifests signed with the release key count. One that isn't is ignored, and the team is told.
- A difference is fetched again after 20 seconds before it alerts: an update swaps files one by one.
- A path no release has (`/favicon.ico`, and a new random name each run) must be a plain 404: no page, no redirect, none
  of the headers above.
- A file that gives no answer is asked for once more after 20 seconds, in the same run. When GitHub doesn't give a
  manifest, it is asked again after 20, 40 and 60 seconds. Every file must
  still answer, and be right, for "the same"; the log names the ones asked twice.
- GitHub busy or down (429, 5xx, a timeout), or a wallet that doesn't answer this computer, is "couldn't check": never
  "the same", and never an alarm by itself. The team is told from the third such run in a row. A run stops asking after
  three files in a row without an answer, and after four minutes in any case.
- What it said counts as said only once Telegram took the message, so a failed send is tried again on the next run; every
  message is cut to fit Telegram's limit.

## What it can't see
- A server that tells this watch apart by its network address (GitHub's) or by its TLS handshake, and shows changed files
  to everyone else. Running the check yourself (above) helps: the more places check, the harder that is.
- The wallet's node, `explorer.nostra.sh/api` (and its `bridge-api`): balances, history and the newest block come from
  there. The wallet checks every payment's two signatures itself and doesn't take a payment number or height on the node's
  word alone, but this watch doesn't look at that host.
- A wrong DNS answer or a fake certificate for some people only.
- A bad file a browser kept from an earlier visit.

It tells the team that something differs, usually within an hour or two. It doesn't stop it. Anyone can check at any
moment with the command above.

MIT licence.
