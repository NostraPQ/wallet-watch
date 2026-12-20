# wallet-watch

An independent watch over **wallet.nostra.sh**, the post-quantum wallet that runs in your browser.

Every few minutes a GitHub Action fetches the wallet like a visitor and compares every file with the newest **release
manifest**: the list of every file and its SHA-256, signed with Nostra's offline release key. If anything differs, the
Nostra team is told at once on Telegram. It runs here on GitHub, not on the wallet's server, so a taken-over server
can't switch it off.

- The manifests and their signatures: https://github.com/NostraPQ/nostra-wallet/tree/main/releases
- How to check the wallet yourself: https://github.com/NostraPQ/nostra-wallet/blob/main/VERIFY.md
- The release key it trusts: `allowed_signers` (fingerprint `SHA256:7tW0y2Qe8t+Oz/LzKRHGU/MNwFOZz1xHyi/wKHz81Wk`)
- Latest wallet release it expects: **19d** (20 Dec 2026). This line changes with every release.

**Release key rotated on 19 Dec 2026: new fingerprint `SHA256:7tW0y2Qe8t+Oz/LzKRHGU/MNwFOZz1xHyi/wKHz81Wk`.** The first
key (`SHA256:6A4dlPKdqmh1Tqs47yC4I50Ixh0QFLd0h8b3umPZorY`) can no longer be used and is retired. It counts only for the
four releases it signed (15b, 15c, 16a, 17a): `allowed_signers` marks it valid before 19 Dec 2026 only and names those
manifests by their SHA-256, and `check.mjs` checks just those at the time they were made. Anything new it signed is
refused.

## Run it yourself

Node.js 18 or newer and OpenSSH 8.2 or newer (already on macOS and Linux). No packages.

    node check.mjs --manifests https://raw.githubusercontent.com/NostraPQ/nostra-wallet/main/releases --signers allowed_signers

- `same 19b`: every file you were served is the signed release 19b (exit code 0).
- `older 17a`: an older signed release; normal for a few minutes during an update (exit code 1).
- `differs`: not a signed release. Don't type your words in the wallet, and tell us (exit code 1).
- Exit code 2: it couldn't check (no answer from the site).

Options: `--state <file>` remembers runs, `--every 300` runs every 5 minutes, `--alert telegram` sends alerts (needs
`TG_BOT_TOKEN` and `TG_CHAT_ID` in the environment).

## What it checks
- Every file that runs or shapes the page (HTML, JavaScript, CSS, the web manifest, the service worker) on every run;
  pictures and fonts in turns, all of them within about an hour.
- The exact addresses the page loads with a version (`?v=…`): the import map, the preloads and the key worker, which no
  integrity value covers. A server can't answer differently there than at the plain address.
- The page's security policy (on `/` and `/index.html`), read the way a browser reads it: scripts only from the wallet
  itself or by the inline-script hashes of a signed release, workers only from the wallet, connections only to the hosts
  in the manifest, never inside another site's frame, no `<base>`, plugins or form posts. A directive given twice, a
  `script-src-elem`/`-attr` override or a missing `default-src` is a difference.
- No `Refresh` or `Service-Worker-Allowed` header on any file: either could change what visitors get with the same bytes.
- Only manifests signed with the release key count. One that isn't is ignored, and the team is told.
- A difference is fetched again after 20 seconds before it alerts: an update swaps files one by one.
- GitHub busy or down (429, 5xx, a timeout) is "couldn't check", said from the third run in a row, never an alarm.
- What it said counts as said only once Telegram took the message, so a failed send is tried again on the next run; every
  message is cut to fit Telegram's limit.

## What it can't see
- A server that shows the real files to this watch and changed ones to some visitors only. Running the check yourself
  (above) helps: the more places check, the harder that is.
- A wrong DNS answer or a fake certificate for some people only.
- A bad file a browser kept from an earlier visit.

It tells the team that something differs, within minutes. It doesn't stop it.

MIT licence.
