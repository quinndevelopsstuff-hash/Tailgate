# Orbit Bot

A real end-to-end encrypted test user for Orbit. It runs on another of the admin's devices (built for a Raspberry Pi Zero 2 W, "zeropi", signed in to Tailscale as the admin) and joins Orbit as its own user, **Orbit Bot**, with its own device keys and a week of daily keys. It speaks exactly what the app speaks (envelope v3, signed daily keys, 1 MiB attachment chunks): `orbit_bot/crypto.py` is a line-by-line port of `tailgate/static/js/e2ee.js`, and the tests run the real `e2ee.js` under Node against it in both directions.

It answers each message it gets with a short report, encrypted like any other message:

```
✓ decrypted · signature OK · from device a1b2c3 · encrypted to 4 devices · daily key 9f8e… · 1.2 KB envelope / 18 B text · arrived 0.4 s after sending
```

- **from device**: the first 3 bytes of the sending device's id; **encrypted to**: how many devices the envelope was addressed to; **daily key**: the start of the id of the bot's daily key it was wrapped to; **arrived**: the bot's view of the server's clock minus the time the sender's phone put in the message.
- If something fails it says so instead: `✗ couldn't decrypt: bad_signature (the signature doesn't match the sender's device)`, `prekey_deleted`, `duplicate`, `wrong_conversation` and so on.
- **Photos, videos and files**: it downloads the ciphertext and decrypts it chunk by chunk (every chunk must verify, the last one marked final) into a temp file in a 0700 folder, never whole in memory; anything bigger than 300 MB isn't downloaded (it says so). It reports the real type by its first bytes, the size, the dimensions or length, and the start of the SHA-256, then checks for leftover metadata, and deletes the temp file at once:
  - JPEG: APP1 (Exif, XMP), APP13 (Photoshop/IPTC), COM comments
  - PNG: tEXt, iTXt, zTXt, eXIf
  - MP4 / MOV: udta and meta boxes anywhere, ©xyz and loci, `com.apple.quicktime.location.ISO6709` and other location, make, model and software keys
  - result: `✓ no location or device metadata found` or `⚠ found: <what> at <where>`
  - View-once photos aren't opened (that would use up the view).
- If someone's security code changed since it last saw them, the report says so. The safety codes themselves go only to the bot's log (`journalctl -u orbit-bot`), never into a chat.

Commands (in any chat it answers in):

| | |
|---|---|
| `!help` | what it does |
| `!ping` | round trip to the server, clock offset, uptime |
| `!keys` | its devices, its daily key windows and the current one, the last sweep |
| `!echo <text>` | sends the text back, encrypted |
| `!quiet` / `!loud` | stop / start reports in this chat (commands still work) |

**Who it answers.** DMs only from the admin, unless `allow_dms_from = "everyone"` in its config. Group invites only from the admin (the server also refuses anyone else's invite). Everything else is ignored silently. In a group the admin added it to, it reports on every message.

**What it never does.** It never logs message text, keys or its token (only metadata like "Decrypted a dm text from Quinn (968 B envelope)"). It never writes decrypted message text to disk. Its private keys are PKCS#8 files, mode 0600, in its state dir (0700), and a new daily key is read back and checked before its public half is uploaded. It never silently replaces its device: if its saved keys are broken or its device was removed, it stops and says so in the log. It deletes each daily key's private half 26 hours after its window ends (the window end plus the server's message lifetime plus 2 hours, using the lifetime the server sends), going by the server's clock. The server lets it do only what's listed in the main README ("Orbit Bot").

## Setup on zeropi

You need: Raspberry Pi OS (64-bit, Bookworm or later: Python 3.11+) on the Pi Zero 2 W, Tailscale installed and logged in **as the admin** (`tailscale up`, with your own account, not a tag: tagged devices don't get the `Tailscale-User-Login` header), and node only if you want to run the tests there.

1. Install Python's venv and git:

```bash
sudo apt update && sudo apt install -y python3-venv git
```

2. Get the code (the same repository as Orbit) and copy the bot to `/opt/orbit-bot`:

```bash
cd ~ && git clone https://github.com/quinndevelopsstuff-hash/tailgate.git
```

```bash
sudo cp -r ~/tailgate/tools/orbit-bot /opt/orbit-bot
```

3. A dedicated system user for it:

```bash
sudo useradd --system --home-dir /var/lib/orbit-bot --no-create-home --shell /usr/sbin/nologin orbit-bot
```

4. Its Python packages, in a venv (this takes a few minutes on a Zero):

```bash
sudo python3 -m venv /opt/orbit-bot/.venv && sudo /opt/orbit-bot/.venv/bin/pip install -r /opt/orbit-bot/requirements.txt
```

5. Make its token **on zeropi** (it never leaves this device; only its hash goes to the server):

```bash
sudo install -d -m 700 -o orbit-bot -g orbit-bot /etc/orbit-bot
```

```bash
sudo -u orbit-bot sh -c 'umask 077; python3 -c "import secrets;print(secrets.token_urlsafe(32))" > /etc/orbit-bot/token'
```

6. Print the token's SHA-256 (this is what the server gets):

```bash
sudo -u orbit-bot python3 -c "import hashlib;print(hashlib.sha256(open('/etc/orbit-bot/token').read().strip().encode()).hexdigest())"
```

7. **On fivepi**, add it to Orbit's `config.toml` (paste the 64 hex characters from step 6), then restart Orbit:

```bash
printf '\n[bot]\nname = "Orbit Bot"\ntoken_sha256 = "PASTE_THE_HASH_HERE"\n' >> ~/tailgate/config.toml
```

```bash
sudo systemctl restart tailgate && journalctl -u tailgate -n 20 --no-pager
```

The log should say "Orbit Bot is enabled".

8. Back on zeropi, the bot's config (set `server` to the URL from `tailscale serve status` on fivepi):

```bash
sudo install -m 600 -o orbit-bot -g orbit-bot /opt/orbit-bot/config.example.toml /etc/orbit-bot/config.toml
```

```bash
sudo nano /etc/orbit-bot/config.toml
```

9. Install and start the service:

```bash
sudo cp /opt/orbit-bot/deploy/orbit-bot.service /etc/systemd/system/orbit-bot.service && sudo systemctl daemon-reload && sudo systemctl enable --now orbit-bot
```

10. Watch it start (it agrees to the house rules, makes its device and daily keys, and says "Ready"):

```bash
journalctl -u orbit-bot -f
```

Then, in Orbit on your phone, DM **Orbit Bot** (it has a "bot" badge) and say hi. To test groups, create a group and invite it: it joins only if you (the admin) invite it.

The unit runs it as `orbit-bot` with `ProtectSystem=strict`, only `/var/lib/orbit-bot` writable, `NoNewPrivileges`, no capabilities, `MemoryMax=150M`, restarting on failure.

### Everyday commands

```bash
sudo systemctl restart orbit-bot
```

```bash
journalctl -u orbit-bot -n 50 --no-pager
```

Update (after `git pull` in `~/tailgate`):

```bash
sudo rsync -a --exclude .venv ~/tailgate/tools/orbit-bot/ /opt/orbit-bot/ && sudo /opt/orbit-bot/.venv/bin/pip install -r /opt/orbit-bot/requirements.txt && sudo systemctl restart orbit-bot
```

Start over as a brand-new device (for example after removing its device in Orbit). Its old messages can't be read any more:

```bash
sudo systemctl stop orbit-bot && sudo rm -rf /var/lib/orbit-bot/* && sudo systemctl start orbit-bot
```

New token (then put the new hash in fivepi's `config.toml` and restart Orbit, as in steps 6 and 7):

```bash
sudo -u orbit-bot sh -c 'umask 077; python3 -c "import secrets;print(secrets.token_urlsafe(32))" > /etc/orbit-bot/token' && sudo systemctl restart orbit-bot
```

### Turning it off

On zeropi:

```bash
sudo systemctl disable --now orbit-bot
```

On fivepi, delete the `[bot]` section from `~/tailgate/config.toml` (or empty `token_sha256`), then:

```bash
sudo systemctl restart tailgate
```

With the feature off, any request carrying an `X-Orbit-Bot` header gets a 403 and the bot disappears from everyone's lists.

## Config

`/etc/orbit-bot/config.toml` (see `config.example.toml`):

| Key | Default | Meaning |
|---|---|---|
| `server` | – | The `https://…ts.net:10443` URL friends open |
| `token_file` | – | The token file. Must be readable by its owner only (`chmod 600`), or the bot refuses to start |
| `state_dir` | – | Keys and small state (`/var/lib/orbit-bot`); made 0700 |
| `allow_dms_from` | `admin` | `admin` or `everyone` |
| `max_attachment_mb` | `300` | Biggest attachment it downloads and checks (at most 300) |

State dir contents: `device.json` (its public bundle), `device-x25519.pk8` and `device-ed25519.pk8` (private keys, PKCS#8, 0600), `prekeys/` (daily keys: public half as JSON, private half as PKCS#8, 0600), `keywatch.json` (each person's public key fingerprint, for "security code changed"), `chats.json` (which chats are quiet) and `tmp/` (attachments while they're checked; emptied at start).

## Tests

From the repository root (on fivepi or any machine with the server's venv and node):

```bash
.venv/bin/python -m unittest tests.test_orbit_bot tests.test_bot -v
```

`tests/test_orbit_bot.py` runs the real `e2ee.js` under Node (`tools/orbit-bot/tests/interop.js`): device bundles, daily keys, envelopes (DM, group, reactions), attachment chunks and safety codes made by e2ee.js are opened and checked by the Python code, and the Python ones by e2ee.js, each with tampered-byte cases (a flipped byte in each signed part, a wrong conversation or scope, a replay, a missing or swapped chunk, the final flag). It also checks the daily-key store (7 days ahead by server time, back-to-back windows, read back before upload, deleted on time with the server's lifetime) and the metadata checks. Without node, the interop tests are skipped with a message saying so. `tests/test_bot.py` checks the server side: who counts as the bot, the 403s, everything it can't do, who can invite it, the badge flag in payloads and that the token never reaches the logs.
