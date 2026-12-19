# Tailgate

A private, friends-only group chat that runs on a Raspberry Pi and is reachable only over Tailscale. Everything posted burns out after 24 hours. As a message ages it slowly loses its color ("cooling embers"), and then it's deleted for real.

**What it does:**
- Live group chat with iMessage-style bubbles. Yours are blue.
- Emoji reactions: long-press a message, or hover on desktop.
- Replies: swipe right, or use the reply button. If the original has burned out, the quote says "original message expired".
- "Sam is typing…" indicators.
- Seen-by avatars under the latest message.
- House rules that everyone agrees to on their first visit.
- An admin page for deleting messages and managing the guest list.

- **Stack:** Python, Flask and Flask-SocketIO (threading mode with simple-websocket), SQLite, systemd. No Docker, no build step.
- **Auth:** your Tailscale identity. There are no passwords. `tailscale serve` adds a `Tailscale-User-Login` header, and the app checks it against an allowlist.
- **Footprint:** one Python process, usually about 40–60 MB RAM. systemd caps it at 250 MB.

## How access works

```
iPhone ──tailnet──▶ tailscale serve (:10443, HTTPS) ──▶ 127.0.0.1:8710 (Tailgate)
                       adds Tailscale-User-Login / -Name
```

- Tailgate **always binds to 127.0.0.1**, and you can't change that in config. The only way in is through `tailscale serve`, so nobody on your LAN can connect directly and forge the identity headers.
- The login header is checked on every page load and on every Socket.IO connection. It's checked again on every chat event, so when you remove someone they're cut off immediately.
- If someone isn't on the allowlist, they see a "not on the guest list" page that shows their exact login, so you can add them.
- If the identity header doesn't arrive at all, Tailgate shows a page listing the header **names** it did receive (never values). Use it to debug shared-node users. Note that Tailscale sends no user identity for traffic from *tagged* devices.

## Setup on the Pi

Every command below is one line. Run them over SSH, in order.

**1. Install prerequisites.** Raspberry Pi OS Bookworm or newer ships Python 3.11+, which this needs.

```bash
sudo apt update && sudo apt install -y git python3-venv
```

**2. Get the code.** The repo is private, so use your usual GitHub auth (for example `gh auth login`, or a deploy key).

```bash
cd ~ && git clone https://github.com/quinndevelopsstuff-hash/tailgate.git && cd tailgate
```

**3. Create a virtualenv and install the three dependencies.**

```bash
python3 -m venv .venv
```

```bash
.venv/bin/pip install -r requirements.txt
```

**4. Create your config and guest list from the examples.** Both files are gitignored.

```bash
cp config.example.toml config.toml
```

```bash
cp allowlist.example.txt allowlist.txt
```

```bash
cp rules.example.md rules.md
```

```bash
mkdir -p data && chmod 700 data
```

**5. Install and start the systemd service.** This fills in your username and the folder path.

```bash
sed -e "s|__USER__|$USER|g" -e "s|__DIR__|$PWD|g" tailgate.service | sudo tee /etc/systemd/system/tailgate.service > /dev/null
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now tailgate
```

```bash
curl -s http://127.0.0.1:8710/healthz
```

That last command should print `ok`.

**6. Expose it on your tailnet.**

```bash
sudo tailscale serve --bg --https=10443 http://127.0.0.1:8710
```

```bash
tailscale serve status
```

The status output shows the URL, which looks like `https://fivepi.<your-tailnet>.ts.net:10443`.

**7. Tell Tailgate who you are.** Open that URL on your phone. You'll get the "not on the guest list" page, and it shows your exact Tailscale login. Then edit the config:

```bash
nano config.toml
```

Set these two values:

- `public_origin` to the URL from step 6 (no trailing slash).
- `admin_login` to the login the page showed you.

Then restart:

```bash
sudo systemctl restart tailgate
```

Reload on your phone and you're in. To get the home screen icon, tap Share, then **Add to Home Screen**.

### Inviting friends

1. Share the `fivepi` node with them from the Tailscale admin console. Your ACL already limits them to port 10443.
2. Have them open the URL. The "not invited" page shows their login.
3. Add the login either on the **Admin** page (tap the person icon, then Admin) or with `nano allowlist.txt`. The file is re-read automatically, so you don't need to restart.

If a friend gets the **"No Tailscale identity"** page instead, `tailscale serve` isn't passing their identity through. Send yourself the list of header names it shows. That tells you exactly what arrived.

### House rules

Everyone sees a full-screen "Welcome to Tailgate" card with the rules on their first visit. They have to tap **I agree** before they can post or react. Anyone can re-read the rules later: tap the person icon, then **House rules**.

- To change the wording, edit `rules.md`:

  ```bash
  nano rules.md
  ```

  Changes show up on the next page load, with no restart. It's tiny Markdown: `#` headings, `1.` numbered lists, `-` bullets and paragraphs. The text is always shown as plain text.
- To make everyone agree again (for example, after a real change to the rules), bump `version` under `[rules]` in `config.toml`, then restart:

  ```bash
  nano config.toml
  ```

  ```bash
  sudo systemctl restart tailgate
  ```

### Upgrading from Phase 1

The database upgrades itself on startup. Your existing messages are kept, and new tables and columns are added. Pull, copy the rules file, and restart:

```bash
cd ~/tailgate && git pull && cp -n rules.example.md rules.md && sudo systemctl restart tailgate
```

Everyone, including you, will see the house rules once.

### Everyday commands

```bash
journalctl -u tailgate -f
```

```bash
sudo systemctl restart tailgate
```

```bash
cd ~/tailgate && git pull && .venv/bin/pip install -r requirements.txt && sudo systemctl restart tailgate
```

## Configuration

`config.toml` (see `config.example.toml` for comments):

| Key | Default | Meaning |
|---|---|---|
| `server.port` | `8710` | Local port that `tailscale serve` proxies to |
| `server.public_origin` | – | Your `https://…ts.net:10443` URL. Socket.IO rejects other origins, and the CSP is built from it |
| `server.log_requests` | `false` | Log HTTP requests (message text is never logged) |
| `access.admin_login` | – | Your login. Always allowed, and the only one who can open `/admin` |
| `access.allowlist_file` | `allowlist.txt` | One login per line, `#` for comments |
| `chat.message_lifetime_minutes` | `1440` | 24h. Set to `2` to test expiry |
| `chat.sweep_interval_seconds` | `120` | How often expired messages are deleted (runs faster automatically for short lifetimes) |
| `chat.vacuum_interval_minutes` | `60` | How often to VACUUM, if anything was deleted |
| `chat.max_message_length` | `2000` | Characters |
| `chat.rate_limit_count` / `rate_limit_window_seconds` | `10` / `10` | Per-user message rate limit |
| `chat.history_limit` | `300` | Messages loaded when the page opens |
| `rules.version` | `1` | Bump to make everyone agree to the rules again |
| `rules.file` | `rules.md` | The rules text. Falls back to `rules.example.md` if missing |

Environment variables:

- `TAILGATE_DATA_DIR`: where the database lives. The default is `./data`, which is gitignored.
- `TAILGATE_CONFIG`: path to `config.toml`.

## Test plan

Do all of this after setup.

**A. From your phone**

1. Open `https://fivepi.<tailnet>.ts.net:10443`. The first time, you get the **Welcome to Tailgate** rules card. Tap **I agree**, then reload: it shouldn't come back. After that you see the orange Tailgate wordmark, the flame with `1`, and the Chat / Stories / Files tabs.
2. Send a message. It should appear in a blue bubble labeled `23h left`.
3. Tap the flame to see who's online. Tap **Stories** and **Files**: both should say "coming soon".
4. Tap the person icon, set a nickname, and save. Your name changes on other people's screens.
5. Send 11 messages very fast. You should get "Easy there, slow down a sec."
6. Add the app to your home screen and open it from there. The message bar should sit above the home indicator.
7. Open it on a second device (a laptop on your tailnet works). Messages should appear live on both.

**B. Simulate a non-allowlisted user**

On the Pi, forge a request directly to localhost. This only works from the Pi itself, because the app only listens on 127.0.0.1.

```bash
curl -s -H "Tailscale-User-Login: stranger@example.com" http://127.0.0.1:8710/ | grep -A1 gate-login
```

You should see `stranger@example.com` in the "not on the guest list" HTML.

```bash
curl -s http://127.0.0.1:8710/ | grep -A4 "names only"
```

That shows the "No Tailscale identity" page and the list of header names.

To see the same pages on your phone, temporarily lock yourself out:

1. In `config.toml`, set `admin_login = "nobody@example.com"`. Also make sure your login isn't in `allowlist.txt`.
2. Run `sudo systemctl restart tailgate` and reload on your phone. You'll see the not-invited page with your login.
3. Put `admin_login` back and restart again.

**C. Confirm 24h expiry, using 2 minutes**

1. Edit `config.toml` and set `message_lifetime_minutes = 2`.
2. Restart:

   ```bash
   sudo systemctl restart tailgate
   ```

3. Reload the phone and send a message. It shows `ember, 2m` and visibly fades over the next two minutes.
4. About 2 minutes later it disappears on every open device, without a reload. The log shows `Expired 1 message(s)`:

   ```bash
   journalctl -u tailgate -n 20
   ```

5. Confirm it's really gone from the database:

   ```bash
   .venv/bin/python -c "import sqlite3; print(sqlite3.connect('data/tailgate.db').execute('select count(*) from messages').fetchone()[0])"
   ```

6. Set `message_lifetime_minutes = 1440` again and restart. Messages keep the expiry they were created with, so test messages still expire after 2 minutes.

**D. Admin**

Open `/admin`. Delete a message: it vanishes from everyone's chat at once, along with its reactions. Remove a friend: they're disconnected immediately, and on reload they see the not-invited page.

**E. Reactions, replies, typing, seen**

Use two devices, for example your phone plus a laptop, or a friend.

1. Long-press a message on the phone (or hover it on the laptop and click the smiley). Pick 🔥. A `🔥 1` chip appears under the bubble on both screens, outlined in blue on yours. Tap the chip to remove your reaction.
2. Swipe a message to the right on the phone (or click the reply arrow on the laptop). A "Replying to …" bar appears. Send, and the reply shows a small quote of the original. Tap the quote to jump to the original.
3. Start typing on one device. Within about a second the other shows "Name is typing…", and it clears about 3 seconds after you stop.
4. With both devices scrolled to the bottom, send from one. The other device's initials appear as a tiny avatar under that message on the sender's screen.
5. Run the 2-minute expiry test (C) with a reply and a reaction in place. When the original burns out, the reply's quote changes to "original message expired". When everything has expired, the reactions and seen data are gone too:

   ```bash
   .venv/bin/python -c "import sqlite3; c=sqlite3.connect('data/tailgate.db'); print([c.execute(f'select count(*) from {t}').fetchone()[0] for t in ('messages','reactions','seen')])"
   ```

**F. House rules**

1. Tap the person icon, then **House rules**. You get the same card, with **Close** instead of **I agree**.
2. Edit a line in `rules.md` and reload. The new text shows up, and you aren't asked to agree again.
3. Set `version = 2` under `[rules]` in `config.toml` and run `sudo systemctl restart tailgate`. Everyone gets the welcome card again on their next load.

## Security notes

- User text is only ever rendered with `textContent`, never `innerHTML`.
- There's a strict CSP: `default-src 'none'`, plus scripts, styles and Socket.IO from the same origin only. There are no inline scripts and no CDNs. The Socket.IO client is vendored in `tailgate/static/vendor/`.
- Socket.IO `cors_allowed_origins` is restricted to `public_origin`. Every state change goes over Socket.IO, so a malicious website can't make a friend's browser act for them. There are no POST forms to forge.
- Rate limiting, a message length cap, and stripping of control and bidi-override characters all happen server side.
- All SQL is parameterized.
- Reactions and seen receipts are tied to their message with `ON DELETE CASCADE`, so expiry and admin deletes remove them too. A reply's quote is built when it's displayed, by looking up the original. The original's text is never copied into the reply.
- Typing pings are throttled on both sides: the client sends at most one every 2s, and the server drops anything faster than 1 per second. Reactions are rate-limited (30 per 10s) and only the fixed emoji set is accepted.
- Deletes are real `DELETE`s. SQLite runs with `secure_delete=ON` (freed pages are zeroed), the WAL is checkpointed and truncated after each delete, and `VACUUM` runs periodically and at startup.
- The systemd unit runs as your user with a read-only filesystem. The only writable paths are `data/` and `allowlist.txt`. Files are created with `UMask=0077`.
- The server is Werkzeug's threaded server. That's fine for a handful of friends on localhost behind `tailscale serve`, and it keeps dependencies at three. You'll see a "development server" notice in the log.

## Project layout

```
tailgate/
  __main__.py      entry point (python -m tailgate)
  app.py           routes, identity gate, Socket.IO events, expiry sweeper
  config.py        config.toml + env vars (stdlib tomllib)
  allowlist.py     allowlist file, hot-reloaded, comment-preserving edits
  rules.py         house rules: tiny, safe Markdown → plain-text blocks
  identity.py      Tailscale header parsing (incl. RFC 2047 names)
  db.py            SQLite schema + queries
  templates/       index (chat + rules card), admin, gate (not invited / no identity)
  static/          css, js (app.js, admin.js), PWA manifest, icons (icon.svg is the source), vendored socket.io
rules.example.md   default house rules (copy to rules.md)
tailgate.service   systemd unit template
```

## Later phases

The data model already leaves room for these:

- **Files and images (1 GB).** Add an `attachments` table (`message_id → messages ON DELETE CASCADE`, `storage_name`, `mime`, `size_bytes`, `expires_at`) and `kind = 'file'` messages. Uploads get their own streaming HTTP route with its own size limit. The sweeper also unlinks expired files from `data/files/`.
- **24h stories.** Add a `stories` table with its own `expires_at`, reusing `attachments` (`story_id`). The sweeper loops over every table that has `expires_at`.

## Icons

`tailgate/static/icons/icon.svg` (an orange flame on charcoal) is the source for the app icon. The PNGs (`apple-touch-icon.png` at 180px, `icon-192.png`, `icon-512.png`) were rendered from it with a headless browser. If you change the SVG, re-export those three sizes with any SVG tool (Inkscape, a browser, etc.).
