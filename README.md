# Orbit

A private, friends-only chat app (invite-only group chats and one-on-one DMs) that runs on a Raspberry Pi and is reachable only over Tailscale. Everything posted burns out after 24 hours. In its last hours a message slowly fades ("cooling embers"), and then it's deleted for real.

Internally the code, service and config are still named tailgate; that's intentional.

**What it does:**
- **Invite-only group chats:** anyone can start a group (a name and an optional emoji) and invite people from the guest list. Only members see a group; an invitee sees just the invite card until they accept. There's no everyone room. See "Groups and invites" below.
- iMessage-style bubbles, grouped by sender, with timestamps after long gaps. Yours are blue.
- An iOS "Liquid Glass" look on charcoal: one header row with the online pill (your friends' initials) on the left, the orange title centered and your account button on the right, plus a floating glass composer and tab bar that messages scroll under.
- **The "+" menu** in the composer (groups and DMs): **Camera**, **Attach file** (photos, videos or any file, shown inline or as a download card), **View once** (a photo each person can open one time), **Voice message** (up to 2 minutes), **Poll**, **Plan** (In / Maybe / Out), **Short fuse** (the next message burns out in 10 minutes, 1 hour or 6 hours), **Dice & coin** (rolled by the server) and **Doodle** (draw with your finger and send it). See "The + menu" below.
- Emoji reactions: long-press a message, or hover on desktop.
- Replies: swipe right, or use the reply button. If the original has burned out, the quote says "original message expired".
- Typing indicators: a gray bubble with three dots.
- "Seen by Sam" (or "Seen by 3") under your latest message.
- **DMs:** private one-on-one conversations with the same bubbles, reactions, replies and typing indicator, plus "Seen". Includes an unread badge, block, and report-to-admin. They burn out after 24 hours too.
- **End-to-end encryption:** each phone has its own keys. Messages, polls, plans, votes, reactions and attachments in DMs and groups, and stories and shared files, are encrypted on the sender's phone for every device of everyone who should see them (the sender's own included). The server stores only scrambled data. A safety code lets two people check nobody is in the middle. Dice are rolled by the server and say so. See "End-to-end encryption" below.
- House rules that everyone agrees to on their first visit.
- **Files:** share anything up to 1 GB (1.5 GB per person) with the people you pick, end-to-end encrypted, with an upload progress bar and a quota meter. Files burn out after 24 hours too.
- **Stories:** photos and videos of up to 15 seconds, shown as story rings with a full-screen viewer, end-to-end encrypted and seen only by the people you pick. Location and other metadata are stripped on your phone before anything is sent. The poster can see who viewed.
- **What's new:** tap your picture, then **What's new** for each version's changes in plain words (an orange dot means there's something you haven't seen).
- An admin page for deleting files and stories (it can't open them: they're encrypted), handling reported messages, and managing the guest list. The admin can't read DMs or groups; they only see a message someone reports.
- **Voice calls:** 1:1 audio calls in DMs (tap the phone button). Audio is relayed through a TURN server (coturn) on the Pi over Tailscale, never phone to phone, so nobody learns anyone's home IP. Each call leaves a line in the DM ("Missed call", "Declined" or "Voice call · 4:12") that burns out like a message. **Off by default:** the server switch `[calls] enabled` starts as `false`. See "Voice calls" below.
- **Notifications:** optional web push for DMs and group invites, messages in your groups (both on by default once enabled, and each group can be muted) and stories (off by default). Notifications never contain what was said, who said it, the group's name, file names or anything else: just "New DM", "New group invite", "New message in a group", "New story" or "Incoming call".
- **Home Screen app only:** everyone, the admin included, adds Orbit to their Home Screen and opens it from there. In a normal browser tab they get an "Install Orbit" page with steps for their phone or computer, and no chat loads. Only the `/admin` page works in a browser tab.

- **Stack:** Python, Flask and Flask-SocketIO (threading mode with simple-websocket), SQLite, systemd. No Docker, no build step.
- **Auth:** your Tailscale identity. There are no passwords. `tailscale serve` adds a `Tailscale-User-Login` header, and the app checks it against an allowlist.
- **Footprint:** one Python process (plus coturn if you turn on calls, a few MB), usually about 40–60 MB RAM. systemd caps it at 250 MB. Uploads stream straight to disk, so even a 1 GB file doesn't use more memory.

## How access works

```
iPhone ──tailnet──▶ tailscale serve (:10443, HTTPS) ──▶ 127.0.0.1:8710 (Orbit)
                       adds Tailscale-User-Login / -Name
```

- Orbit **always binds to 127.0.0.1**, and you can't change that in config. The only way in is through `tailscale serve`, so nobody on your LAN can connect directly and forge the identity headers.
- The login header is checked on every page load and on every Socket.IO connection. It's checked again on every chat event, and a watchdog re-checks everyone who's connected every 3 seconds. So when you remove someone, from the Admin page or by editing `allowlist.txt`, they're cut off immediately.
- If someone isn't on the allowlist, they see a "not on the guest list" page that shows their exact login, so you can add them.
- If the identity header doesn't arrive at all, Orbit shows a page listing the header **names** it did receive (never values). Use it to debug shared-node users. Note that Tailscale sends no user identity for traffic from *tagged* devices.

## Setup on the Pi

Every command below is one line. Run them over SSH, in order.

**1. Install prerequisites.** Raspberry Pi OS Bookworm or newer ships Python 3.11+, which this needs. Nothing else: photos and videos are cleaned up on the phones, so the Pi needs no image or video tools.

```bash
sudo apt update && sudo apt install -y git python3-venv
```

**2. Get the code.** The repo is public, so no GitHub login is needed.

```bash
cd ~ && git clone https://github.com/quinndevelopsstuff-hash/tailgate.git && cd tailgate
```

**3. Create a virtualenv and install the dependencies** (Flask, Flask-SocketIO, simple-websocket, and pywebpush for notifications).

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

**5. Make the upload folder on the HDD.** Files and stories can be big, so they go on the hard drive, **not the SD card**. Use a folder of their own. Don't put it inside the Jellyfin library or Nextcloud's data folder. First find where the HDD is mounted:

```bash
findmnt -o TARGET,SOURCE,FSTYPE,SIZE -t ext4,xfs,btrfs,exfat,ntfs,ntfs3,vfat
```

The examples below use `/mnt/hdd`. Replace it with your mount point everywhere, including in step 6.

```bash
sudo mkdir -p /mnt/hdd/tailgate-uploads && sudo chown $USER: /mnt/hdd/tailgate-uploads && chmod 700 /mnt/hdd/tailgate-uploads
```

An ext4 drive works best. On exFAT or NTFS, `chown` and `chmod` have no effect, so the drive's mount options decide who can write to it. Make sure your user can.

**6. Install and start the systemd service.** This fills in your username, the code folder and the upload folder. The service has a read-only filesystem except for `data/`, `allowlist.txt` and the upload folder (`ReadWritePaths`), and it waits for the HDD to be mounted before it starts (`RequiresMountsFor`).

```bash
sed -e "s|__USER__|$USER|g" -e "s|__DIR__|$PWD|g" -e "s|__UPLOAD_DIR__|/mnt/hdd/tailgate-uploads|g" tailgate.service | sudo tee /etc/systemd/system/tailgate.service > /dev/null
```

```bash
sudo systemctl daemon-reload && sudo systemctl enable --now tailgate
```

```bash
curl -s http://127.0.0.1:8710/healthz
```

That last command should print `ok`. If the log (`journalctl -u tailgate -n 20`) says uploads are disabled, the upload folder doesn't exist or isn't writable. Fix that and restart.

**7. Expose it on your tailnet.**

```bash
sudo tailscale serve --bg --https=10443 http://127.0.0.1:8710
```

```bash
tailscale serve status
```

The status output shows the URL, which looks like `https://fivepi.<your-tailnet>.ts.net:10443`.

**8. Tell Orbit who you are.** Open that URL on your phone. You'll get the "not on the guest list" page, and it shows your exact Tailscale login. Then edit the config:

```bash
nano config.toml
```

Set these two values:

- `public_origin` to the URL from step 7 (no trailing slash).
- `admin_login` to the login the page showed you.

Then restart:

```bash
sudo systemctl restart tailgate
```

Reload on your phone. In Safari you'll see the install page: add Orbit to your Home Screen like everyone else (see the next section). Only the admin page (`/admin`) works in a normal browser tab.

### Add Orbit to your Home Screen (everyone)

Orbit only runs as a Home Screen app. Opened in a normal browser tab, it shows an **Install Orbit** page instead of the chat. Send friends these steps along with the link.

**iPhone or iPad:**

1. Open the link in **Safari**. Other iPhone browsers (Chrome, Firefox, the Google app, in-app browsers) can't install it; the install page offers a **Copy link** button to paste into Safari.
2. Tap the **Share** button (the square with an arrow pointing up). On iPhone it's in the bottom toolbar; tap **⋯** first if you don't see it.
3. Scroll down and tap **Add to Home Screen**, then **Add**.
4. Close Safari and open **Orbit** from the Home Screen. Use that icon from now on.

**Android:** open the link in Chrome and tap **Install Orbit** on the install page. If there's no button, open Chrome's **⋮** menu, tap **Install app** (or **Add to Home screen**), then open Orbit from the Home Screen.

**Computer:** open the link in Chrome or Edge and click the install icon at the right end of the address bar (or the browser menu, then **Install Orbit**). It opens in its own window.

If a gap ever shows up at the top or bottom of the app on an iPhone, tap the orange **Orbit** title 5 times. A debug panel shows standalone mode, `innerHeight`, `visualViewport.height`, `screen.height`, `100vh` and the four safe-area insets. Send the admin a screenshot of it.

The install page is a convenience, not a lock. Who gets in is still decided only by Tailscale and the guest list.

### Notifications (iPhone)

Notifications need iOS 16.4 or newer and the Home Screen app **added from Safari**. A shortcut from another browser can't get them. To turn them on:

1. Open Orbit from the Home Screen.
2. Tap the person icon, then **Enable notifications**, then **Allow** when iOS asks.
3. Choose what to be notified about: **Direct messages and group invites** (on), **Messages in my groups** (on) and **New stories** (off). To silence one noisy group, open it, tap **⋯** and turn on **Mute notifications**.
4. Tap **Send test notification** and close Orbit. It arrives in about 5 seconds.

Each phone or computer is turned on separately. **Turn off notifications** turns it off for that device only. If iOS never asked, or you tapped Don't Allow, turn it on in the iPhone Settings app under **Notifications**, then **Orbit**.

Notifications are deliberately empty: just "New DM", "New group invite", "New message in a group", "New story" or "Incoming call". Nothing about who wrote what, or who's calling. You don't get one while Orbit is open on screen, and a burst of messages gives you one notification, not ten. Tapping one opens Orbit on the right tab, and the app then loads the real messages over Tailscale as usual.

**The Pi must be able to reach Apple's push service.** Notifications go from the Pi to Apple (or Google/Mozilla for other phones), not over Tailscale. Your Pi uses its own Unbound DNS with a blocklist, so check the name resolves:

```bash
getent hosts web.push.apple.com
```

It should print an IP address. If it prints nothing, allow `web.push.apple.com` (and `fcm.googleapis.com` for Android) in your Unbound blocklist config, then check again. To check the Pi can actually connect (any HTTP status, like 405, means it got through):

```bash
curl -s -o /dev/null -w "%{http_code}\n" https://web.push.apple.com/
```

Push problems show up in the log as `tailgate.push` lines, for example `Push rejected (403, reason: BadJwtToken)`:

```bash
journalctl -u tailgate | grep tailgate.push | tail -20
```

**If the log says `BadJwtToken`,** Apple didn't accept the server's push token. Check these in order:

1. **The contact.** It must be your real address, not the placeholder. See what's set (no output means the default placeholder is in use):

   ```bash
   grep -A2 "^\[push\]" config.toml
   ```

   If it's missing or a placeholder, add or fix it (your address in place of the example). If a `[push]` section already exists, edit it with `nano config.toml` instead of adding a second one:

   ```bash
   printf '\n[push]\nsubject = "mailto:you@example.com"\n' >> config.toml && sudo systemctl restart tailgate
   ```

   After a restart, a placeholder contact also shows up in the log as a `[push] subject is ... a placeholder` warning.
2. **The Pi's clock.** The token is only valid for a few hours, so the clock has to be right. This should say `System clock synchronized: yes`:

   ```bash
   timedatectl | grep -i synchronized
   ```

3. **The phone's subscription.** A phone that subscribed against a different server key keeps getting rejected. On the phone, open the menu, tap **Turn off notifications**, then **Enable notifications** again. (Orbit now detects this on its own and shows **Enable notifications** again.)

Then tap **Send test notification** and close the app.

### Inviting friends

1. Share the `fivepi` node with them from the Tailscale admin console. Your ACL already limits them to port 10443.
2. Have them open the URL. The "not invited" page shows their login.
3. Add the login either on the **Admin** page (tap the person icon, then Admin) or with `nano allowlist.txt`. The file is re-read automatically, so you don't need to restart.

If a friend gets the **"No Tailscale identity"** page instead, `tailscale serve` isn't passing their identity through. Send yourself the list of header names it shows. That tells you exactly what arrived.

### Voice calls (coturn)

Calls are off until you do this once and switch them on (`[calls] enabled = true`, step 7). Friends' phones can't reach each other directly (each only shares the `fivepi` node), so all call audio goes through coturn, a small TURN relay, on fivepi. It listens **only on fivepi's Tailscale IP** and refuses to relay anywhere except back to itself, so it can't be used to reach your LAN, the tailnet or the internet. `tailscale serve` can't carry UDP, so phones reach coturn directly at that IP. Run these from `~/tailgate`, one line at a time.

**1. Install coturn.** Debian enables and starts it with an empty config; the next steps replace that.

```bash
sudo apt install -y coturn
```

**2. Generate the shared secret** into a file only root and coturn can read. Orbit uses it to mint 1-hour call credentials, so it never hands a fixed password to anyone.

```bash
sudo sh -c 'umask 077 && openssl rand -hex 32 > /etc/turnserver-secret' && sudo chown root:turnserver /etc/turnserver-secret && sudo chmod 0640 /etc/turnserver-secret
```

**3. Put the secret and your Tailscale IP in Orbit's config,** and make the config readable by you only. The first line adds an empty `[calls]` section if your `config.toml` doesn't have one yet.

```bash
grep -q '^\[calls\]' config.toml || printf '\n[calls]\nenabled = false\nturn_host = ""\nturn_secret = ""\n' >> config.toml
```

```bash
chmod 600 config.toml && sed -i -e "s|^turn_host = .*|turn_host = \"$(tailscale ip -4)\"|" -e "s|^turn_secret = .*|turn_secret = \"$(sudo cat /etc/turnserver-secret)\"|" config.toml
```

**4. Install the coturn config** with your Tailscale IP and the secret filled in. coturn can't read the secret from a separate file, so the installed `/etc/turnserver.conf` holds it too and gets the same `root:turnserver 0640`.

```bash
sudo sh -c 'sed -e "s/__TAILSCALE_IP__/$(tailscale ip -4)/g" -e "s/__TURN_SECRET__/$(cat /etc/turnserver-secret)/" deploy/coturn.conf > /etc/turnserver.conf' && sudo chown root:turnserver /etc/turnserver.conf && sudo chmod 0640 /etc/turnserver.conf
```

**5. Start coturn after Tailscale.** This systemd drop-in (`deploy/coturn-override.conf`) makes coturn start after `tailscaled` and restart 5 seconds after a failure, so a boot where Tailscale is slow doesn't leave calls broken:

```bash
sudo mkdir -p /etc/systemd/system/coturn.service.d && sudo cp deploy/coturn-override.conf /etc/systemd/system/coturn.service.d/override.conf && sudo systemctl daemon-reload
```

**6. Firewall the relay to its own ports.** coturn's `allowed-peer-ip` (fivepi's own Tailscale IP, where the other caller's relay address is) works by address, not port, so on its own the relay could reach **any** UDP port on that IP, for example another service on the Pi. `deploy/orbit-turn.nft` is a small nftables table that lets packets from the `turnserver` user to that IP through only on the relay ports `49160-49200` and drops everything else. Nothing else on the Pi is affected. Install nftables (if it isn't already) and the table with your Tailscale IP filled in:

```bash
sudo apt install -y nftables
```

```bash
sudo mkdir -p /etc/nftables.d && sudo sh -c 'sed "s/__TAILSCALE_IP__/$(tailscale ip -4)/g" deploy/orbit-turn.nft > /etc/nftables.d/orbit-turn.nft'
```

Load it now. This only touches its own `orbit_turn` table, so it's safe to run again (for example after a Tailscale IP change and the command above):

```bash
sudo nft -f /etc/nftables.d/orbit-turn.nft
```

Load it at every boot: include it from `/etc/nftables.conf` and enable `nftables.service`, which runs that file early at boot, before Docker and Tailscale add their own rules:

```bash
grep -q 'orbit-turn.nft' /etc/nftables.conf || echo 'include "/etc/nftables.d/orbit-turn.nft"' | sudo tee -a /etc/nftables.conf > /dev/null
```

```bash
sudo nft -c -f /etc/nftables.conf && sudo systemctl enable nftables
```

The first part (`nft -c`) only checks the file, without applying it. **Don't `restart`, `reload` or `stop` nftables.service on this Pi:** Debian's `/etc/nftables.conf` starts with `flush ruleset` (and stopping the service flushes too), which would wipe the rules Docker (Jellyfin, Nextcloud) and Tailscale add after boot until they're restarted. Use the `nft -f` command above instead. Check the table is loaded; it should show the accept rule for `udp dport 49160-49200` and a `drop` rule with a counter:

```bash
sudo nft list table inet orbit_turn
```

**7. Switch calls on, enable and start coturn, then restart Orbit.** While `enabled = false` (the default) the server refuses to start calls and issues no TURN credentials, whatever else is set up; the phone button stays and says "Calls are temporarily unavailable due to a server issue." The first line adds the `enabled` line if your `[calls]` section predates it, the second turns it on and shows it:

```bash
grep -q '^enabled = ' config.toml || sed -i 's/^\[calls\]$/[calls]\nenabled = false/' config.toml
```

```bash
sed -i 's/^enabled = false$/enabled = true/' config.toml && grep -n '^enabled' config.toml
```

```bash
sudo systemctl enable coturn && sudo systemctl restart coturn && sudo systemctl restart tailgate
```

To turn calls off again (for example while coturn has a problem), set it back to `false` and restart Orbit. Nothing else needs to change, and setting it to `true` and restarting brings calls back exactly as they were:

```bash
sed -i 's/^enabled = true$/enabled = false/' config.toml && sudo systemctl restart tailgate
```

**8. Check it.** This makes two test clients relay packets to each other through coturn. It should print `Total lost packets 0 (0.000000%)`. (The test runs on the Pi itself, so it connects from `127.0.0.1`: the firewall above drops coturn's packets to a client on fivepi's own Tailscale IP, which a phone never is.)

```bash
turnutils_uclient -W "$(sudo cat /etc/turnserver-secret)" -u orbit-test -L 127.0.0.1 -y -n 3 -m 1 -c "$(tailscale ip -4)" 2>&1 | grep "Total lost"
```

And this checks coturn refuses to relay anywhere else (here, the Pi's own SSH port). It should print `error 403 (Forbidden IP)`:

```bash
turnutils_uclient -W "$(sudo cat /etc/turnserver-secret)" -u orbit-ssrf -L 127.0.0.1 -e 127.0.0.1 -r 22 -n 1 -m 1 "$(tailscale ip -4)" 2>&1 | grep -m1 "Forbidden"
```

If the first test prints nothing, look at `sudo journalctl -u coturn -n 30`. coturn logs to syslog; it never logs passwords, and the usernames in its log are random per call, so they don't say who called.

**9. Let friends reach it.** In the Tailscale admin console's access controls, add the coturn ports to the existing rule that shares fivepi's IP with your friends, so its `ip` list reads:

```json
"ip": ["tcp:10443", "udp:3478", "tcp:3478", "udp:49160-49200"]
```

`3478` is coturn itself (UDP, with TCP as a fallback) and `49160-49200` are the relay ports. Nothing else on fivepi becomes reachable, and coturn isn't listening on your LAN or the internet at all.

**Using calls.** Open a DM and tap the phone button in its header (it's hidden if either of you blocked the other). The other phone rings with **Accept** and **Decline**; if Orbit isn't open on screen there, they get an "Incoming call" notification instead (when DM notifications are on), and tapping it opens Orbit on the ringing call. A call rings for 30 seconds, then it's a missed call. One call at a time per person: anyone already on a call is "busy".

**What's encrypted in a call, and what's checked (Phase E5).** The call audio itself is always encrypted by WebRTC (DTLS-SRTP) between the two phones; coturn only forwards packets it can't read. What decides *whose* keys that encryption uses is the call setup: the SDP offer and answer (which carry each phone's DTLS certificate fingerprint) and the ICE candidates. Since Phase E5 every one of those signals goes through the server as a signed, encrypted envelope (the same v3 envelope as a DM message, scope `"call"`), so the server, or anyone who takes it over, can neither read the setup nor swap in its own certificate to listen in. In detail:

- Each signal is encrypted to both people's current devices (exactly the devices a DM message to them would go to) and signed by the sending device. The signed part says which DM, which call, which kind of signal and a counter, so a signal can't be moved to another call or replayed.
- The receiving phone checks the signature first, and only accepts a device of the **other** person. The first valid signal fixes which of their devices is in the call; signals from any other device are dropped. Anything that fails a check is dropped (and only the reason is logged, never the contents).
- Before using an SDP, the phone checks it has exactly one SHA-256 DTLS fingerprint and audio only (no video, no data channel). If not, the call ends with "Call ended: the connection couldn't be verified".
- Once connected, the phone reads the certificate the other phone actually used (from WebRTC's statistics) and checks it matches the signed fingerprint; if not, it hangs up with the same message. Where a browser doesn't report that certificate, WebRTC's own DTLS handshake already refuses any certificate that doesn't match the signed fingerprint.
- Only after these checks does the call screen say **end-to-end encrypted**.

**The call code.** When a call connects, both screens show the same 4 words (from a fixed list of 256, picked by SHA-256 over both phones' DTLS fingerprints). Tap the lock to see what they mean: if you both see the same words, nobody is listening in. Read them to each other if you want to check; it's optional. If someone's security code changes during a call (they add or remove a device), the call goes on (it's tied to the one device that answered) and the usual "security code changed" notice appears in your DM afterwards.

**Calls stay off until you turn them on.** `[calls] enabled = false` is still the default after this update. Turn calls on (step 7) only after you've made a real test call between two phones on your own tailnet and seen the same 4 words on both.

**Hearing the other person (iPhone).** iPhone only lets a page start playing sound from a tap, so the tap on **Call** or **Accept** starts the (still silent) call audio, and the other person's voice is added to it when it arrives. If iPhone still refuses, a big **Tap to hear** button appears on the call screen; tap it once. **Long-press the lock** on the call screen to see live numbers for testing (packets sent and received, the incoming audio level, whether your microphone is live, enabled and not muted, and whether the speaker element is playing); long-press again to hide it. It shows counters only, never addresses or keys. Microphone problems (not live, or muted by iOS mid-call) are also logged to the browser console.

**Keep Orbit open during a call.** iPhone pauses a web app's microphone when you switch apps or lock the screen, so Orbit keeps the screen on during calls and, if you leave and come back, shows a reminder and reconnects the audio. If the connection drops, the call waits 15 seconds for the phone to come back before it ends. Speaker selection only appears where the browser really supports choosing an audio output (not on iPhone, where you use the phone's own audio controls).

### House rules

Everyone sees a full-screen "Welcome to Orbit" card with the rules on their first visit. They have to tap **I agree** before they can post or react. Anyone can re-read the rules later: tap the person icon, then **House rules**.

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

### Upgrading: the daily-key top-up fix

Phones re-sent all their daily keys at every top-up, and the server refused the whole batch once the current day's key was more than an hour old, so no new days were added and a phone stopped receiving messages about a week after its last successful upload. Now the server skips a key it already has (unchanged) before the window check, and phones send only keys the server hasn't acknowledged yet. Update and restart as usual, then have everyone **open Orbit once**: that uploads the missing days. If a phone's Settings → Encryption devices says its daily keys couldn't be sent to the server, reopen Orbit; the server's error code is in the browser console, and the server logs refused uploads (the code and the first characters of the device id, never key material): `sudo journalctl -u tailgate | grep 'Daily keys refused'`. Phones that were already stuck (their key for today was made days ago and never stored) recover on their next open: the server accepts any key whose window hasn't ended, and if it ever refuses one for its window rules, the phone deletes the keys the server never took that have already started and makes fresh ones from now.

### Upgrading to signed, encrypted call setup (Phase E5)

Nothing to migrate: update and restart as usual. Calls stay off (`[calls] enabled = false`) unless you turned them on. A phone still running the old page can't start or answer a call once the server is updated (its plaintext signals are refused); reopening Orbit loads the new page. See **What's encrypted in a call** under Voice calls before you turn calls on.

### Upgrading to encrypted Stories and Files (Phase E4)

Phase E4 end-to-end encrypts **Stories** and the **Files** tab, and each story or file goes only to the people its poster picks. It also brings the new chat header, the smaller tab bar, the new Menu (tap your picture) and **What's new**. Things to know **before** you pull:

- **Updating to E4 wipes current stories and shared files.** On the first start the database deletes every story, story view and Files-tab file (schema version 12), and the next cleanup pass (at start, then every 10 minutes) deletes their bytes from disk. Chats, DMs, groups and attachments in chats are untouched. Stories and files would all have burned out within a day anyway.
- **Pillow and ffmpeg aren't used any more.** The server can't open encrypted media, so photos are redrawn and videos stripped on the phone (the same code as chat attachments). Pillow is gone from `requirements.txt`. You can remove both from the Pi if nothing else there uses them:

  ```bash
  .venv/bin/pip uninstall -y Pillow
  ```

  ```bash
  sudo apt remove -y ffmpeg
  ```

- **Phones stop opening E1/E2 messages (envelope v1 and v2).** Every message since E3.5 is v3, and older ones expired long ago, so the permanent X25519 key is never used to decrypt any more (it stays in each device's bundle only because the bundle format includes it). A leftover old message would say "This message can't be decrypted on this device any more".
- **New house rule text, version 7.** Rule 8 now covers stories and files and says what the server still sees. If you use the example rules unchanged, copy them over:

  ```bash
  cp rules.example.md rules.md
  ```

  If you keep your own `rules.md`, replace rule 8 with the new one:

  ```bash
  sed -i "s/^8\. Messages, polls, plans, votes, reactions, photos.*/8. Messages, polls, plans, votes, reactions, attachments, stories and shared files are end-to-end encrypted: the server stores only scrambled data. Stories and files go only to the people the poster picks. The server still sees who talks to whom and when, who a story or file was shared with and who viewed a story, and because Orbit is a web app, whoever runs the server delivers the app's code./" rules.md && grep -n '^8\.' rules.md
  ```

  Then set `version = 7` under `[rules]` in `config.toml` so everyone reads and agrees again:

  ```bash
  sed -i 's/^version = 6$/version = 7/' config.toml && grep -n '^version' config.toml
  ```

Pull and restart, then check it started cleanly:

```bash
cd ~/tailgate && git pull && sudo systemctl restart tailgate
```

```bash
sudo journalctl -u tailgate -n 30 --no-pager
```

Then reload Orbit on each phone (close it from the app switcher and reopen it). Section U of the test plan checks it.

### Upgrading to rotating daily keys (Phase E3.5)

Phase E3.5 adds forward secrecy: new messages are encrypted to short-lived daily keys that each phone deletes about a day after they end, instead of to each device's permanent key (see "Forward secrecy" under "End-to-end encryption"). No new dependencies and no wipe. Things to know:

- **Every new message uses the new format (envelope v3).** The server refuses the old formats for new messages, so a phone still running the previous version can't send until Orbit is reloaded (close it from the app switcher and reopen it).
- **Old messages stay readable.** Messages sent before the upgrade still open with each device's permanent key until they expire as usual.
- **Each phone needs to open Orbit once** to publish its daily keys. Until it does, it counts as "hasn't opened Orbit in a while": others can still send, but that phone won't get those messages (see "Stale devices").
- The database gets a new `prekeys` table automatically on start (schema version 11).

Pull and restart:

```bash
cd ~/tailgate && git pull && sudo systemctl restart tailgate
```

Then open Orbit on each phone. Section T of the test plan checks it.

### Upgrading: device keys that survive relaunches

E1 kept each phone's private keys in a form that an iPhone Home Screen app can fail to read back after it's force-closed, so such a phone quietly made a new encryption device on every relaunch (and everyone saw your security code change). Keys are now saved as bytes that survive. No new dependencies; pull and restart:

```bash
cd ~/tailgate && git pull && sudo systemctl restart tailgate
```

Afterwards, open **Menu → Settings → Encryption devices** on each phone: "This device" is listed first, marked "in use here". Remove the extra entries that relaunches left behind. A phone whose E1 keys still load keeps using them. The first time they don't, Orbit says "This device's encryption keys couldn't be loaded, so Orbit set up new ones" (never silently) and saves the new ones in the new format.

### Upgrading to encrypted attachments (Phase E3)

Phase E3 end-to-end encrypts everything sent from the **+** menu as an attachment: photos, videos, files, voice messages, view-once photos and doodles, in DMs and in groups. Stories and the Files tab don't change yet. No new dependencies. Things to know **before** you pull:

- **Updating to E3 wipes existing photos, videos, files, voice messages and doodles in chats** (and view-once photos), in groups and DMs. On the first start the database deletes those messages and the next cleanup pass deletes their files from disk. Stories, the Files tab, text, polls, plans and dice are untouched. They'd all burn out within a day anyway.
- **Everyone needs the new version** to send or open attachments. Sending to a group or DM is blocked while someone in it has no encryption keys, exactly like text.
- **New house rule text, version 6.** Rule 8 now says attachments are encrypted too. If you use the example rules unchanged, copy them over:

  ```bash
  cp rules.example.md rules.md
  ```

  If you keep your own `rules.md` with E2's rule 8, replace that line with the new one:

  ```bash
  sed -i "s/^8\. Messages, polls, plans, votes and reactions are end-to-end encrypted.*/8. Messages, polls, plans, votes, reactions, photos, videos, files, voice messages and doodles are end-to-end encrypted, in DMs and in groups: the server stores only scrambled data. Stories and the Files tab aren't encrypted yet. The server still sees who talks to whom and when, and because Orbit is a web app, whoever runs the server delivers the app's code./" rules.md && grep -n '^8\.' rules.md
  ```

  Then set `version = 6` under `[rules]` in `config.toml` so everyone reads and agrees again:

  ```bash
  sed -i 's/^version = 5$/version = 6/' config.toml && grep -n '^version' config.toml
  ```

Pull and restart, then check it started cleanly:

```bash
cd ~/tailgate && git pull && sudo systemctl restart tailgate
```

```bash
sudo journalctl -u tailgate -n 30 --no-pager
```

### Upgrading to encrypted groups, polls, plans, votes and reactions (Phase E2)

Phase E2 extends E1's encryption to group chats, and to polls, plans, votes and reactions everywhere. No new dependencies. Things to know **before** you pull:

- **Updating to E2 wipes existing group messages, polls and plans.** On the first start the database upgrades itself and deletes every plaintext group text message, every plaintext poll and plan (in groups and DMs), and every plaintext vote and reaction (in groups and DMs). Photos, videos, files, voice, doodles, view once and dice stay. They'd all burn out within a day anyway. From then on the server refuses plaintext text, polls, plans, votes and reactions (`encryption_required`).
- **Everyone in a group needs the new version.** A group shows "<Name> hasn't set up encryption yet; messages can't be sent until they open the latest Orbit." and nothing can be sent there until every member has opened it once. There's no plaintext fallback.
- **New house rule text, version 5.** Rule 8 now covers groups. If you use the example rules unchanged, copy them over:

  ```bash
  cp rules.example.md rules.md
  ```

  If you keep your own `rules.md` and added E1's rule 8, replace that line with the new one:

  ```bash
  sed -i "s/^8\. DMs are end-to-end encrypted:.*/8. Messages, polls, plans, votes and reactions are end-to-end encrypted, in DMs and in groups: the server stores only scrambled data. Photos, videos, files, voice messages and doodles aren't encrypted yet. The server still sees who talks to whom and when, and because Orbit is a web app, whoever runs the server delivers the app's code./" rules.md && grep -n '^8\.' rules.md
  ```

  Then set `version = 5` under `[rules]` in `config.toml` so everyone reads and agrees again:

  ```bash
  sed -i 's/^version = 4$/version = 5/' config.toml && grep -n '^version' config.toml
  ```

Pull and restart, then check it started cleanly:

```bash
cd ~/tailgate && git pull && sudo systemctl restart tailgate
```

```bash
sudo journalctl -u tailgate -n 30 --no-pager
```

### Upgrading to end-to-end encrypted DMs (Phase E1)

Phase E1 encrypts DM text end to end. No new Python dependencies (the signature check uses `cryptography`, which pywebpush already installed). Things to know **before** you pull:

- **Old DM text is deleted.** On the first start the database upgrades itself and deletes every plaintext DM text message (they'd burn out within a day anyway). Polls, plans, dice, photos, files, voice and view-once messages in DMs stay. From then on the server only accepts encrypted DM text.
- **Calls are switched off** until you set `enabled = true` under `[calls]` in `config.toml` (step 7 of "Voice calls (coturn)" has the two commands). The phone button stays and says "Calls are temporarily unavailable due to a server issue."
- **New house rule, version 4.** If you use the example rules unchanged, copy them over; if you keep your own `rules.md`, add the line yourself:

  ```bash
  cp rules.example.md rules.md
  ```

  ```bash
  echo "8. DMs are end-to-end encrypted: the server stores only scrambled data. The server still sees who talks to whom and when, and because Orbit is a web app, whoever runs the server delivers the app's code." >> rules.md
  ```

  Then set `version = 4` under `[rules]` in `config.toml` so everyone reads and agrees again:

  ```bash
  sed -i 's/^version = 3$/version = 4/' config.toml && grep -n '^version' config.toml
  ```

- **iOS 17 or newer.** Encryption needs X25519 and Ed25519 in Safari. A phone without them gets an "Update iOS to use Orbit" page instead of the app; there's no weaker fallback.

Pull and restart, then check it started cleanly:

```bash
cd ~/tailgate && git pull && sudo systemctl restart tailgate
```

```bash
sudo journalctl -u tailgate -n 30 --no-pager
```

Each phone makes its keys the first time it opens the new version. Until the other person has opened it too, a DM says "<Name> hasn't set up encrypted messages yet" and text can't be sent to them (the "+" items still work).

### Upgrading from Phase 8 (groups replace the everyone room)

Phase 9 replaces the group-wide chat with **invite-only groups**. No new dependencies. On the first start the database upgrades itself: it adds the group tables and **deletes the old everyone-room messages** (they'd burn out within a day anyway), and their attachments are removed from disk by the next cleanup pass. DMs, Stories, Files and the house rules are untouched, so nobody has to agree again. Pull and restart:

```bash
cd ~/tailgate && git pull && sudo systemctl restart tailgate
```

Then check it started cleanly:

```bash
sudo journalctl -u tailgate -n 30 --no-pager
```

Optional: the group limits are in a new `[groups]` section (see Configuration). Without it you get 50 members per group and 50 groups per person. Everyone's notification settings carry over, and "Messages in my groups" is now on by default for anyone who never changed it.

### Upgrading from Phase 9 (voice calls)

Phase 10 adds 1:1 voice calls in DMs. No new Python dependencies; calls need coturn (a Debian package) and stay off until you set it up. Pull and restart:

```bash
cd ~/tailgate && git pull && sudo systemctl restart tailgate
```

Then follow "Voice calls (coturn)" above, including the Tailscale grant for your friends. If you already set up coturn from an earlier version of these steps, just do steps 5 and 6 (the boot-order drop-in and the relay firewall), then `sudo systemctl restart coturn`. Also in this update: when someone is removed from the guest list, the group invites they **sent** are deleted too, not just the ones sent to them. And group notifications ("New message in a group", "New group invite") now show their real text on iPhone; before, the service worker didn't know them and showed a generic "New activity".

### Upgrading to the Orbit name

The app is now called **Orbit** everywhere people can see it: the title, the install page, the welcome card, the admin page, the Home Screen name and the notification title. Nothing internal changed (the `tailgate` folder, `tailgate.service`, the `TAILGATE_*` variables, `config.toml` and the database), so the house rules version stays the same and nobody has to agree again. Pull and restart:

```bash
cd ~/tailgate && git pull && sudo systemctl restart tailgate
```

iOS keeps the old Home Screen label and icon until each person removes Orbit from their Home Screen and adds it again (then taps **Enable notifications** again if they had them on).

### Upgrading from Phase 7 (the "+" menu)

Phase 8 adds the composer's **+** menu, a new header row and a new app icon. No new dependencies. The database upgrades itself on startup (new columns, plus tables for chat attachments and votes). Run:

```bash
cd ~/tailgate && git pull && sudo systemctl restart tailgate
```

Things to know:

- **The admin no longer gets the app in a browser tab.** `admin_browser_ok` is gone: in Safari the admin gets the install page like everyone else, and only `/admin` works in a tab. If your `config.toml` still has an `admin_browser_ok` line, it's ignored; you can delete it. `require_standalone` is the one switch left.
- **Chat attachments count toward each person's Files quota** (1 GB per file, 1.5 GB per person, together with the Files tab) and live in a new `chat/` folder inside the upload folder, which Orbit creates.
- **New house rule.** The rules now include "7. View-once photos can still be screenshotted." and the default rules version is 3. If you use the example rules unchanged, copy them over; if you keep your own `rules.md`, add the line yourself:

  ```bash
  cp rules.example.md rules.md
  ```

  ```bash
  echo "7. View-once photos can still be screenshotted." >> rules.md
  ```

  Then set `version = 3` under `[rules]` in `config.toml` (it's probably 2) so everyone reads and agrees again, and restart:

  ```bash
  nano config.toml
  ```

  ```bash
  sudo systemctl restart tailgate
  ```

- **Microphone.** Voice messages need the microphone, so Orbit's `Permissions-Policy` header now allows `microphone=(self)` (this site only; camera, location and payment stay blocked). iPhone asks "Allow microphone?" the first time someone records. If they said no, they can turn it back on in the iPhone's Settings (Safari → Microphone, or Settings → Orbit for the Home Screen app, depending on the iOS version).
- **New app icon.** iOS caches Home Screen icons, so everyone has to delete Orbit from their Home Screen and add it again to see the new "Friends" icon (then tap **Enable notifications** again if they had it on).

### Upgrading from Phase 6 (the new look)

Phase 7 only changes the look (front-end files and icons). No new dependencies, no database change, no config change:

```bash
cd ~/tailgate && git pull && sudo systemctl restart tailgate
```

Friends just close and reopen the app. iOS keeps the Home Screen icon and splash color it saw when the app was added, so to pick up the new charcoal icon background, delete the icon and add Orbit to the Home Screen again (then tap **Enable notifications** again if they had it on).

### Upgrading from Phase 5 (notifications)

This adds one dependency (pywebpush) and a database upgrade that runs on startup. Run these one at a time:

```bash
cd ~/tailgate && git pull && .venv/bin/pip install -r requirements.txt
```

```bash
sudo systemctl restart tailgate
```

On first start Orbit creates `data/vapid_private.pem` (the key pair push services use to recognize your server) and `data/user_id.key` (for the anonymous user ids). Both are `0600`, gitignored, and reused forever, so don't delete them: losing the VAPID key turns off everyone's notifications until they enable them again. They're in the data folder, so back them up with it.

**Set a real contact for the push services (required for iPhones).** It goes into every push request. Apple rejects pushes whose contact is a placeholder like the default `mailto:admin@example.invalid`, and the log shows `Push rejected (403, reason: BadJwtToken)`. Use your own address in place of the example:

```bash
printf '\n[push]\nsubject = "mailto:you@example.com"\n' >> config.toml && sudo systemctl restart tailgate
```

Then check the Pi can reach Apple (see "Notifications (iPhone)") and tell friends to tap **Enable notifications** in the menu.

### Upgrading from Phase 4 (Home Screen app only)

No database changes and no new dependencies. Run these one at a time:

```bash
cd ~/tailgate && git pull
```

```bash
sudo systemctl restart tailgate
```

From now on everyone has to open Orbit from their Home Screen; a browser tab shows the install page. Tell friends before you restart, and send them the steps in "Add Orbit to your Home Screen". Anyone who already added it should delete the old icon and add it again, so it picks up the new icons and settings. The new `[app]` settings default to on; to turn the requirement off, add this section to `config.toml`:

```bash
printf '\n[app]\nrequire_standalone = false\n' >> config.toml && sudo systemctl restart tailgate
```

### Upgrading from Phase 3 (adding DMs)

The database upgrades itself on startup, and there are no new dependencies. Run these one at a time:

```bash
cd ~/tailgate && git pull
```

Add the new DM rule to your rules file. If you never customized `rules.md`, just copy the new example over it:

```bash
cp rules.example.md rules.md
```

If you did customize it, append the new rule instead:

```bash
echo "6. DMs are private between you and the other person, but they're stored on the Admin's server like everything else, and they disappear after 24 hours too. Anyone can report a DM message to the Admin." >> rules.md
```

Your `config.toml` still says `version = 1` under `[rules]`, so bump it to 2 to make everyone read and agree to the rules again:

```bash
sed -i 's/^version = 1$/version = 2/' config.toml && grep -n "^version" config.toml
```

```bash
sudo systemctl restart tailgate
```

Everyone sees the welcome card with the new rule once.

### Upgrading from Phase 2 (adding files and stories)

The database upgrades itself on startup. Run these one at a time. First install ffmpeg and pull the new code and dependencies (Pillow is new):

```bash
sudo apt install -y ffmpeg
```

```bash
cd ~/tailgate && git pull && .venv/bin/pip install -r requirements.txt
```

Make the upload folder on the HDD (see step 5 above, and use your own mount point instead of `/mnt/hdd`):

```bash
sudo mkdir -p /mnt/hdd/tailgate-uploads && sudo chown $USER: /mnt/hdd/tailgate-uploads && chmod 700 /mnt/hdd/tailgate-uploads
```

Reinstall the systemd unit, because it now has the upload folder in it:

```bash
sed -e "s|__USER__|$USER|g" -e "s|__DIR__|$PWD|g" -e "s|__UPLOAD_DIR__|/mnt/hdd/tailgate-uploads|g" tailgate.service | sudo tee /etc/systemd/system/tailgate.service > /dev/null
```

```bash
sudo systemctl daemon-reload && sudo systemctl restart tailgate
```

```bash
journalctl -u tailgate -n 20
```

The log shouldn't say uploads are disabled. Optionally, copy the new `[uploads]` section from `config.example.toml` into `config.toml` to change the limits.

### Upgrading from Phase 1

The database upgrades itself on startup. Your existing messages are kept, and new tables and columns are added. Pull, copy the rules file, and restart:

```bash
cd ~/tailgate && git pull && cp -n rules.example.md rules.md && sudo systemctl restart tailgate
```

Everyone, including you, will see the house rules once. Then follow "Upgrading from Phase 2" and "Upgrading from Phase 3" above.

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

## Groups and invites

There's no everyone room. The **Chats** tab (the first tab) holds your **Invites** at the top, then your groups, newest activity first: emoji, name, the last message, an unread dot and how long the last message has left.

- **Start a group:** tap **New group**, give it a name (up to 40 characters) and, if you like, one emoji, and tick the people to invite. You're its owner.
- **Invites:** each person you pick gets an invite card: the group's name and emoji, who invited them and how many members it has. Nothing else (no messages, no member list) until they tap **Accept**. **Decline** quietly deletes the invite; nobody is told. An invite expires after 24 hours. You can't invite someone who blocked you or whom you blocked, someone already in the group, or someone already invited.
- **Inside a group:** the same chat as DMs, with everything from the "+" menu, reactions, replies, typing dots and "Seen by". Tap **⋯** in the group's header for the info sheet: the members, **Invite people** (any member can invite), **Mute notifications** for that group, and **Leave group**.
- **The owner** also gets **Save name and emoji**, **Remove** next to each member, and **Delete group**, which deletes all its messages, photos and files from the Pi.
- **Leaving:** anyone can leave. If the owner leaves, the member who has been in the group longest becomes the owner. When the last member leaves, the group is deleted with everything in it.
- **System lines** like "Sam joined", "Jordan was removed" or "Alex renamed the group" show in the chat and burn out like messages. The group itself stays until it's deleted.
- **Removed from Orbit:** taking someone off the guest list takes them out of every group and deletes their pending invites.
- **Limits:** 50 members per group and 50 groups per person (see `[groups]` under Configuration). Invites can outnumber the free seats; accepting only works while there's room.

The online pill is shared by everyone on Orbit. Stories and Files go only to the people each poster picks (see "Stories and Files" under End-to-end encryption).

## The + menu

Tap **+** in the composer, in a group or in a DM. A menu slides up; tap outside it or press Escape to close it. Everything you post from it burns out after 24 hours like any other message (short fuse sooner), and only the group's members (or the two of you, in a DM) can see it, vote on it or download it.

| Item | What it does | Limits |
|---|---|---|
| **Camera** | Take a photo or video right away and send it | Same as Attach file |
| **Attach file** | Send photos, videos or any other file | Photos up to 25 MB (after Orbit re-saves them), videos and other files up to 1 GB. Counts toward your 1.5 GB of files, together with the Files tab |
| **Poll** | A question with 2–6 options, optionally "allow multiple choices". Everyone votes (one vote each, or one per option), can change their vote, and sees live bars, counts and who voted for what. You can close your poll early | Question up to 200 characters, options up to 80 |
| **Plan** | A title, an optional date and time, and an optional place. Everyone answers **In**, **Maybe** or **Out** (one answer each, changeable) and sees the counts and names | Title and place up to 120 characters |
| **Short fuse** | Pick 10 minutes, 1 hour or 6 hours, then type and send. That message shows a fuse icon and a live countdown, and burns out at that time | The server sets the time (between 1 minute and the normal lifetime) and deletes it within seconds |
| **View once** | Send a photo (from the camera or your library) that each person can open one time, full screen. The bubble only says "Photo · tap to view": no thumbnail, no preview, nothing in the notification. Closing the viewer ends the view, and it can't be reopened, not even by you; you see "Opened by …" instead. The viewer says plainly that screenshots can't be blocked | Photos only, up to 25 MB after Orbit re-saves it. Deleted from the Pi as soon as everyone has opened it, or at 24 hours |
| **Voice message** | Tap to start recording (a bar shows a timer, **Cancel** and **Send**), or hold the item and let go to send. Plays inline with play/pause, a progress bar and the length | Up to 2 minutes (it stops and sends at 2:00) and 10 MB. Counts toward your files quota |
| **Dice & coin** | Roll 1 die, 2 dice or a d20, or flip a coin. The server rolls, so nobody can fake or re-roll it | Counts toward the message rate limit |
| **Doodle** | A full-screen canvas: draw with a finger or Apple Pencil, 6 colors, thin or thick brush, undo, clear, send. Shows inline like a photo | Up to 2048 × 2048 pixels and 4 MB. Counts toward your files quota |

Everything sent from this menu as an attachment is **end-to-end encrypted** (Phase E3, see [End-to-end encryption](#end-to-end-encryption)), so the server can't clean it up any more: the **phone** does that before encrypting, and if it can't do a step safely it refuses to send. Nothing is ever sent unstripped or unencrypted. While it works, the upload row says "Preparing…", then "Encrypting & uploading 40%", then "Sent".

- **Photos and view-once photos** are decoded with their EXIF orientation applied (HEIC from the iPhone camera works), redrawn on a canvas at most 2560 px on the long edge (the same size as before) and saved as a new JPEG at quality 88. The canvas carries none of the photo's EXIF, GPS or camera details, but the browser's JPEG encoder can add its own small segments (Safari writes an APP1 Exif block with the pixel size and color space into every JPEG). So Orbit rebuilds the encoded JPEG keeping only an allowlist of segments: JFIF, the ICC color profile (iPhone photos need it for the right colors), the quantization and Huffman tables, the frame header, the restart interval and the image data. Everything else (Exif, XMP, other APPn, comments, anything after the end marker) is dropped, and a malformed file is refused instead of passed through. The final check for Exif/XMP runs on exactly the bytes that are sent. Thumbnails get the same treatment. A photo that fails isn't sent, and the message ends with where it failed, for example "This photo can't be sent: Orbit couldn't open it on this phone (decode).": `decode` (the phone couldn't read the image), `canvas` (redrawing it), `encode` (making the JPEG), `verify` (the stripped JPEG didn't check out), `worker` (an unexpected failure in the background worker) or `page` (the same, on the page). A tiny blurred thumbnail (a JPEG of at most 4 KB) travels inside the encrypted message so the bubble shows something while the photo decrypts. View-once photos get no thumbnail.
- **Videos (MP4 and .mov)** go through Orbit's own MP4 box filter, `static/js/mp4strip.js`, which runs in a Worker. It keeps only the boxes it knows are needed (an allowlist), so `udta`, `meta` (including Apple's `com.apple.quicktime.location.ISO6709` keys), XMP and anything unknown are dropped, at the movie level and in every track. It keeps only video and audio tracks; a timed-metadata or timecode track is removed and its sample bytes are zeroed. Creation dates are zeroed. Every `stco`/`co64` chunk offset is fixed for where the media data now sits (`moov` before `mdat`, removed boxes in front, and so on). The video isn't re-encoded, and the 1 GB file is never loaded into memory (it's rebuilt from slices of the original). Then it re-reads its own output and checks: no `udta`/`meta`/location strings left, the same duration, the same audio and video tracks, every offset inside the media data. If anything fails, or the file is unusual (fragmented MP4, a box it doesn't know at the top level), the video isn't sent, and the message ends with the filter's reason, for example "This video can't be sent: Orbit couldn't safely remove its location and device details (fragmented MP4)." Chat videos had no length limit before E3 and still don't; the length shown comes from the file's `mvhd` box. *Why a purpose-built filter and not mp4box.js:* it's about 350 lines that do one thing, fully covered by tests on generated MP4 and MOV files, it drops what it doesn't know instead of needing to know every way metadata can hide, and it adds no third-party code to the page.
- **Voice messages** are recorded as AAC in an MP4 file on iPhone (WebM/Opus elsewhere) and sent as recorded. The 2-minute limit is checked on the phone (the recorder stops at 2:00).
- **Doodles** are the canvas's PNG, painted on the dark background so they're opaque.
- **Other files** are sent as they are. Their type comes from the file's first bytes, never from its name.

**Durations are only checked on the phone now.** The server can't open an encrypted file, so it can't measure a voice message or a video. It still checks the size of what's uploaded for each kind (photos and view once 25 MB, doodles 4 MB, voice 10 MB, videos and files 1 GB, each plus 16 bytes per MiB of encryption overhead) and your 1.5 GB quota.

Photos, doodles and videos show inline only if the decrypted bytes really are JPEG, PNG, GIF, WebP, MP4 or QuickTime, and voice messages only if they're Orbit's recorded audio; never SVG or HTML. Everything else is only ever offered as a download.

**Microphone permission:** voice messages are the only thing that uses the microphone. Orbit's `Permissions-Policy` allows it for this site only (`microphone=(self)`), and the browser only asks when you tap **Voice message**. Camera (outside the photo picker), location and payment stay blocked.

## End-to-end encryption

Messages, polls, plans, votes, reactions and attachments (in DMs and in groups), and stories and shared files, are encrypted on the sender's phone and decrypted on the readers' phones. The server passes them along and stores them, but can't read them. Everything uses the browser's built-in WebCrypto (X25519, Ed25519, HKDF-SHA-256, AES-256-GCM, SHA-256); there's no crypto library and no home-made crypto.

**What's encrypted, and what isn't.**

| | |
|---|---|
| Encrypted | Text messages (and what they reply to), polls (question, options, multiple choice), plans (title, place, time), votes (what you picked), reactions (which emoji), and attachments: photos, videos, files, voice messages, doodles and view-once photos (the bytes, and their name, type, size, dimensions, length and thumbnail) |
| Encrypted, to a chosen audience | Stories (the photo or video, its type, size, dimensions, length and thumbnail) and Files-tab files (the bytes, name, type and size) |
| Encrypted and signed (Phase E5) | Voice call setup: the SDP offer and answer (with each phone's DTLS certificate fingerprint) and the ICE candidates. The audio itself is DTLS-SRTP between the two phones, keyed by those signed fingerprints (see Voice calls) |
| Made by the server | Dice and coin flips: the server rolls so nobody can fake a roll. They say "rolled by the server" and don't hide the label |

**Devices.** The first time Orbit opens on a phone (or computer), it makes two key pairs for that device: X25519 for encryption and Ed25519 for signing. The private keys are kept in the browser's IndexedDB as PKCS#8 bytes, and every time Orbit opens it imports them from those bytes as **non-extractable** keys, which is all the rest of the app ever uses. They're never sent anywhere, logged or put in localStorage. (E1 stored the keys themselves as non-extractable objects, but an iPhone Home Screen app can fail to read those back after it's force-closed, which silently made a new device on every relaunch. Plain bytes survive. The trade-off: the stored bytes are readable by code running in Orbit's page and by anyone who can read the phone's browser storage, where the old objects were wrapped by the system keychain. Against a malicious server the difference is small, since code it ships could already use the keys.) A newly made record is read back from storage and checked (a signature and an X25519 key agreement) before the device is registered; if that fails, Orbit says "Orbit couldn't save this device's encryption keys" and registers nothing, rather than a device that would be lost. If a record exists but can't be loaded, Orbit never replaces it silently: a status line and **Menu → Settings → Encryption devices** say "This device's encryption keys couldn't be loaded, so Orbit set up new ones", and the old entry can be removed there. The list shows "This device" first, marked "in use here". The public keys, a random device id and the creation time are signed and sent to the server's key directory, which checks the signature. Each person can have up to **5 devices**; a 6th is refused with a message until you remove an old one under **Menu → Settings → Encryption devices**. Removing a device (or deleting Orbit from a phone) means that device can't read new messages. Removing someone from the guest list deletes all of their devices.

**Forward secrecy (daily keys).** Besides its permanent keys, each device keeps **daily keys**: one X25519 key pair per day, for the next 7 days. Each one covers a window of exactly 24 hours, back to back with no gaps, and the device signs it with its Ed25519 key (the signature covers the device id, a random key id, the public key and the window). Only the public half and the signature go to the server, which checks the signature against that device's key, that the window is exactly 24 hours, hasn't ended (so it started at most a day ago: a phone may upload a key it made earlier) and starts at most 8 days from now, that it doesn't overlap another (beyond 5 minutes), and keeps at most 8 unexpired ones per device (those checks are for new keys: a key it already stores, re-sent unchanged, is skipped, and the same key id with other contents is refused as a conflict). The private half is saved in IndexedDB as PKCS#8 bytes in its own store, read back and checked (the pair matches, the signature verifies) **before** the public half is uploaded; if that fails, it's deleted and never uploaded, and Settings says "This device couldn't save its daily encryption keys, so it can't receive new messages right now. Make sure there's free storage, then reopen Orbit." A phone marks each key once the server has acknowledged it and sends only unacknowledged ones; if the server refuses the upload, the keys stay unmarked and are retried, and Settings says "This device's daily keys couldn't be sent to the server, so it can't receive new messages right now. Reopen Orbit to try again." Phones top up their daily keys every time Orbit opens, when it comes back to the screen, and every hour while it's open. New messages are encrypted to each device's **current** daily key, never to its permanent key.

**The 26-hour rule.** A phone deletes a daily key's private half once the server's clock is past the key's window end plus the message lifetime plus 2 hours (the lifetime comes from the server, `chat.message_lifetime_minutes`; with the default 24 hours that's 26 hours after the window ends). By then every message wrapped to that key has expired, so nothing readable is lost. After that, nobody can decrypt those messages from a saved copy, not even someone who later gets the phone or its storage: the key is gone. **Deletion only happens while Orbit is running on that phone** (when it opens, comes back to the screen, and hourly while open); a phone that sits unopened for a week still holds its old daily keys until Orbit next opens. The server deletes ended daily keys (the public halves) in its regular sweep, and deletes a device's daily keys when the device or its owner is removed. Daily keys rotating never changes a safety code or shows "security code changed": the safety code is made only from the permanent signing keys.

**Stale devices.** A device that has no daily key covering right now (it hasn't opened Orbit for about a week, or it can't save keys) is **stale**. Senders leave it out, and the server requires exactly the non-stale devices, each with its current daily key, so a stale device never gets messages sent while it's stale, even after it comes back. If **all** of someone's devices are stale, you can still send; the chat says "<Name> hasn't opened Orbit in a while, so they won't see new messages until they do." The label stays (the message is still end-to-end encrypted, just not to them). When their phone opens Orbit again it publishes new daily keys and gets new messages from then on.

**Sending.** Each message, poll, plan, vote or reaction gets a fresh random 256-bit key and is encrypted with AES-256-GCM. That key is then wrapped separately for every active, non-stale device of everyone in the chat (in a group: every current member; the sender's own devices included, so they can show the message after a reload), each with a fresh X25519 key exchange with that device's current daily key (HKDF-SHA-256 with the info `orbit/v3/wrap`; the wrap is bound to the device id and the daily key's id). The sender checks every daily key's signature and that its window covers the **server's** time (taken from the server, so a wrong phone clock doesn't matter); a daily key that fails counts as missing, with no fallback to the permanent key. The sender's device signs the whole envelope, recipient list included, with Ed25519. The signed header says what it is (`dm` or `group` for messages, `vote` or `react`), which DM or group it belongs to, and for a vote or reaction which message it's for. The server checks only the envelope's shape: field sizes, that it was written for this chat by one of the sender's devices, and that it's addressed to **exactly** the right devices, no more and no fewer, each with its current daily key (a device added or removed in the meantime, a member who joined or left, or a daily key that just rolled over makes the phone refetch the keys and try once more).

**Receiving.** The phone checks the signature against a device of the message's author **before** anything else, then the header (the right kind, the right DM or group, the right message for a vote or reaction, so the server can't move anything elsewhere), drops a repeated message id (so the server can't replay it), decrypts, and checks the content is exactly the shape it should be (a poll has 2–6 options, the same length limits as when sending, and so on). Anything that fails shows "Couldn't decrypt this message", never the raw data. A device only gets messages sent after it was set up: on a new phone, older messages show "Couldn't decrypt this message". A message whose daily key this device has already deleted shows "This message can't be decrypted on this device any more" instead, as a plain line, not an error (it doesn't remove the label).

**Groups.** Every message in a group is encrypted for every active device of every current member. Someone who joins a group only gets messages sent after they joined, with the line "Messages sent before you joined aren't visible to you." at the top; they can't see, vote on, react to or report anything older. If a member has no keys yet (they haven't opened the new version), the group says "<Name> hasn't set up encryption yet; messages can't be sent until they open the latest Orbit." and sending is blocked until they do. Groups can have up to 50 members with 5 devices each, so an envelope can have up to 250 recipients: the server accepts group envelopes up to 88 KB (each recipient entry now carries its daily key's id; DMs stay at 64 KB, text stays at 2,000 characters), and the socket's buffer is 128 KB. Encrypting to 250 devices took about 110–160 ms in the Node test on the dev machine (2,000-character text, a 54 KB envelope); a phone is slower, so if a send takes more than a quarter of a second the bubble shows "sending…" until it's done. History and the Chats list send each reader the whole envelope (the signature covers every recipient entry), so a very large group's history is bigger than a DM's.

**Attachments.** Each attachment gets a fresh random 256-bit key and a 12-byte base nonce. The phone reads the file one 1 MiB chunk at a time (`File.slice`), encrypts each chunk with AES-256-GCM and uploads only the ciphertext. Chunk *i*'s nonce is the base nonce with its last 8 bytes XORed with *i*, and its additional data is `"orbit/v1/att"`, the attachment's id, *i* as 8 bytes and a final-chunk flag, so a chunk that is reordered, dropped, swapped in from another attachment or moved to the end doesn't decrypt. Each chunk grows by 16 bytes. The key, the base nonce, the chunk count, the exact size, the type, the name, the dimensions, the length and the thumbnail go **inside** the message's encrypted envelope (the format is described at the top of `static/js/e2ee.js`). Uploading is three steps: `POST /api/attach/start` (the group or DM, the kind and the total ciphertext size: membership, kind, size, quota and disk space are checked before any bytes arrive, and the server gives back a random id), `PUT /api/attach/<id>/<i>` for each chunk (owner only, exact length, retries allowed) and `POST /api/attach/<id>/finish` (every chunk arrived). Then the encrypted message names that id; the server attaches it only if it's the sender's, finished, for this same group or DM, and not attached to anything else. Uploads that are never finished or never sent are deleted after an hour.

Opening one, the phone fetches the ciphertext chunk by chunk (`Range`), decrypts and checks every chunk and the final flag; anything wrong shows "Couldn't decrypt this attachment" and nothing partial. Attachments up to 50 MB, and every photo, doodle and voice message, are decrypted in memory into a `blob:` URL. Bigger ones (long videos, big files) are decrypted by a Worker straight into the browser's private file storage (OPFS, through a sync access handle), so they never sit in memory; on a browser without OPFS they say "Too large to open on this device". Decrypted copies are dropped (blob URLs revoked, OPFS files deleted) when the message expires, is deleted or leaves the screen, and anything left in OPFS is swept when the app starts. View-once photos come through their single-use link and are decrypted in memory only, never OPFS, and dropped when the viewer closes.

**Stories and Files (Phase E4).** Posting a story or sharing a file first opens a picker of the people on Orbit (the guest list, minus anyone you've blocked or who blocked you). You **must** pick: nothing is ticked the first time and **Post** stays disabled until you pick someone. Your phone remembers the last audience (only the people's opaque ids, in this phone's storage) and ticks it next time. **Everyone** ticks everyone listed right now; it's a shortcut, not a special mode, so someone who joins later isn't included. At most 50 people. The story or file is then prepared exactly like a chat attachment (photos redrawn without EXIF, videos through `mp4strip.js`; story videos are checked on the phone to be at most 15 seconds; files are sent as they are), encrypted in 1 MiB chunks and uploaded through the same `start`/`chunk`/`finish` routes with the scope `story` or `file`. Its key and details travel in an envelope v3 with the scope `story` or `file`, bound to that upload's id, addressed to every current device of everyone you picked plus your own devices; the server requires exactly that set (stale devices left out, as for messages). The server stores the audience and checks it on everything: the lists (`stories_state`, `files_state`), the ciphertext (`/stories/<id>/ct`, `/files/<id>/ct`), story views, the viewer list (poster only) and deletes (the poster or the admin). Someone outside the audience gets the same "not found" as for something that doesn't exist, and blocking someone later hides your earlier stories and files from them too. The admin can delete a story or file but can't open it (the admin isn't in the audience). The server can no longer process media at all: no thumbnails, no previews, no stripping. In the Files tab, a phone decrypts a file's name and size for the list, and shows a preview only when the decrypted bytes really are JPEG, PNG, GIF or WebP (at most 10 MB); everything else is a download, decrypted on tap. The server still counts story videos (10 a day) and checks sizes and quotas. Decrypted copies follow the attachment rules (memory up to 50 MB, OPFS above), and are dropped when the item expires or is deleted, or the story viewer closes.

**Votes and reactions.** A vote or reaction is its own small encrypted envelope, tied to one message. The server keeps one per person per message and replaces it when you change your mind; it knows **that** you voted or reacted, not what. Each phone counts the votes itself: only the newest valid vote per person counts, only if it's signed by one of that person's devices, and choices that don't fit the poll are ignored. Closing a poll is still a flag on the server, and votes on a closed poll or an expired message are refused. You get one reaction per message (from the usual set of emoji); tapping it again removes it.

**The label.** A small lock with "end-to-end encrypted" sits at the top of a DM or group, and a lock appears in its header and on each encrypted bubble, **only** when this device has its keys, everyone in the chat has at least one device with keys, and nothing in view is unencrypted user content or failed to decrypt (dice don't count). While keys are loading, if someone hasn't set up yet, or if anything failed to decrypt, there's no label. Attachments are encrypted, so they keep it.

**Verifying.** In a DM, tap the label or **⋯ → Verify encryption**. In a group, tap the label (or **⋯**) to open the group info, then **Verify** next to a member. Either way you see the same safety code for the two of you: 12 groups of 5 digits, made from both people's device signing keys (SHA-256 over the sorted keys). Compare it in person or on a call; it's the same on both phones, and the same in your DM and in every group you share. **Mark as verified** remembers it on that phone. Phones remember each **person's** devices (not each chat's), so when someone's devices change (a new phone, a reinstall, a removed device), every DM and group with them shows "<Name>'s security code changed" (or "Your security code changed" for your own account) and their verified mark is cleared. You can keep chatting; compare the new code when you can. Updating from E1 carries over what each phone already knew, so it raises no false alarms.

**New devices on your account.** Each phone remembers which devices your account had the last time it looked. When one it hasn't seen before shows up, it says "A new device was added to your account. If this wasn't you, remove it in Settings → Encryption devices." (A brand-new phone just records the list the first time.) That matters because a new device on your account can read your new messages.

**Reports.** Reporting an encrypted message (in a DM or a group) sends the admin a decrypted copy of that one message from the reporter's phone. The admin page marks it "Provided by the reporter", because the server can't confirm the text. Reporting an attachment also sends the admin the key to **that one attachment** (its file key, base nonce and chunk count), and the confirm sheet says so. The server keeps the key and a copy of the ciphertext with the report, decrypts it only when the admin opens it from the admin page (marked "key provided by the reporter"), and deletes both with the report. A view-once photo that everyone has already opened is gone from the server, so its report has only the description.

**What the server still sees** (metadata):

- group names and emoji, and each group's member list, owner, invites and who joined, left or was removed when;
- who talks to whom (a DM's two people, a group's members), who sent each message and when, and when it expires;
- what kind of encrypted item each one is (text, poll, plan or attachment), whether a poll is closed, and a short fuse's duration (so it can delete it on time);
- for each attachment: its kind (photo, video, file, voice message, doodle or view once, for the size limits and view-once rules), its encrypted size (the real size plus 16 bytes per MiB), its number of 1 MiB chunks, when it was uploaded, and who has opened a view-once photo;
- who voted or reacted on which message, and when (but not what);
- how many messages there are and roughly how long each is (the envelope's size);
- inside each envelope, in readable form: which of the sender's devices sent it, which devices it's addressed to, a random message id and the sender's clock time;
- typing, "Seen", blocks, mutes, and the push notification each message triggers (which carries no content);
- each person's devices: their public keys, when they were added and last used;
- each device's daily public keys and their windows, so roughly when each device last opened Orbit (and which devices are stale);
- inside each envelope, which daily key each recipient entry used;
- a reported message's text, as provided by the reporter, and a reported attachment (with the key the reporter's phone provided, until the report is deleted);
- for each story and shared file: who posted it and when, **who it was shared with** (the audience list), its encrypted size and chunk count, whether a story is a photo or a video (for the daily video limit), and **who viewed** each story and when;
- who is on each person's audience picker (everyone on the guest list minus blocks), but not who they last picked (that stays on the phone).

**Limits, honestly.** Orbit is a web app, so whoever runs the server delivers the app's code every time it loads; a malicious server could ship code that leaks keys or messages. End-to-end encryption protects against someone who gets a copy of the database or watches the server, not against the server's operator changing the app. Verifying safety codes protects against a server that swaps in its own keys. Old messages, stories and files aren't re-encrypted for a new device, a new group member or someone added to the guest list later, and a phone that loses its IndexedDB (deleting Orbit from the Home Screen, clearing website data) starts over as a new device. Forward secrecy depends on the phone actually deleting old daily keys, which happens only while Orbit runs there; and the permanent signing key isn't rotated, so someone with a phone's storage can still sign as that device (but not read messages whose daily keys are gone). Orbit asks the browser to keep its storage (`navigator.storage.persist()`), but the browser decides.

## Orbit Bot (a test user)

Orbit Bot is a small Python program (`tools/orbit-bot/`) that the admin can run on another of their own devices (it's built for a Raspberry Pi Zero 2 W, "zeropi", on the admin's own Tailscale account). It joins Orbit as a **separate user**, "Orbit Bot", and speaks the real protocol: its own device keys, a week of daily keys, envelope v3, chunked attachments. It answers each message it gets with what it saw, encrypted like any other message, for example:

`✓ decrypted · signature OK · from device a1b2c3 · encrypted to 4 devices · daily key 9f8e… · 1.2 KB envelope / 18 B text · arrived 0.4 s after sending`

For a photo, video or file it also downloads and decrypts it chunk by chunk, says what it really is (by its first bytes), its size, dimensions or length and the start of its SHA-256, and checks for leftover location or device metadata ("✓ no location or device metadata found" or "⚠ found: …"). Commands: `!help`, `!ping`, `!keys`, `!echo <text>`, `!quiet` / `!loud`. Setup on zeropi: [tools/orbit-bot/README.md](tools/orbit-bot/README.md).

**No backdoor.** The bot is an ordinary participant: it reads only the DMs and groups it's in, decrypts only what was encrypted to its own device, and can never act as anyone else. It answers DMs only from the admin by default (`allow_dms_from = "everyone"` in the bot's config to change that), accepts group invites only from the admin, and ignores everything else silently. Safety codes are written to the bot's own log (`journalctl -u orbit-bot`), never into a chat. It never writes decrypted message text to disk and logs only metadata.

**How the server knows it's the bot.** Off unless `config.toml` on fivepi has a `[bot]` section with `token_sha256` set. A request (a page load or the Socket.IO connection) is the bot **only if** all three hold: the `Tailscale-User-Login` header is the admin's login, it carries an `X-Orbit-Bot` header whose SHA-256 matches `token_sha256` (compared in constant time), and the feature is on. Then it's the user `orbit-bot@bot.invalid` with the configured name. An `X-Orbit-Bot` header with any check failing gets a 403 and is logged (without the token); it is **never** treated as the admin. Only the token's hash is stored on the server.

**What the bot can and can't do** (enforced by the server):

| | |
|---|---|
| Can | Register devices, upload daily keys, read and send in DMs and in groups it's a member of, accept or decline group invites, agree to the house rules, download attachment ciphertext |
| Can't | Post stories or files, start or accept calls (and nobody can call it), create groups, invite anyone, react, vote, post polls or plans, report, block, change its nickname, upload attachments, subscribe to push, open the admin page |
| Who can invite it | Only the admin. Anyone else gets "not_allowed", and it isn't in anyone else's invite list |

It's never admin, and the normal rate limits apply. Everywhere people are listed (the online sheet, the new-message list, DM rows and headers, group members and invite lists) it has a small **bot** badge. It isn't counted in the ONLINE number, but it's listed in the online sheet. It's never in a story's or shared file's audience.

**Turning it off.** Remove the `[bot]` section from `config.toml` on fivepi (or empty `token_sha256`) and restart Orbit: `sudo systemctl restart tailgate`. From then on any `X-Orbit-Bot` request gets a 403, the bot can't sign in, and it disappears from everyone's lists (its old DMs say "user removed"). On zeropi: `sudo systemctl disable --now orbit-bot`.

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
| `chat.history_limit` | `300` | Messages loaded when you open a group or DM |
| `rules.version` | `4` | Bump to make everyone agree to the rules again |
| `rules.file` | `rules.md` | The rules text. Falls back to `rules.example.md` if missing |
| `uploads.dir` | `<data dir>/uploads` | Upload folder. Normally set with `TAILGATE_UPLOAD_DIR` in the systemd unit instead. If set, it must already exist |
| `uploads.max_file_mb` | `1024` | Biggest single file in the Files tab |
| `uploads.file_quota_mb` | `1536` | Each person's total in the Files tab (non-expired files) |
| `uploads.story_max_mb` | `300` | Biggest single story upload |
| `uploads.story_quota_mb` | `1024` | Each person's total story storage |
| `uploads.story_video_max_seconds` | `15` | Longest story video |
| `uploads.story_videos_per_day` | `10` | Story videos per person per rolling 24 hours |
| `uploads.min_free_disk_mb` | `2048` | Uploads are refused when the upload disk has less free space than this |
| `app.require_standalone` | `true` | Only run as the installed Home Screen app, for everyone including the admin. A browser tab shows the install page (only `/admin` works there). A UX nudge, not a security control |
| `groups.max_members` | `50` | Most members in one group (the owner counts). Checked when inviting and when accepting |
| `groups.max_groups_per_user` | `50` | Most groups one person can be in. Checked when creating a group and when accepting an invite |
| `calls.enabled` | `false` | The calls switch. While `false` the server refuses `call_start`, `call_turn` and `call_resume` (error `calls_disabled`) and issues no TURN credentials; the phone button stays and says "Calls are temporarily unavailable due to a server issue." Set to `true` and restart to turn calls on |
| `calls.turn_host` | – | fivepi's Tailscale IPv4 address (`tailscale ip -4`). Must be in `100.64.0.0/10`. Calls are also off unless this and `turn_secret` are set |
| `calls.turn_port` | `3478` | coturn's port |
| `calls.turn_secret` | – | The same secret as `/etc/turnserver-secret`. Keep `config.toml` at `chmod 600` |
| `bot.name` | `Orbit Bot` | Orbit Bot's display name (only used while `bot.token_sha256` is set) |
| `bot.token_sha256` | – | SHA-256 (64 hex characters) of Orbit Bot's token. Empty or no `[bot]` section: the bot feature is off. See "Orbit Bot" above |
| `push.subject` | `mailto:admin@example.invalid` | Contact sent to push services in the VAPID token (`mailto:` or `https:`). Apple rejects tokens without a valid one |

Files, stories, chat attachments, polls, plans, DMs and DM reports all use the same lifetime as messages (`chat.message_lifetime_minutes`); only short-fuse messages burn out sooner. Chat videos and files use the Files tab's per-file limit (`uploads.max_file_mb`); photos and view once are capped at 25 MB, voice at 10 MB and doodles at 4 MB; `uploads.file_quota_mb` covers attachments and the Files tab together. DMs and groups share one rate limit: messages sent anywhere count toward the same per-person budget.

Environment variables:

- `TAILGATE_DATA_DIR`: where the database lives. The default is `./data`, which is gitignored.
- `TAILGATE_CONFIG`: path to `config.toml`.
- `TAILGATE_UPLOAD_DIR`: the upload folder on the HDD. Overrides `uploads.dir`. The folder must already exist, otherwise uploads are disabled (chat keeps working). Orbit creates `files/`, `stories/`, `chat/` and `tmp/` inside it.

## Test plan

Do all of this after setup.

**A. From your phone**

1. Add Orbit to your Home Screen (see above) and open it from there. The first time, you get the **Welcome to Orbit** rules card. Tap **I agree**, then reload: it shouldn't come back. After that you see the large orange **Orbit** title, the **ONLINE** pill with your initials and `1` under it, and the floating tab bar (Chats / DMs / Stories / Files, with only the current tab's name showing).
2. Tap **New group**, name it (say "Test"), and create it without inviting anyone. It opens with the line "*You* created the group". Send a message. It should appear in a blue bubble, with a timestamp such as `Today 7:42 PM` above it. There's no countdown on bubbles: long-press it and the menu's last line says `Expires in 23h`.
3. Tap the **ONLINE** pill to see who's online.
4. Tap the person icon, set a nickname, and save. Your name changes on other people's screens.
5. Send 11 messages very fast. You should get "Easy there, slow down a sec."
6. The tab bar should sit just above the home indicator, with no gap at the top or bottom. Section L tests the Home Screen app in detail.
7. Open it on a second device (a laptop on your tailnet works), open the same group there, and messages should appear live on both.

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

3. Reload the phone and send a message in a group. It visibly fades over the next two minutes (down to about half opacity), and its long-press menu says `Expires in 2m`, then `1m`.
4. About 2 minutes later it disappears on every open device, without a reload. The log shows `Expired 1 message(s)`:

   ```bash
   journalctl -u tailgate -n 20
   ```

5. Confirm it's really gone from the database:

   ```bash
   .venv/bin/python -c "import sqlite3; print(sqlite3.connect('data/tailgate.db').execute('select count(*) from g_messages').fetchone()[0])"
   ```

6. Set `message_lifetime_minutes = 1440` again and restart. Messages keep the expiry they were created with, so test messages still expire after 2 minutes.

**D. Admin**

Open `/admin`. There's no message list: the admin only sees messages someone reported (test plan K step 8 and P step 9). Remove a friend: they're disconnected immediately, and on reload they see the not-invited page.

**E. Reactions, replies, typing, seen**

Use two devices, for example your phone plus a laptop, or a friend, both in the same group.

1. Long-press a message on the phone (or hover it on the laptop and click the smiley). Pick 🔥. A `🔥 1` chip appears on the bubble's bottom corner on both screens, outlined in blue on yours. Tap the chip to remove your reaction.
2. Swipe a message to the right on the phone (or click the reply arrow on the laptop). A "Replying to …" bar appears. Send, and the reply bubble shows a quote of the original on top, with a blue bar. Tap the quote to jump to the original.
3. Start typing on one device. Within about a second the other shows a gray bubble with three moving dots (VoiceOver reads "Name is typing"), and it clears about 3 seconds after you stop.
4. With both devices scrolled to the bottom, send from one. "Seen by Name" appears under that message on the sender's screen (with three or more readers it says "Seen by 3").
5. Run the 2-minute expiry test (C) with a reply and a reaction in place. When the original burns out, the reply's quote changes to "original message expired". When everything has expired, the reactions and seen data are gone too:

   ```bash
   .venv/bin/python -c "import sqlite3; c=sqlite3.connect('data/tailgate.db'); print([c.execute(f'select count(*) from {t}').fetchone()[0] for t in ('g_messages','g_reactions','g_reads')])"
   ```

**F. House rules**

1. Tap the person icon, then **House rules**. You get the same card, with **Close** instead of **I agree**.
2. Edit a line in `rules.md` and reload. The new text shows up, and you aren't asked to agree again.
3. Set `version = 2` under `[rules]` in `config.toml` and run `sudo systemctl restart tailgate`. Everyone gets the welcome card again on their next load.

**G. Long-press on iPhone**

1. Long-press a message bubble. Only Orbit's reaction menu should appear. The page shouldn't turn blue with a text selection, and there shouldn't be an iOS Copy/Look Up callout or a gray tap flash.
2. Long-press the header, the tab bar and empty space in the chat. Nothing should get selected.
3. Tap the message box, type something, then long-press inside it. You should get the normal iOS cursor and Select/Paste menu. Paste some text and send it.

**H. Files**

1. Open **Files**. The meter says `0 / 1.5 GB used`.
2. Tap **Upload** and pick a photo and a big video from your phone. The **Who gets this file?** sheet opens with nobody ticked and **Share** disabled. Tick one person (or **Everyone**) and tap **Share**. Each file shows "Encrypting…" with a progress bar, then appears in the list with its name, size, your name and `23h left`. The photo gets a preview (decrypted on the phone). The meter goes up.
3. On the device of someone you picked, the files appear live with their names. Tap the download button: it decrypts and downloads with its original name, as a download, not in the browser. On the device of someone you didn't pick, nothing appears.
4. Your files have a trash button. Other people's files don't, except on the Admin page. Delete one, and it disappears for everyone who had it.
5. The server only has ciphertext. Someone outside the audience gets a 404 (use their login and a file number from the database):

   ```bash
   curl -s -o /dev/null -w "%{http_code}\n" -H "Tailscale-User-Login: notpicked@example.com" http://127.0.0.1:8710/files/1/ct
   ```

6. Upload something until you're near 1.5 GB, then try one more file. You get an "over your limit" message before any of the file is sent.
7. Share an `.svg` or `.html` file: it shows no preview, only a download.

**I. Stories**

1. Open **Stories** and tap **Add**. Pick a photo taken with location on. The **Who sees this story?** sheet opens; the people you picked last time are ticked. Tap **Post**. Your ring appears. Then add a short video.
2. On the device of someone you picked, your ring has an orange border. Tap it. The photo shows full screen (decrypted on the phone) with two progress segments at the top. It moves on after 5 seconds, or when you tap the right side. Tap the left side to go back. Press and hold to pause. Close it, and the ring is now gray. Someone you didn't pick sees no ring.
3. Back on the first device, open your story. The eye button shows `1`. Tap it to see who viewed. Nobody else sees view counts.
4. Try a video longer than 15 seconds. The upload row says "videos can be at most 15 seconds" and nothing is uploaded.
5. Check that location data is gone: on the second device, save the story photo and look at its info: no location.
6. On the Admin page, delete someone's story (it shows "Encrypted photo · shared with N people", with no way to open it). It disappears for everyone.

**J. Upload expiry and cleanup**

1. Set `message_lifetime_minutes = 2`, restart, and upload a file and a story.
2. About 2 minutes later they vanish on every device without a reload. The log says `Expired 1 files` and `Expired 1 stories`.
3. The bytes are gone from the HDD, and so are the rows:

   ```bash
   ls /mnt/hdd/tailgate-uploads/chat
   ```

   ```bash
   .venv/bin/python -c "import sqlite3; c=sqlite3.connect('data/tailgate.db'); print([c.execute(f'select count(*) from {t}').fetchone()[0] for t in ('files','stories','story_views')])"
   ```

4. Put `message_lifetime_minutes = 1440` back and restart.

**K. DMs**

Use two devices signed in as two different friends (for example your phone and a friend's phone, or your phone and a laptop on another login).

1. **Start a DM.** On device 1 tap the **ONLINE** pill, then tap the other person's name. Or open **DMs**, tap **New message** and pick them. The conversation opens with their name and a back button at the top. Send a message.
2. **Unread.** On device 2 an orange badge with `1` appears on the **DMs** tab. Open DMs: the conversation shows the sender's name, the message preview, `23h left` and a blue dot. Open it, and the badge and dot go away. Device 1 shows **Seen** under the message.
3. **Extras.** Long-press a message for reactions, Reply and Copy. On the *other* person's messages there's also **Report**, but not on your own. Swipe to reply, and watch for the typing dots. It all works like a group, but only the two of you see it.
4. **A third person can't see it.** Sign in as a third friend (or ask one). Their DMs tab is empty, there's no badge, and nothing from the DM shows up in any group.
5. **A third person can't get in by forging requests either.** On the Pi, temporarily add a fake login to the guest list (`mallory@example.com`) on the Admin page. Then list the conversation ids:

   ```bash
   .venv/bin/python -c "import sqlite3; [print(r[0], r[1], '<->', r[2]) for r in sqlite3.connect('data/tailgate.db').execute('select id, user_a, user_b from dm_conversations')]"
   ```

   Then, pretending to be Mallory, ask for a conversation's history over Socket.IO with curl. Replace `PASTE_ID` with an id from the list (this is all one line):

   ```bash
   CONV=PASTE_ID; L=mallory@example.com; U="http://127.0.0.1:8710/socket.io/?EIO=4&transport=polling"; SID=$(curl -s -H "Tailscale-User-Login: $L" "$U" | sed 's/.*"sid":"\([^"]*\)".*/\1/'); U="$U&sid=$SID"; curl -s -H "Tailscale-User-Login: $L" -d 40 "$U" >/dev/null; curl -s -H "Tailscale-User-Login: $L" "$U" >/dev/null; curl -s -H "Tailscale-User-Login: $L" -d "421[\"dm_history\",{\"conv\":\"$CONV\"}]" "$U" >/dev/null; curl -s -H "Tailscale-User-Login: $L" "$U"; echo
   ```

   The answer must be `431[{"ok":false,"error":"not_found"}]`. Change `dm_history` to `dm_send`, and `{\"conv\":\"$CONV\"}` to `{\"conv\":\"$CONV\",\"body\":\"hi\"}`, to check sending too: same answer. As a control, put one of the two participants' logins in `L=`. Then you get `"ok":true` and the messages. Remove Mallory from the guest list afterwards.
6. **Expiry.** With `message_lifetime_minutes = 2` (see C), send a DM with a reaction and a reply. Within about 2 minutes it vanishes from both devices and the conversation drops off both lists. Check that the database is empty:

   ```bash
   .venv/bin/python -c "import sqlite3; c=sqlite3.connect('data/tailgate.db'); print([c.execute(f'select count(*) from {t}').fetchone()[0] for t in ('dm_conversations','dm_messages','dm_reactions','dm_reads','dm_reports')])"
   ```

   That should print `[0, 0, 0, 0, 0]`. Put the lifetime back afterwards.
7. **Block and unblock.** On device 2 open the conversation, tap **⋯**, then **Block**. The conversation disappears from device 2's list. On device 1, sending now fails with "You can't message …", and the message box is replaced by a note. On device 2, open the menu (person icon). **Blocked people** lists device 1's person. Tap **Unblock**, and the conversation comes back and messages flow again.
8. **Report.** On device 2 long-press one of device 1's messages and tap **Report**, then confirm. On the Admin page, **Reported messages** shows "DM from …" with that one message, who sent it, when, and who reported it. Nothing else from the conversation appears. **Delete message** removes it from both devices. **Dismiss** just clears the report. Reports disappear after 24 hours on their own.
9. **Removing a user cuts off their DMs.** On the Admin page, remove device 2's person (or delete their line from `allowlist.txt`). Device 2 is disconnected within a few seconds. On device 1 the conversation shows "user removed" and can still be read until it burns out, but the message box is gone. Add them back afterwards if you like.

**L. Home Screen app**

Use an iPhone with a Dynamic Island if you can (iPhone 14 Pro or newer). The admin login works for every step.

1. **Install page, no chat.** Open the link in Safari. You get the **Install Orbit** page with the orange flame and the Share → Add to Home Screen steps. No messages, names or online count appear anywhere. Optional: open it in Chrome on the iPhone and you get "Open this link in Safari" with **Copy link**.
2. **The app works.** Add it to the Home Screen and open it from the icon. You get the rules card (if you haven't agreed yet) and then the chat. Send a message, react, open DMs, Stories and Files.
3. **No gaps.** The frosted header runs up under the status bar and the Dynamic Island, with the large title just below it. There's no dead band at the top and the bottom isn't cut off. If it looks wrong, tap the title 5 times and note the numbers: `100vh` should equal `screen.height`.
4. **Tab bar.** The floating glass tab bar sits just above the home indicator, and the composer floats just above the tab bar. Neither covers the newest message.
5. **Keyboard.** Tap the message box. The keyboard opens, the message bar stays visible just above it, the tab bar hides, and the messages above can still be scrolled. Close the keyboard: the tab bar comes back and nothing is shifted or gapped. Do the same in a DM.
6. **No accidental zoom.** Double-tap a message or the header: nothing zooms. Tap the message box: the page doesn't zoom in.
7. **Pinch-zoom still works.** Pinch out on the chat: it zooms. Pinch back in.
8. **Admin in Safari.** As the admin, open the link in a normal Safari tab: you get the install page, not the app. Open the link with `/admin` at the end in Safari: the admin page works and scrolls there. It also works from inside the Home Screen app (person icon, then **Admin**).
9. **New name and icon.** The iPhone Home Screen label ("Orbit") and icon only update after removing and re-adding the app: press and hold the old icon, **Remove App** → **Delete from Home Screen**, then add it again from Safari. Until then the old label and icon stay, even though the app inside already says Orbit. Turn notifications back on afterwards if you had them on.

**M. Notifications**

Use an iPhone on iOS 16.4+ with Orbit added from Safari, signed in as a friend (call them device 2), and a second device for sending (device 1).

1. **Test notification with the app closed.** On device 2 tap the person icon, then **Enable notifications**, then **Allow**. Tap **Send test notification**, then swipe Orbit away to close it. Within about 5 seconds "Orbit: Test notification" appears.
2. **A DM arrives with Tailscale off and says nothing.** On device 2, close Orbit and turn **Tailscale off**. From device 1, send device 2 a DM. Device 2 gets a notification that says only **Orbit**, **New DM**: no name, no text. (It comes through Apple, so it doesn't need Tailscale. Tapping it opens Orbit, which needs Tailscale back on to load the message.) Turn Tailscale back on.
3. **Nothing while the app is open.** Keep Orbit open on screen on device 2 and send it a DM from device 1: no notification. Lock the phone or switch apps and send another: it arrives.
4. **Group, invite and story toggles.** Invite device 2 to a group from device 1 while device 2 is closed: "New group invite", nothing more. With **Messages in my groups** off, a message in a shared group gives device 2 no notification. Turn it on, close the app, and send another: "New message in a group" (no group name). Turn on **Mute notifications** in that group's info sheet and send again: nothing. Unmute. Do the same with **New stories** and a story: "New story". Send 5 group messages quickly: one notification, not five.
5. **Blocking.** If device 2 blocks device 1's person, nothing device 1 sends notifies device 2. Unblock afterwards.
6. **The badge.** With an unread DM, the Orbit icon shows a badge with the number of unread conversations. Read it, and the badge goes away.
7. **Removing a user stops their pushes.** On the Admin page, remove device 2's person. The log shows `Deleted 1 push subscription(s) of a removed user`, and nothing more is sent to that phone. This counts the subscriptions left for them (should print 0; put their login in place of the example):

   ```bash
   .venv/bin/python -c "import sqlite3; print(sqlite3.connect('data/tailgate.db').execute('select count(*) from push_subscriptions where login=?', ('friend@example.com',)).fetchone()[0])"
   ```

   Add them back afterwards; they'll need to tap **Enable notifications** again.
8. **A dead subscription gets deleted.** Enable notifications on a phone, then delete the Orbit icon from its Home Screen (that kills its subscription), and send that person a DM. Apple answers 410, and the log shows `Push subscription gone (410); deleted it`. The count above drops by one.
9. **Automated check.** The repo has a unit test that sends a DM, a group message, a file and a story with distinctive text, a nickname and a filename, captures every push payload, and checks that none of them (and no login or conversation id) appear in it. It also checks blocks, visibility, bursts, 410 handling and refused endpoints. No network needed:

   ```bash
   .venv/bin/python -m unittest discover -s tests -v
   ```

**N. Look and feel**

Use an iPhone with a Dynamic Island if you can, in the Home Screen app.

1. **Header.** Inside a DM or group it's one slim row: a round Back button, a glass pill with the avatar, name, lock (when encrypted), Call (DMs only) and **⋯**, and the online faces on the right; tapping the avatar or name opens the same sheet as **⋯**, and there's no person button there. On the tab screens it's one row: the online pill on the left, the orange title in the middle of the screen, and your picture on the right, all on the same line. The title says **Orbit** on Chats, and **DMs**, **Stories** or **Files** on the other tabs. The pill shows up to three small faces and the count (and the word **ONLINE** when there's room, e.g. on a Pro Max). Each person keeps the same pastel color everywhere. Tap the pill: a sheet titled **ONLINE** lists everyone, and tapping a friend opens a DM. On a small phone (iPhone SE) the title never overlaps the pill or the button.
2. **Glass.** Open a group with plenty of messages and scroll up: messages slide under the header, the composer and the tab bar, frosted behind them. Nothing overlaps the newest message when you're scrolled to the bottom.
3. **Bubbles.** Send three quick messages: they stack 3px apart, and only the last one has the small corner (bottom right for yours, bottom left for friends'). A friend's name shows once above their group. After a 30-minute gap there's a centered timestamp such as `Today 7:42 PM`.
4. **Composer and tabs.** The **+** button opens the + menu (see test plan O). The tab bar is a slim capsule inset from both sides and shows icons only, except the current tab, which shows its name in a lighter pill. The composer sits just above it. VoiceOver reads every tab's name.
5. **Reduced motion.** Turn on Settings → Accessibility → Motion → Reduce Motion: the typing dots stop moving but stay visible, and dice don't spin.
6. **No keyboard pop-ups.** Open the person menu, the online sheet, the new-message sheet and the poll and plan sheets: the keyboard stays down until you tap a text field. VoiceOver starts at each sheet's title.

**O. The + menu**

Use two phones in the Home Screen app (device 1 and device 2), plus a third person (device 3) for the DM checks.

1. **Menu.** Tap **+**: the menu slides up from the button with Camera, Attach file, View once, Voice message, Poll, Plan, Short fuse, Dice & coin and Doodle. Tap outside it: it closes. It works the same in a DM.
2. **Photo.** Tap **Camera**, take a photo. It shows inline on both phones; tap it for full screen. Save it on device 2 and check its info: no location. Files tab quota (on device 1) went up by its size.
3. **File.** Tap **Attach file**, pick a PDF. Both phones show a card with its name and size; tapping it downloads it.
4. **Poll.** Make a poll with 3 options. Vote on device 2, then change the vote: the bars, counts and names update on both phones right away. Device 2 has no **Close poll**; on device 1 tap it, and nobody can vote any more. Try again with **Allow multiple choices**: device 2 can pick two options.
5. **Plan.** Make a plan with a time and a place. Device 2 taps **In**, then **Out**: one answer, changed, with names shown.
6. **Short fuse.** Pick **10 minutes**, type, send. Both phones show a fuse icon and a countdown. It disappears from both at 0:00 and is gone after a reload. (To test faster, set `message_lifetime_minutes = 2`: a 10-minute fuse is then clamped to 2 minutes.)
7. **Dice & coin.** Roll 2 dice: both phones show the same result, with a short roll animation (none with Reduce Motion).
8. **In a DM.** Repeat a poll, a plan and a photo in a DM between device 1 and device 2. Device 3 sees none of it. Notifications for all of these still say only "New DM" or "New message in a group".
9. **View once.** On device 1 tap **View once** and pick a photo. Device 2 sees "Photo · tap to view" (no picture) and a notification that only says "New message in a group". Tap it: the photo opens full screen with the screenshot note. Close it: the bubble now says "Photo · opened", and tapping does nothing. Device 1 sees "Opened by Quinn" and can't open it either. Once everyone else has opened it, its file is gone from the `chat/` folder:

   ```bash
   ls -la /mnt/hdd/tailgate-uploads/chat
   ```

10. **Voice message.** Tap **Voice message**. The first time, allow the microphone. Talk for a few seconds, tap **Send**: both phones get a player with the right length. Record again and tap **Cancel**: nothing is sent. Hold **Voice message** in the menu, talk, let go: it sends. Let one run: at 2:00 it stops and sends by itself.
11. **Doodle.** Tap **Doodle**, draw in two colors and both sizes, **Undo** once, **Send**. It shows inline like a photo; tap for full screen.
12. **New icon.** Delete Orbit from the Home Screen and add it again: the icon is three overlapping circles with a small orange dot.
13. **House rules.** With `version = 3`, everyone sees the rules once more, with "View-once photos can still be screenshotted." at the end.
14. **Automated checks.** `tests/test_part_b.py` covers view once (exactly one fetch per recipient, HEAD and Range refused, no fetch for the sender or anyone outside the DM, the file deleted once everyone has opened it), voice length checks (over 2 minutes is refused, also for files without a duration header) and doodle checks (decompression bombs, oversized and non-PNG images refused). `tests/test_plus_menu.py` covers validation, one vote per person, creator-only close, server-made dice, fuse clamping and on-time deletion, metadata stripping, the decompression-bomb guard, and forged requests from someone outside a DM (history, vote, answer, close, post, upload, download with GET, HEAD and Range):

   ```bash
   .venv/bin/python -m unittest discover -s tests -v
   ```

**P. Groups and invites**

Use three devices signed in as three friends: Sam (device 1), Quinn (device 2) and Alex (device 3). Device 3 stays out of the group until step 7.

1. **Create.** On device 1 open **Chats**, tap **New group**, name it "Grill crew", pick 🔥, tick Quinn and tap **Create**. The group opens with "Sam created the group" and **1 member**.
2. **The invite card.** Device 2 gets a `1` badge on **Chats** and an **Invites** card: 🔥 Grill crew, "Sam invited you · 1 member", **Decline** and **Accept**. Nothing else: no messages, no members. Tap **Accept**: the group opens with "Quinn joined", and device 1 shows **2 members**.
3. **Chatting.** Send text, a photo, a poll and a voice message between devices 1 and 2. Reactions, replies, typing dots and "Seen by Quinn" all work. On the Chats list the group shows its emoji, the last message, an unread dot and `23h left`, and the newest group is on top.
4. **Info sheet.** Tap **⋯** in the group's header. Device 2 (a member) sees the members, **Invite people**, **Mute notifications** and **Leave group**. Device 1 (the owner) also sees the name and emoji fields, **Remove** next to Quinn, and **Delete group**. Rename it to "Grill crew 🍔": device 2's header changes at once, and the chat shows "Sam renamed the group to “Grill crew 🍔”".
5. **Decline and expiry.** From device 2, invite Alex, and have Alex tap **Decline**: the card disappears and nobody else hears about it. Invite Alex again, and don't answer: after 24 hours the card is gone (to test faster, it's covered by `tests/test_groups.py`).
6. **Who can be invited.** In **Invite people** the list leaves out people already in the group, people already invited, and anyone with a block either way.
7. **Remove.** Have Alex accept an invite. On device 1 tap **Remove** next to Alex. Device 3 drops out of the group at once with "You're no longer in Grill crew 🍔", the group leaves its list, and the chat shows "Alex was removed". Alex's old photo links stop working.
8. **Owner leaves, last member leaves.** On device 1 tap **Leave group**: the chat shows "Sam left" and "Quinn is now the owner", and device 2's info sheet now has the owner controls. On device 2 tap **Leave group** too: it's the last member, so the group is deleted with all its messages and files. Check that nothing is left (prints zeros, apart from other groups you made):

   ```bash
   .venv/bin/python -c "import sqlite3; c=sqlite3.connect('data/tailgate.db'); print([c.execute(f'select count(*) from {t}').fetchone()[0] for t in ('groups','group_members','group_invites','g_messages')])"
   ```

9. **Report.** In a group, long-press a friend's message and tap **Report**. On the Admin page **Reported messages** shows "Group message from …" with just that message: no group name, no other messages. **Delete message** removes it from the group on every device.
10. **Removing someone from Orbit.** On the Admin page, remove Quinn (or delete their line from `allowlist.txt`). They disappear from every group's member list, the chats show "Quinn was removed", and their pending invites are deleted.
11. **Forged requests.** On the Pi, temporarily add `mallory@example.com` to the guest list on the Admin page. List the group ids:

   ```bash
   .venv/bin/python -c "import sqlite3; [print(r[0], r[1]) for r in sqlite3.connect('data/tailgate.db').execute('select id, name from groups')]"
   ```

   Then, pretending to be Mallory, ask for a group's history. Replace `PASTE_ID` with an id from the list (this is all one line):

   ```bash
   GID=PASTE_ID; L=mallory@example.com; U="http://127.0.0.1:8710/socket.io/?EIO=4&transport=polling"; SID=$(curl -s -H "Tailscale-User-Login: $L" "$U" | sed 's/.*"sid":"\([^"]*\)".*/\1/'); U="$U&sid=$SID"; curl -s -H "Tailscale-User-Login: $L" -d 40 "$U" >/dev/null; curl -s -H "Tailscale-User-Login: $L" "$U" >/dev/null; curl -s -H "Tailscale-User-Login: $L" -d "421[\"g_history\",{\"group\":\"$GID\"}]" "$U" >/dev/null; curl -s -H "Tailscale-User-Login: $L" "$U"; echo
   ```

   The answer must be `431[{"ok":false,"error":"not_found"}]`, exactly what a made-up id gets. Try `g_send` with `{\"group\":\"$GID\",\"body\":\"hi\"}`, and `g_info`: same answer. As a control, put a member's login in `L=` and you get `"ok":true`. Remove Mallory afterwards.
12. **The everyone room is gone.** The old group-wide chat no longer exists, and its old messages and attachments were deleted on the first start after the upgrade. Old-style events get `{"ok": false, "error": "gone"}`.
13. **Automated checks.** `tests/test_groups.py` has a non-member, an invitee who hasn't accepted, a removed member and the server admin each try every group event (history, info, send, reply, post, vote, close a poll, react, typing, seen, view once, report, mute, invite, rename, remove, leave, delete) plus uploading, downloading and the view-once link. Each gets `not_found` (or a 404), the same as for a group that doesn't exist, and none of them receives a single group event. It also covers invite expiry, a full group, the per-person group limit, owner handoff, the last member leaving (files gone from disk), the owner deleting the group, allowlist removal (from the Admin page and by editing the file), the startup migration, unread and seen, and push payloads:

   ```bash
   .venv/bin/python -m unittest discover -s tests -v
   ```

**Q. Voice calls (two iPhones)**

You need two people with Orbit on their Home Screens, both with the Tailscale grant from "Voice calls (coturn)". Put one phone on **cellular** (Wi-Fi off) and the other on Wi-Fi, so the call really crosses networks.

1. **A call.** In a DM, tap the phone button. The caller sees the other person's name, "Calling…" and **Cancel**. The other phone shows a full-screen card with **Accept** (green) and **Decline** (red) and plays the ringtone (unless its silent switch is on). Accept: within a few seconds both sides show a running timer and can hear each other.
2. **Mute.** Tap **Mute** on one phone: the other stops hearing it. Tap again to unmute.
3. **End from each side.** End one call from the caller and another from the callee. Both cards close on both phones, and the DM gets a line like "Voice call · 0:42" on both.
4. **Missed call.** Call and let it ring for 30 seconds (or cancel before it's answered). The callee's card says "Missed call" and the DM gets a "Missed call" line, which shows as unread for the callee. There's no extra notification for it.
5. **Decline.** Call and tap **Decline**: the caller sees "Declined", and the DM gets a "Declined" line.
6. **Busy.** While two people are on a call, have a third person call either of them: they get "… is on another call."
7. **Notification.** Close Orbit on the callee's phone and call it. A notification says only "Orbit / Incoming call", with no name. Tap it within 30 seconds: Orbit opens that DM with the ringing card.
8. **Block mid-ring.** Call, and while it rings, block the caller from the callee's DM menu. The ringing stops at once and the caller sees "Call ended". The phone button is gone from that DM for both until it's unblocked.
9. **Lock the screen mid-call.** Expect the locked phone's microphone to pause (the other side hears silence; that's iOS, not a bug). Unlock and return to Orbit: a banner says "Keep Orbit open during calls; iPhone pauses the microphone when you leave the app." and the audio comes back within a few seconds.
10. **coturn stopped.** On the Pi, run `sudo systemctl stop coturn`, then call and accept. Within about 20 seconds both phones show "Call couldn't connect". Run `sudo systemctl start coturn` afterwards.
11. **Automated checks.** `tests/test_calls.py` has an outsider try to start a call in someone else's DM and to accept, decline, cancel, hang up, signal, resume and fetch TURN credentials for a call they're not in (all `not_found`), and checks they never receive a call event. It also covers blocked users (both ways), block mid-ring, busy, the call rate limit, TURN credentials going only to the two participants of an active call and expiring after an hour, signals going only to the device that answered, signal shapes and the 16 KB cap, ring timeout, the reconnect grace, the DM log lines, the call push carrying nothing about the caller, and the switch: with `enabled = false`, `call_start`, `call_turn` and `call_resume` are refused with `calls_disabled` and nothing (no ringing, no credentials, no push, no log line) reaches the other person.
12. **Calls switched off.** Set `enabled = false` under `[calls]` and restart Orbit. The phone button is still in the DM header; tapping it shows "Calls are temporarily unavailable due to a server issue.", no call screen opens and the other phone doesn't ring. Set it back to `true`, restart, and calls work again.
13. **Call code (Phase E5).** Make a call and wait for it to connect. Both screens show the small lock with "end-to-end encrypted" and the same 4 words; tapping the lock shows "If you both see the same words, nobody is listening in." Lock one phone and come back (an ICE restart): the call carries on and the words stay the same. While on the call, add a device to one account (open Orbit in a second browser): the call carries on, and afterwards the DM shows "<Name>'s security code changed". On iPhone, also check in Safari's Web Inspector (Develop menu, with the phone plugged into a Mac) that the console doesn't log "the DTLS certificate doesn't match the signed fingerprint".
14. **Automated checks (E5).** `tests/test_calls.py` refuses plaintext signals (`encryption_required`), envelopes not addressed to exactly both people's current devices, an aad naming another call or DM, an offer from the callee or an answer from the caller, oversized signals, too many signals, and every signal while calls are off; it checks the envelope reaches only the other bound socket, unchanged, and that a third person can't send one or hear anything. `tests/js/e5_calls.test.js` round-trips each signal kind and rejects a tampered SDP, a signal for another call, a replayed counter, a device that isn't the bound one, a signal type that doesn't match its contents, and an SDP with no fingerprint or with a video line; it checks the call code is the same in either order and changes when a fingerprint does.

**R. Encryption (two or three phones)**

1. **Keys.** Open the new version on both phones. **Menu → Settings → Encryption devices** lists "This device".
2. **The label.** Open a DM between you: a small lock with "end-to-end encrypted" sits at the top, and a lock next to the name in the header. Send a message: it arrives with a small lock in the bubble. Reload: it still reads normally.
3. **The server can't read it.** On the Pi, from `~/tailgate`, print the newest DM row. It's `enc` and an envelope of base64 text, not your words:

   ```bash
   .venv/bin/python -c "import sqlite3; print(sqlite3.connect('data/tailgate.db').execute('select kind, substr(body,1,160) from dm_messages order by seq desc limit 1').fetchone())"
   ```
4. **Safety code.** Tap the label on both phones: the same 12 groups of 5 digits. Tap **Mark as verified** on one.
5. **Key change.** Add Orbit on a second device of one person (or remove and re-add it on the Home Screen). The other phone shows "<Name>'s security code changed" above the label (in the DM and in every group you share), and the verified mark is gone. That person's first phone shows "A new device was added to your account…" and "Your security code changed". The new device can read new messages; older ones there say "Couldn't decrypt this message".
6. **Dice and attachments.** Roll a die in the DM: it says "rolled by the server" and the label stays. Send a photo: it arrives with a lock, and the label stays.
7. **Groups.** Start a group with the other phone. The label and the header lock show once both have opened the new version. Send a message, a poll and a plan; vote and react from the other phone: the counts and reactions update on both. Print the newest group row on the Pi: it's `enc` and base64, like the DM row in step 3 (`g_messages` instead of `dm_messages`).
8. **Verify in a group.** Tap the group's label: the group info opens with **Verify** next to the other member, and the code is the same as in your DM.
9. **Joining later.** Invite a third person. Their group starts with "Messages sent before you joined aren't visible to you." and none of the earlier messages; new ones read normally.
10. **A member without keys.** Invite someone who hasn't opened the new version yet (or whose only device was removed). Once they've joined, the group says "<Name> hasn't set up encryption yet; messages can't be sent until they open the latest Orbit.", the label is gone and Send stays disabled.
11. **Reports.** Report an encrypted message from the other phone, in the DM and in the group. The admin page shows it with "Provided by the reporter".
12. **Keys survive a relaunch (iPhone Home Screen app).** Force-close Orbit (swipe it away) and reopen it, three times. **Menu → Settings → Encryption devices** still shows one "This device" entry (marked "in use here"), the same one, and the other phone's safety code with you doesn't change. Orbit never says "This device's encryption keys couldn't be loaded" here. A phone that used E1 keeps its device until its old-format keys fail to load once; then it says so, sets up new keys, and the old entry can be removed.
13. **Too many devices.** With 5 devices, a 6th says it can't send encrypted messages; removing one under **Encryption devices** and reopening fixes it.
14. **Old iOS.** On a phone older than iOS 17 Orbit shows "Update iOS to use Orbit" and nothing else.
15. **Automated checks.** `tests/test_e2ee_groups.py` covers groups, votes and reactions: plaintext text, polls, plans, votes and reactions refused (`encryption_required`); exact recipients (an extra or missing device, a removed member, a non-member's device); a non-member can't fetch keys, send, vote or react; one vote and one reaction row per person, replaced; closed polls refused; a vote's target must exist in that group; a new member's history starts at their join; the migration; and that the log never contains envelope contents. `tests/test_e2ee.py` covers bundle signatures, the 5-device limit, removing devices, `keys_for` refusing anyone who isn't in that DM, envelopes addressed to unknown or foreign devices, written for another conversation, too big or malformed, plaintext DM text being refused, the migration deleting old plaintext DM text, allowlist removal deleting devices, reporter-provided copies, and that the server's logs never contain envelope contents. The crypto itself (a round trip, tampered ciphertext, nonce, aad or wrapped key, a removed recipient entry, a signature from another device, a message replayed into another conversation, a duplicate message id) and the key-change notices (a device added to your account or theirs) are tested with Node, which has the same WebCrypto (dev only; the Python suite runs it too when `node` is installed). `tests/js/devicestore.test.js` covers device key storage: saved keys load again from a fresh module instance with the same device id and still decrypt and sign, the v2 record holds exactly its documented fields, a corrupted or mismatched record is reported as broken instead of being silently replaced, a read-back that fails stops registration, and E1 records keep working until they fail. `tests/js/e2ee_v2.test.js` adds envelope v2: round trips for every kind; a tampered signature, the wrong group, the wrong target, a vote moved to another message and an invalid choice all fail; tallies count only the newest vote per person and ignore a vote signed by someone else's device; the per-person notices (an E1 record carries over without a warning, a changed device warns); and it prints how long encrypting to 250 devices takes:

   ```bash
   node --test tests/js/e2ee.test.js tests/js/e2ee_v2.test.js tests/js/keywatch.test.js tests/js/devicestore.test.js
   ```

**S. Encrypted attachments (two phones)**

1. **Photo.** Send a photo with location on from the camera roll. It shows "Preparing…", "Encrypting & uploading …%", "Sent". On the other phone it appears blurred for a moment, then sharp and upright, with a lock. Save it and check its info: no location, no camera details.
2. **The server can't read it.** On the Pi, from `~/tailgate`, the newest chat file is random bytes, not a JPEG:

   ```bash
   ls -t /mnt/hdd/tailgate-uploads/chat | head -1 | xargs -I{} sh -c 'head -c 16 /mnt/hdd/tailgate-uploads/chat/{} | xxd'
   ```

   (use your `upload_dir`). It doesn't start with `ffd8ff` (JPEG) or contain `ftyp` (MP4).
3. **Video.** Send a video recorded with location on. The other phone shows its thumbnail; tap it to play. Save it and check its info: no location.
4. **Files.** Send a PDF: the other phone shows a card; tapping it downloads the file with its name.
5. **Voice, doodle, view once.** Send one of each. Voice plays, the doodle shows inline, and the view-once photo opens once and can't be reopened.
6. **Big video.** Send a video over 50 MB. The other phone shows "Decrypting …%" when you tap it, then plays it.
7. **Report.** Report a photo from the other phone: the sheet says your phone gives the admin the key to this one attachment. The admin page shows "Open the reported photo · key provided by the reporter", and opening it shows the photo. Dismiss the report: the link is gone.
8. **Automated checks.** `tests/test_e3_attachments.py` covers the upload protocol (owner and members only, out-of-range, oversized, short, extra and missing chunks refused, nothing after finish, quotas and the per-kind sizes at start), claiming (someone else's upload, another chat, an unfinished one or one already sent are refused, and two claims can't both succeed), unfinished uploads swept after an hour, ciphertext never served inline (with `nosniff` and a sandbox CSP), reports keeping the reporter's key only as long as the report, and the migration wiping old chat attachments while Stories and Files stay. `tests/test_part_b.py` covers view once over the encrypted path. The phone side is tested with Node: chunk round trips (empty, 1 byte, exactly 1 MiB, 1 MiB + 1, several MiB), truncation, reordering, a chunk from another attachment and a flipped final flag all failing, strict validation of the attachment message, and the MP4/MOV stripper on generated files (location and Apple keys, `moov` before `mdat`, a timecode track): no `udta`/`meta`, offsets fixed, the same duration, malformed files refused. `tests/js/jpegstrip.test.js` checks the JPEG segment filter (a Safari-style APP1 Exif, an ICC APP2, a comment and an XMP APP1 go in; only the ICC profile and the image data come out; malformed lengths and structures throw). `tests/js/photo.test.js` checks in Chromium (Playwright) that a photo with EXIF orientation and GPS comes out upright, at most 2560 px and without EXIF, also with the canvas encoder patched to add an Exif segment the way Safari's does, and that the stripped JPEG still decodes:

   ```bash
   node --test tests/js/e3_attach.test.js tests/js/mp4strip.test.js tests/js/jpegstrip.test.js
   ```

   ```bash
   node --test tests/js/photo.test.js
   ```

**T. Daily keys (two phones)**

1. **Keys published.** Open Orbit on both phones. On the Pi, from `~/tailgate`, each device has 8 back-to-back daily keys (one current, seven ahead):

   ```bash
   .venv/bin/python -c "import sqlite3, datetime as d; [print(i, d.datetime.fromtimestamp(a/1000), d.datetime.fromtimestamp(b/1000)) for i, a, b in sqlite3.connect('data/tailgate.db').execute('select device_id, not_before, not_after from prekeys order by device_id, not_before')]"
   ```

2. **Messages use them.** Send a DM: the newest row's envelope has `"v":3` and a `prekey_id` in each recipient entry (use the command in R3).
3. **No false alarms.** Use both phones over more than a day. Daily keys roll over and the safety code stays the same; nobody sees "security code changed".
4. **Stale device.** Remove all of the other person's devices except one, then leave that phone unopened for over a week (or delete its rows from `prekeys` on the Pi). Their DM says "<Name> hasn't opened Orbit in a while, so they won't see new messages until they do.", the label stays, and sending works. Open Orbit on their phone: the note goes away and new messages reach them; the one sent while they were stale doesn't.
5. **Automated checks.** `tests/test_e3_5_prekeys.py` covers the server: uploads with a bad signature, for someone else's device, with a wrong window, too far ahead, overlapping or over the limit are refused; `keys_for` and `g_keys_for` return only each device's current daily key and the server time; an envelope with a non-current daily key, a stale device or missing a fresh device is refused, all-stale still sends, v1/v2 are refused; ended daily keys are swept; removing a device or a person deletes theirs; and coming back from stale notifies partners while a top-up doesn't. `tests/js/prekeys.test.js` covers the phone: v3 round trips for every kind; a tampered daily key signature counts as missing (no fallback); a deleted key gives the "can't be decrypted on this device any more" result; the deletion schedule deletes exactly the keys 26 hours past their window; top-ups give back-to-back windows and never upload a key whose read-back failed; rotation doesn't trigger a key-change notice; and with a frozen phone clock the sender picks keys by server time:

   ```bash
   node --test tests/js/prekeys.test.js
   ```

**U. Encrypted Stories and Files, the new Menu and What's new (three phones)**

1. **The wipe.** After updating, Stories and Files are empty for everyone, and nothing is left on disk except chat attachments: `ls /mnt/hdd/tailgate-uploads/stories /mnt/hdd/tailgate-uploads/files` shows nothing.
2. **Picker.** Post a story: nobody is ticked the first time and **Post** is disabled. Tick one person and post. Next time, they're ticked already. **Everyone** ticks everyone listed. Someone you blocked (or who blocked you) isn't listed.
3. **Audience.** The person you picked sees the story and can view it; the third phone sees nothing. Share a file with **Everyone**: both other phones see it with its name; a PNG shows a preview, a PDF doesn't.
4. **Menu.** Tap your picture: a frosted sheet with your initials, nickname and "Signed in with Tailscale", then **Settings**, **What's new** (with "Version 5" and an orange dot) and **House rules**; the admin also sees **Admin** under "Admin only". The version is at the bottom.
5. **Settings.** It slides in from the right with Back and **Done**. Change your nickname and tap **Done**: it's saved. Notifications, **Encryption devices**, **Blocked people** and **What Orbit can and can't see** (this README's encryption section, as plain text) are all there.
6. **What's new.** Open it: every version has a NEW pill the first time, with its date. Go back: the orange dot is gone. Open it again: no NEW pills.
7. **Automated checks.** `tests/test_e4_shared.py` covers the server: an audience is required, at most 50, and can't include yourself, strangers, duplicates or blocked people; someone outside the audience can't list, fetch, view or see viewers (404 / not found), an audience member can't delete, the poster and the admin can; live updates go only to the audience; a later block hides it; the envelope must address exactly the audience's and the poster's current devices (a stale device left out, scope and upload bound, v1/v2 refused); plaintext uploads and the old routes are gone; story video count, quota and sizes are enforced; the picker list and the poster's keys; the E4 migration wipes stories and files (rows and disk); and `/api/changelog` parses strictly and ignores junk. `tests/js/e4_shared.test.js` covers the phone: the picker needs a choice and remembers the last one (uids only), story and file round trips, previews only for magic-byte-confirmed images, and the What's new dot and NEW pills:

   ```bash
   node --test tests/js/e4_shared.test.js
   ```

## Security notes

- User text is only ever rendered with `textContent`, never `innerHTML`.
- There's a strict CSP: `default-src 'none'`, plus scripts, styles and Socket.IO from the same origin only. There are no inline scripts and no CDNs. The Socket.IO client is vendored in `tailgate/static/vendor/`.
- Socket.IO `cors_allowed_origins` is restricted to `public_origin`. Every state change goes over Socket.IO, so a malicious website can't make a friend's browser act for them. There are no POST forms to forge.
- Rate limiting, a message length cap, and stripping of control and bidi-override characters all happen server side.
- All SQL is parameterized.
- Reactions and seen receipts are tied to their message with `ON DELETE CASCADE`, so expiry and admin deletes remove them too. A reply's quote is built when it's displayed, by looking up the original. The original's text is never copied into the reply.
- Typing pings are throttled on both sides: the client sends at most one every 2s, and the server drops anything faster than 1 per second. Reactions are rate-limited (30 per 10s) and only the fixed emoji set is accepted.
- Deletes are real `DELETE`s. SQLite runs with `secure_delete=ON` (freed pages are zeroed), the WAL is checkpointed and truncated after each delete, and `VACUUM` runs periodically and at startup.
- **Uploads are chunked ciphertext.** Every upload (chat attachments, stories, Files) goes through `/api/attach/start`, one raw `PUT` per 1 MiB chunk and `finish`, so a 1 GB file never sits in memory. Only the chunk route accepts big bodies. Everything else keeps the 64 KB limit. The old plaintext routes (`/api/files`, `/api/stories`, `/files/<id>/download`, `/files/<id>/preview`, `/stories/<id>/media`) are gone.
- **Limits are checked up front.** The size, the per-person quota (files and stories separately) and the story video count are checked at `start`, before any bytes arrive, and every chunk must be exactly the right length. Quota space is reserved for uploads in progress, so parallel uploads can't overshoot it, and uploads stop when the disk is nearly full. The video count is checked again when the story is posted.
- **Uploaded files are never processed.** The server only ever has ciphertext: no unzipping, decompressing, thumbnailing or scanning, and no Pillow or ffmpeg. Files are stored under random names in a `0700` folder. File names exist only inside the encrypted envelope.
- **Downloads are always opaque ciphertext**, served as `application/octet-stream` with `X-Content-Type-Options: nosniff` and a `default-src 'none'; sandbox` CSP. Previews and inline media exist only on the phone, after decrypting, and only for bytes that really are JPEG, PNG, GIF or WebP (and MP4/QuickTime for videos), never SVG or HTML.
- **Upload requests can't be forged** from another website: they need a custom `X-Tailgate: 1` header (which a cross-site form can't send) and an `Origin` matching `public_origin`.
- **Stories and Files are end-to-end encrypted to an audience** (Phase E4). Metadata is stripped on the phone before encrypting (the attachment pipeline: photo redraw plus the JPEG segment filter, `mp4strip.js` for videos), and if a step fails nothing is posted. The server requires an explicit audience of 1–50 people on the guest list (not yourself, no duplicates, nobody blocked either way), checks the envelope is addressed to exactly the audience's and your current devices and bound to that upload, and checks the audience again on every list, download, view, viewer list and delete, answering "not found" to anyone outside it. New stories and files are announced only to their audience (and the poster's own sockets); story notifications go only to the audience.
- **Expired uploads are deleted** by the sweeper: the bytes first, then the database rows. Every 10 minutes it also removes files on disk that no row refers to, and stale partial uploads. Note that a file deleted from an HDD is unlinked, not securely overwritten.
- View counts and the list of viewers are only ever sent to the story's poster, and only audience members can mark a story viewed.
- **What's new and the about page are text only.** `CHANGELOG.md` is read at startup by a strict parser (only `## Version N — YYYY-MM-DD` headings and `- ` bullets; anything else, bad dates, duplicates and control characters are dropped) and served as JSON at `/api/changelog`. The encryption section of this README is served as `text/plain` (`nosniff`) at `/api/about-encryption`. The phone draws both with `textContent` only (headings, bullets, **bold** and `code`; links are shown as their text), never as HTML.
- **The + menu's messages are built by the server.** Polls, plans and dice are validated (lengths, 2–6 distinct options, a strict date/time format) and stored as server-made JSON; nothing in them is ever rendered as HTML. Dice and coin results come from Python's `secrets` module, and there's no event that edits a message, so a roll can't be redone quietly. Votes are stored one row per person per choice, so one person can't vote twice. Only a poll's creator can close it. Short-fuse times are clamped between 1 minute and the normal lifetime, and the server, not the browser, sets `expires_at`. The sweeper wakes up for the next expiry, so a short-fuse message is deleted within seconds of its time.
- **Chat attachments are ciphertext only** (Phase E3). They're stripped and encrypted on the phone and uploaded in chunks as raw bodies (no multipart), with the same `X-Tailgate`/Origin check, streaming writes, disk-space check and quota (reserved at start, together with the Files tab and other uploads in progress; at most 8 uploads in flight per person). Every chunk must be in range and exactly the right length, only its owner can upload it, and nothing is accepted after `finish`. The server serves them only as `application/octet-stream` downloads (`Content-Disposition: attachment`, `nosniff`, a `default-src 'none'; sandbox` CSP), never inline, with `Range` for chunk fetches. Attachment ids are random. A DM attachment is checked against that DM's participants, and a group attachment against the group's current members, on every request (GET, HEAD and Range alike), and anyone else gets a 404. The bytes are deleted from disk when the message expires or is deleted. The page's own CSP allows `blob:` only for `img-src` and `media-src`, for the decrypted copies.
- **View-once photos are fetched with single-use tokens.** They're never served by the normal attachment URL. Opening one asks the server for a token (24 random bytes, bound to that login, valid for 60 seconds); the sender and anyone who already opened it get no token. `/v/<token>` removes the token before it does anything else, refuses HEAD and any `Range` request outright, re-checks DM participation or group membership, marks the photo opened for that person and serves its ciphertext as an opaque download with `Cache-Control: no-store`; the phone decrypts it in memory. A refresh, a second tab or a replayed URL gets a 404. When everyone it was sent to has opened it, the file is deleted from disk straight away; otherwise it goes at 24 hours. The viewer says honestly that screenshots can't be blocked, and so do the house rules.
- **Voice and doodles are checked on the phone** (the server only sees ciphertext): voice messages stop at 2 minutes, doodles are at most 2048 × 2048. The server still caps their encrypted size (10 MB and 4 MB). The microphone is allowed for this origin only (`Permissions-Policy: microphone=(self)`), and recording starts only from a tap.
- **DM extras follow the DM rules.** `dm_post`, `dm_vote`, `dm_poll_close`, `dm_viewonce_open` and DM uploads all go through the same participant check as a text DM, and their updates go only to that conversation's room.
- **DMs are checked on every request.** Every DM event (history, send, react, reply, typing, seen, report) loads the conversation and checks that the current login, re-checked against the allowlist, is one of its two people. Ids from the browser are never trusted on their own. A conversation you're not in gets the same `not_found` as one that doesn't exist, so ids can't be probed. Message, reaction, reply and read lookups are all scoped to that one conversation, so an id from another conversation does nothing.
- **DM ids aren't guessable.** Conversation ids are random 144-bit tokens, and message ids are random too. The internal sequence number is never sent to browsers, so ids don't even reveal how many DMs exist.
- **DMs are never broadcast.** Each conversation has its own Socket.IO room, which a socket joins only after the participant check. DM events go only to that room, or to the acting user's own sockets. DMs live in separate database tables, so group events can't see or touch them, even with a guessed id. Every existing broadcast was audited: none carries DM content or metadata.
- **Removal is immediate.** Before anything goes to a DM room, both people are re-checked against the allowlist, and a removed person's sockets are disconnected first. The 3-second watchdog does the same for everyone connected.
- **Groups are checked on every request.** Every group event (history, info, send, post, vote, poll close, react, typing, seen, view once, report, mute, invite, rename, remove, leave, delete) and every group upload (`X-Group` header), download and view-once fetch looks up the login's **current** membership in that group first. A group id from the browser is never trusted on its own. Non-members, invitees who haven't accepted, removed members and the server admin get the same `not_found` (or 404) as for a group that doesn't exist. Owner-only actions are also checked on the server.
- **Group ids aren't guessable,** and group message ids are random too: group ids are random 144-bit tokens, like DM conversation ids, and nothing sequential ever reaches a browser.
- **Group events only go to the group's room.** Each group has its own Socket.IO room. A socket joins it only after the membership check (on connect, on accepting an invite, on opening the group). On leaving or removal, all of that person's open sockets leave the room *before* anything else happens, so they don't receive the system line about it. Before anything is sent to a room, members no longer on the allowlist are taken out. The only things sent outside a room are to a person's own sockets: a content-free "your invites changed" nudge, and "you're out of this group".
- **Invitees see only the invite card:** the group's name and emoji, who invited them, the member count, and the invite's id and expiry. Not the group id, not the members, not messages. Declining tells nobody.
- **View-once recipients in a group** are the people who were members when it was sent (and still are). Someone who joins later can't open it.
- **The admin can't read DMs or groups.** The admin page only shows messages someone reported: a copy of that one message (for an encrypted message, the copy the reporter's phone decrypted, marked "Provided by the reporter") (text, sender, time, reporter, and whether it came from a DM or a group), with no conversation or group id or name, so it can't be used to browse one. Reports expire after 24 hours. Blocks are a safety setting and are kept until you unblock.
- DMs and groups share one per-person rate limit, so one can't be used to get around the other.
- The systemd unit runs as your user with a read-only filesystem. The only writable paths are `data/`, `allowlist.txt` and the upload folder. Files are created with `UMask=0077`.
- **The Home Screen requirement is a UX gate, not a security boundary.** The check runs in the browser (`gate.js`) and anyone can fake it. It only keeps friends on the installed app, where the layout is right, and stops a browser tab from opening the socket or loading chat data. Access is still decided only by Tailscale identity and the allowlist on the server.
- **Logins never reach other people's browsers.** Everywhere a user shows up (presence, the hello `users` map, messages, replies, reactions, seen-by, typing, DM lists and contacts, block lists, files, stories) the browser gets an opaque user id plus the display name. The id is an HMAC of the login with a secret key in `data/user_id.key`, so it's stable but can't be turned back into an email address, not even by guessing. Ids sent by a browser (to start a DM, block or unblock) only resolve to people on the guest list. Removed users aren't sent to clients. Only the admin page shows logins.
- **DM reports expire with the message.** A report's copy of a message is deleted no later than the reported message itself would have been.
- **Notifications carry no content.** The server builds every push payload from fixed constants: the title "Orbit", one of a few fixed bodies, a fixed tag, a fixed URL (`/#dms`, `/#chat` or `/#stories`, no ids) and an expiry time. No text, names, nicknames, logins, file names, story details, conversation ids or counts. The service worker also whitelists those strings, and every push it gets shows a notification (Safari revokes subscriptions that get silent pushes). So all "should this person be notified?" decisions happen on the server: never the sender, never across a block, never a removed user (their subscriptions are deleted), and not while all of the person's open Orbit windows are visible.
- **Push subscriptions can only point at real push services** (`web.push.apple.com`, `fcm.googleapis.com`, Mozilla, Windows) over HTTPS, so a subscription can't make the Pi call an internal or arbitrary URL. Endpoints and keys stay server-side and are never logged; on a 403 only the push service's reason code is logged. Sending runs on a background worker with a 5-second timeout, so a slow push service never holds up chat.
- **VAPID keys** are generated once into `data/vapid_private.pem` (`0600`) and reused across restarts. Each push's token has a configurable `sub` contact and expires 6 hours ahead.
- The service worker is served from `/sw.js` (scope `/`, `Cache-Control: no-cache`) and only handles pushes and notification taps. The CSP gains `worker-src 'self'` and nothing else.
- **Calls: the server is the referee.** `call_start` runs the DM participant check (the other person still on the guest list, no block either way), allows one call per person ("busy") and at most 5 call starts a minute per person. Every other call event names a random call id and is refused with `not_found` unless the sender is one of that call's two people. Call events are only ever sent to the two participants' own sockets, never to a room or everyone. Once a call is answered, signals are relayed only between the caller's socket and the **one** callee device that answered (the callee's other devices stop ringing). Since Phase E5 a signal is only accepted as a signed, encrypted v3 envelope (`{call, envelope}`; a plaintext signal is refused with `encryption_required`), checked like a DM message: addressed to exactly both people's current devices, from one of the sender's own devices, and naming this call's DM and id. The server reads only the envelope's signed header (the signal type and counter), never the SDP or candidates, stores nothing, and relays the envelope unchanged. Envelopes are capped at 32 KB (an SDP at 16 KB) and signals at 100 per 10 seconds per person. The caller always makes the offers (an `offer` from the callee or an `answer` from the caller is refused). A dropped socket can rejoin its call within 15 seconds only with a per-call token that was given to that device alone. A block or a removal ends a call immediately.
- **Call audio never goes phone to phone.** Both phones use `iceTransportPolicy: "relay"`, so their only candidates are coturn's relay addresses on fivepi's Tailscale IP and no home or cellular IP is ever shared. coturn listens only on that IP (`listening-ip`/`relay-ip`), and its `denied-peer-ip` rules block every private and special range and then every address there is, except `allowed-peer-ip` = fivepi's own Tailscale IP (where the other phone's relay address is). So it relays call audio between two Orbit users and nothing else: it can't be used to reach the home LAN, the tailnet or the internet (SSRF). On top of that, an nftables table (`deploy/orbit-turn.nft`, loaded at boot) lets coturn's own packets reach that IP only on the relay ports 49160-49200, because `allowed-peer-ip` is by address and would otherwise let the relay reach any UDP port on the Pi. It has small quotas (20 sessions, 4 per user), no TLS (Tailscale already encrypts everything), no CLI, and doesn't log credentials.
- **No fixed TURN password.** coturn uses `use-auth-secret`: Orbit mints credentials as username `<unix expiry>:<random id>` and password `base64(HMAC-SHA1(secret, username))`, valid for 1 hour. They're sent only in socket events to the two participants of an answered call (never in the page HTML or the hello payload), and the random id means coturn's log doesn't say who called. The secret lives in `/etc/turnserver-secret`, `/etc/turnserver.conf` (both `root:turnserver 0640`) and `config.toml` (`0600`), never in the repo. `turn_host` must be a Tailscale address (`100.64.0.0/10`) or Orbit refuses to start.
- **Calls use the microphone only after a tap** on Call or Accept, and every way a call ends stops the microphone and closes the connection. Remote audio plays through a plain `<audio>` element. The page's CSP and `Permissions-Policy` are unchanged (WebRTC isn't governed by `connect-src`, and `microphone=(self)` was already there for voice messages).
- **Messages, polls, plans, votes, reactions, attachments, stories and files are end-to-end encrypted**, with WebCrypto only (X25519, Ed25519, HKDF-SHA-256, AES-256-GCM), with private keys stored in IndexedDB as PKCS#8 bytes and used only as non-extractable keys imported from them (read back and checked before a device is registered; a record that can't be loaded is reported, never silently replaced). If X25519 or Ed25519 is missing, the app doesn't start ("Update iOS to use Orbit"); it never falls back to weaker crypto, and a chat where someone has no keys can't send at all. The server checks device bundle signatures, keeps at most 5 devices per person, answers `keys_for` only for a participant of that DM and `g_keys_for` only for a member of that group, refuses plaintext, and checks each envelope's shape and exact recipients without reading it. New messages are wrapped to signed daily keys that phones delete 26 hours after their window ends (with the default lifetime; only while Orbit runs), never to the permanent key; the server checks each daily key's signature and window and accepts only envelope v3; since E4 phones also refuse to open v1/v2, so the permanent X25519 key is never used to decrypt. Envelope contents are never logged; the key directory logs only "a device was added/removed". See "End-to-end encryption" for exactly what the server still sees, and for the limit that matters most: the server delivers the app's code.
- **The calls switch is on the server.** With `[calls] enabled = false`, `call_start`, `call_accept`, `call_turn` and `call_resume` are refused with `calls_disabled` and no TURN credentials are minted; hiding a button isn't the check.
- The server is Werkzeug's threaded server. That's fine for a handful of friends on localhost behind `tailscale serve`, and it keeps the dependencies small. You'll see a "development server" notice in the log.

## Project layout

```
tailgate/
  __main__.py      entry point (python -m tailgate)
  app.py           routes, identity gate, Socket.IO events, expiry sweeper, /api/changelog and /api/about-encryption
  docs.py          strict CHANGELOG.md parser and the README's encryption section for the about page
  config.py        config.toml + env vars (stdlib tomllib)
  allowlist.py     allowlist file, hot-reloaded, comment-preserving edits
  rules.py         house rules: tiny, safe Markdown → plain-text blocks
  identity.py      Tailscale header parsing (incl. RFC 2047 names) and the Orbit Bot check (admin login + X-Orbit-Bot token hash)
  db.py            SQLite schema + queries
  dms.py           direct messages: participant checks, per-conversation rooms, block, report, expiry
  groups.py        invite-only groups: membership checks, per-group rooms, invites, owner controls, system lines, expiry
  e2ee.py          the key directory (device bundles, signature check, 5 per person), daily keys (prekeys_upload), keys_for, g_keys_for, audience_keys_for, shared_sender_keys, envelope shape checks (incl. a story's or file's exact audience)
  calls.py         1:1 voice calls: call state, signaling relay, TURN credentials, ring timeout, reconnect grace, DM log lines
  extras.py        the + menu's polls, plans, dice and short fuse: validation, server-side rolls
  push.py          web push: VAPID keys, who gets notified (server-side), zero-content payloads, background sender
  keys.py          secret files in the data dir (0600, created once) and the opaque user ids
  uploads.py       upload folder, disk checks, orphan cleanup
  uploads_api.py   encrypted uploads (start/chunk/finish) for chat attachments, stories and files; stories and files with their audience (picker, posting, lists, ciphertext, views, deletes); view-once tokens and reported attachments
  templates/       index (chats, DMs, stories, files, rules card), admin, gate (not invited / no identity)
  static/          css, js (gate.js, app.js, push.js, sw.js, e2ee.js, media-prep.js, mp4strip.js, attach.js, attach-worker.js, devicestore.js, prekeystore.js, devices.js, keywatch.js, secure.js, dms.js, groups.js, sharedcore.js, shared.js, files.js, stories.js, plus.js, calls.js, ui.js, admin.js), sounds/ring.wav, PWA manifest, icons (icon.svg and icon-maskable.svg are the sources), vendored socket.io
                   gate.js runs first: Home Screen check, install page, WebCrypto check ("Update iOS"), debug panel; it loads the chat scripts only in the app
                   e2ee.js is the encryption (WebCrypto only), devicestore.js saves, reads back and checks this device's keys (record format v2), prekeystore.js plans, saves, checks and deletes its daily keys, devices.js registers them, tops up daily keys and keeps the key directory cache, keywatch.js spots key changes per person, secure.js encrypts and decrypts for the DM and group views (label, notices, votes, reactions); attach.js prepares, encrypts, uploads and decrypts attachments, with media-prep.js (photo redraw, JPEG segment filter, magic bytes), mp4strip.js (MP4/MOV metadata filter) and attach-worker.js (the Worker: photos, videos, OPFS); shared.js is the audience picker and encrypts/decrypts stories and files (sharedcore.js: the picker's rules, preview gating and What's new logic, tested in Node); ui.js draws the chat header, the Menu sheet, Settings and What's new
rules.example.md   default house rules (copy to rules.md)
CHANGELOG.md       what changed in each version, in plain words (shown in What's new)
tests/             unit tests: end-to-end encryption (key directory, daily keys, keys_for, envelopes, groups, votes, reactions, migrations, logs; tests/js/*.test.js for the crypto, run with Node); push payloads never contain user content; calls (forged requests, busy, blocks, TURN credentials, signaling); groups (forged requests, invites, limits, owner handoff, deletion); the + menu (incl. forged DM requests); encrypted attachments (upload protocol, claiming, sweeping, serving, reports, migration; tests/js for the chunk format, the MP4/MOV stripper and the photo redraw); view once; encrypted stories and files with an audience, the E4 wipe and the changelog parser (tests/js/e4_shared.test.js for the picker, round trips, previews and What's new); Orbit Bot's identity and limits (test_bot.py) and its Python crypto against the real e2ee.js under Node, its daily-key store and its metadata checks (test_orbit_bot.py)
tools/orbit-bot/   Orbit Bot: an end-to-end encrypted test user in Python (orbit_bot/crypto.py is the Python port of e2ee.js, store.py its device and daily keys, media.py its attachment checks, bot.py the rest), its README, requirements and systemd unit (deploy/orbit-bot.service)
tailgate.service   systemd unit template
deploy/coturn.conf the coturn (TURN relay) config for calls; the Tailscale IP and secret are filled in at install
deploy/coturn-override.conf  systemd drop-in: start coturn after tailscaled, restart on failure
deploy/orbit-turn.nft        nftables table: coturn may reach fivepi's Tailscale IP only on its relay ports
```

## Contributing

- Keep every README command on a single line.
- **Every phase adds a `CHANGELOG.md` entry**: a `## Version N — YYYY-MM-DD` heading (N one higher than the last, newest first) and plain-language `- ` bullets for friends, no jargon. The server reads it at startup (a malformed entry is skipped), and What's new shows it with a NEW pill and an orange dot until each phone has seen it.
- Run the tests before pushing: `python -m unittest discover -s tests` (it also runs the Node tests in `tests/js`).

## Icons

`tailgate/static/icons/icon.svg` ("Friends": three overlapping circles and a small orange dot on a charcoal `#1C1C1E` rounded square, 180×180) is the source for the app icon and the favicon. `icon-192.png` and `icon-512.png` were rendered from it with a headless browser; `apple-touch-icon.png` (180px) is the same art on a square background, since iOS rounds the corners itself. `icon-maskable.svg` is the same art at 80% on a full-bleed background, so it stays inside Android's safe zone; `icon-maskable-192.png` and `icon-maskable-512.png` come from it. iOS caches Home Screen icons: after changing the icon, people have to remove Orbit from their Home Screen and add it again. If you change an SVG, re-export its sizes with any SVG tool (Inkscape, a browser, etc.).
