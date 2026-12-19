# Complete tutorial: free Altare server + install Grandgetta

Written for total beginners. Follow it step by step; at the end you have a
real free Linux server with Grandgetta installed on it.

## What you get

Altare **Always Free**: 4 GiB memory, 125% CPU, 15 GiB disk, 1 server slot,
no card required. The Grandgetta panel uses about 3.3 MB RAM, so almost the
whole server stays free for the VPN and your users.

![Altare Always Free plan](images/altare/pricing.svg)

> Plans: https://altare.gg/en/pricing
> Honest note: Altare's dedicated VPS is paid; the free real-Linux option is
> the **Ubuntu Sandbox** — a real Linux with root SSH inside the free slot.

## Step 1: Sign up

![Step 1 sign up](images/altare/step1-signup.svg)

1. Go to https://console.altare.gg and create an account (email + password).
2. Verify your email (confirmation link in your inbox).
3. Open the console; you should see your Default team on Always Free.

## Step 1.5: Link Discord

Altare requires linking a Discord account:
in the console open account/team settings, click **Link Discord**, sign in and approve.
No Discord account? Create one free at discord.com first. Never use fake details.

## Step 2: Mobile verification (unlocks free hosting)

![Step 2 mobile verify](images/altare/step2-mobile-verify.svg)

Free hosting stays locked until your phone is linked:

1. Open https://console.altare.gg/verify-phone
2. Scan the QR code with your phone.
3. Download and install the Altare app from that page.
4. Sign in inside the app and tap **Link this phone**.
5. Back in the console, refresh Apps; **+ Create app** becomes active.

Do not delete the app; verification is tied to it and deleting it may
re-lock hosting. (A paid plan also unlocks it, but that needs a card and
is not required.)

## Step 3: Create the server (Ubuntu sandbox)

![Step 3 create server](images/altare/step3-create-sandbox.svg)

1. In the console: **Apps -> + Create app**
2. Choose **Ubuntu 24.04 Sandbox** (real Linux, root SSH).
3. Name it, e.g. `grandgetta`.
4. Keep the recommended location (e.g. Los Angeles).
5. Full free resources: 4 GiB RAM, 125% CPU, 15 GiB disk.

## Step 4: SSH key (instead of a root password)

![Step 4 SSH key](images/altare/step4-ssh-key.svg)

The create form wants a root password or an SSH key. A key is safer:

1. Create a key on your computer if you have none: `ssh-keygen -t ed25519`
2. Copy the **public** key: `cat ~/.ssh/id_ed25519.pub`
   (it starts with `ssh-ed25519`).
3. Paste that one line into the Altare form. No root password needed.
4. **Never** paste the private key (`id_ed25519` without `.pub`) anywhere.

Click **Create** and wait for the server to start. Take the SSH address
and port from that server's page in the console.

## Step 5: Connect and install Grandgetta (one command)

![Step 5 install](images/altare/step5-install.svg)

```bash
ssh root@YOUR-SERVER-ADDRESS
curl -fsSL grandgetta.xmx.lat/i|bash
```

That is all. The installer auto-detects root/no-root and architecture,
verifies checksums, and prints the panel URL at the end. Open the panel,
answer the goal question (personal/team/seller/...), and create users.

![Grandgetta site](../../../assets/screenshot.svg)

Site and guides: https://grandgetta.xmx.lat (Iran) —
https://grandgetta.pages.dev (global mirror).

## Let your agent do it for you

If you have an AI agent (like Muse), you do not have to click everything.
Give your agent this prompt:

```text
Create my Altare account (console.altare.gg) and get the free server:
Always Free plan, Ubuntu 24.04 Sandbox, named grandgetta, full free
resources. Take the password only through a secure entry box, never in
chat. I will do the mobile verification on my phone myself; you do the
rest. Add your own SSH public key, then SSH in and run:
curl -fsSL grandgetta.xmx.lat/i|bash
Report the panel URL and server status at the end. Never pay or enter a card.
```

Safety rules: password only in a secure box/vault, never in chat; no fake
details; if the site demands a card, stop that path.

## Quick troubleshooting

- **No/locked Create app button:** mobile verification (step 2) is not done.
- **Continue is greyed out:** the SSH public key was not pasted completely.
- **SSH does not connect:** re-check address/port in the console; server must be running.
- **Install stopped midway:** run the same one command again; it is safe to repeat.

## Sandbox mode (no systemd, one port)
The Altare sandbox has no systemd and one public port. Grandgetta runs directly:
```bash
GG_PORT=<allocated-port> GG_BIN=./grandgetta scripts/altare-sandbox.sh start
scripts/altare-sandbox.sh status
scripts/altare-sandbox.sh stop
```
Reach the panel on that port, or via SSH tunnel:
```bash
ssh -L 8787:127.0.0.1:<port> root@<node>.altare.global -p <ssh-port>
```
