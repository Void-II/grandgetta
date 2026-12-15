# Grandgetta v1 — License: fully free for everyone

Created by **Gak** — ![Gak](assets/gak.png)

Persian version: [LICENSE.fa.md](LICENSE.fa.md)

## Everything is free
Grandgetta is free for **everyone**: personal, family, commercial and selling —
no paid tier, no Pro, no per-server fee, no user cap from us.
Anyone may install it, use it, modify it and redistribute it.

The only request (not a paid condition): keep the name Gak as creator and the
"Powered by Grandgetta" line on the subscription page so others can find it.

## Factual note about the core
The core is based on MHSanaei/3x-ui and is published under **GPL-3.0**;
attribution to the original project must stay: https://github.com/MHSanaei/3x-ui
The Grandgetta layer itself (UI, agent, scripts, docs) is also free.

## Grandgetta's own license

Grandgetta itself (Rust core, scripts, UI, docs in this repository) is
licensed under **GPL-3.0-or-later** — the full text is in
[LICENSE](LICENSE), and `rust/Cargo.toml` declares the same
`GPL-3.0-or-later`. There is no MIT licensing anywhere in this project;
any older release note saying otherwise was a mistake.

## Third-party components (their own licenses)

Grandgetta orchestrates external tools; it does not relicense them.
When the installer fetches them, their upstream licenses apply:

- **MHSanaei/3x-ui** (optional root panel core) — GPL-3.0.
- **Xray-core** (bundled by 3x-ui) — MPL-2.0.
- **sing-box** (no-root / nano core, downloaded from SagerNet) — GPL-3.0.
- **Tor** (optional multilayer exit) — BSD-3-Clause.
- **mtg** (optional MTProto proxy) — MIT (upstream 9seconds/mtg).
- **dnsproxy** (optional encrypted DNS, AdGuard) — GPL-3.0.
- **Vazirmatn font** (UI) — SIL Open Font License 1.1.

Keeping the Gak credit / "Powered by Grandgetta" remains a request,
not an extra license condition.
