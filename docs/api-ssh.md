# SSH API (`gak-api`)

Automation API over SSH only — nothing is exposed to the web. It
reuses the exact panel logic (same validators, fail-closed
routing, sleep/wake, inbound rollback, sandbox sync), so CLI and
panel can never diverge. The panel process does **not** need to be
running; state files are the source of truth and mutations sync
sing-box exactly like panel POSTs. Sandbox env (ports, host,
restart command) is read from `~/.gak-panel/services.conf`.

```bash
~/.gak-panel/bin/gak-api help
~/.gak-panel/bin/gak-api status
# identical: ~/.gak-panel/bin/grandgetta api status
```

Every command prints **one JSON object** to stdout. Errors print
`{"ok":false,"error":"...","code":400}` and exit nonzero
(`1` operation failed, `2` usage). Success exits `0`.
Secrets (WireGuard keys, passwords, inbound private keys) are
masked in `list`/`get`; `--secrets` explicitly includes them —
treat that output like a backup file.

Root detection: `--root DIR`, `$GAK_ROOT`, `$GAK_HOME/ui`,
`~/.gak-panel/ui`, `./ui`.

## Commands

| Command | Notes |
|---|---|
| `status` / `health` | version, sandbox, counts, active outbound, traffic, `services` snapshot (panel/singbox running+pid from pidfiles, stopped flag) |
| `logs [--which panel\|singbox\|events] [--lines N]` | tail `logs/panel.log` / `logs/singbox.log` / `logs/panel-events.log`; default `panel`, 200 lines, max 2000; `{ok,which,path,exists,lines:[...]}`; missing file = `exists:false`, empty lines, `note` (not an error) |
| `services <restart\|stop\|start> [panel\|singbox\|all]` | default target `all`. singbox = exact panel logic (stopped flag + script). panel/all via `gak_user_mode.sh`: `all stop` = nuclear-stop, `all restart` = nuclear-restart, `all start` = plain start (no sweep-kill). Anything stopping the panel runs **detached** (`scheduled:true`, output → `logs/services.log`) so the API response is never eaten; poll `services status` |
| `update [--check]` | one-click reinstall from `Void-II/grandgetta` main, **detached** (own process group, SIGHUP ignored; survives panel/singbox restart + SSH disconnect). Installer env rebuilt from `services.conf`: `GAK_ENGINE_PORT`→`GG_PORT`, `GAK_PUBLIC_HOST`→`GAK_HOST`, `GAK_SANDBOX=1` if sandbox, `GAK_REPO=Void-II/grandgetta`, `GAK_REPO_REF=main`, `GAK_ALLOW_UNVERIFIED=1`. Missing port/host = structured 400 (never guessed); already running = 409. Returns `{ok,scheduled:true,version,engine_port,public_host,sandbox,update:{...},detail}` immediately |
| `update --check` | no side effects: `{ok,version,engine_port,public_host,sandbox,update:{running,pid,started_at,finished_at,exit_code,log_tail:[...last 50 of logs/update.log]}}` from `~/.gak-panel/update-state.json`; `running` = unfinished + wrapper pid alive |
| `cloudflared status` | Cloudflare Tunnel reverse proxy for a WS inbound: `{ok,enabled,running,pid,mode,hostname,url,target_port,version,pinned_version,binary_present,has_token,token,ws_inbounds:[{port,protocol,name}],stopped_flag}`; token masked as `__SAVED__` unless `--secrets` |
| `cloudflared enable|disable|restart` / `cloudflared set --stdin '{...}'` | config `{mode:"quick"|"token",token,hostname,target_port}` (partial; blank/`__SAVED__` token keeps stored, `clear_token:true` wipes). Target must be an enabled `*-ws` inbound port (0 = first WS inbound). Quick: no account, `*.trycloudflare.com` URL parsed into status (changes per restart). Token: dashboard tunnel token + hostname; set dashboard ingress to `https://localhost:<target_port>` with No TLS Verify (origin WS inbound is TLS self-signed; quick mode does the same via `--url https://127.0.0.1:<port> --no-tls-verify`). Binary: official cloudflared pinned + SHA-256 verified into `~/.gak-panel/bin` on first enable. Managed service: pidfile/log `logs/cloudflared.log`, autostart + crash backoff, nuclear stop/start includes it. While running with a known hostname, subs gain `· CF` variants of the target WS configs (`<hostname>:443`, valid edge TLS, no insecure flags) in plain/base64/singbox/clash |
| `sub-settings get` | `{ok,settings:{host,port,sni,fingerprint,flow,remark_template,format,default_outbound_id,variant_snis,variant_fingerprints},effective_host,effective_port,effective_sni}` |
| `sub-settings set [--host H] [--port P] [--sni H] [--fingerprint F] [--flow F] [--remark-template T] [--format base64\|plain\|singbox\|clash] [--default-outbound-id ID] [--variant-snis a,b] [--variant-fingerprints a,b]` | partial update, exact panel validation/save (`ui/sub-settings.json`); invalid = 400, no partial save; unknown field = 400. Empty string clears host/sni/flow/variants/default outbound; `remark_template` may be empty (link remarks fall back to outbound name; max 1000 chars), `--port 0` = auto, `--fingerprint ""` resets to `chrome`; `sing-box` accepted, stored as `singbox`. `--stdin`/`--json` partial object also accepted. Defaults: host/sni `""`, port `0`, fingerprint `chrome`, flow `xtls-rprx-vision`, remark_template `Grandgetta-{user}`, format `base64` |
| `services status` | `{ok,version,services:{panel:{running,pid,stopped_flag},singbox:{...},stopped:[...]}}` |
| `users list` | full public records (no token hashes) |
| `users get <name>` | |
| `users add --name N [--days D] [--volume-gb G] [--uuid U] [--outbound-id ID] [--sub-outbounds id1,id2,...] [--sub-enabled true\|false] [--disabled]` | returns `token` once + `uuid` |
| `users edit <name> [--days D] [--expiry-unix T] [--volume-gb G] [--used-bytes B] [--reset-used] [--disabled true\|false] [--uuid U] [--regen-uuid] [--outbound-id ID] [--sub-outbounds ...] [--sub-enabled ...] [--regen-token]` | `--days 0` = never expires; `--regen-token` returns new `sub_path` |
| `users remove <name>` | |
| `outbounds list` | masked secrets, health, sleep state, metrics |
| `outbounds get <id\|name> [--secrets]` | |
| `outbounds create --name N --type direct\|socks\|http\|warp\|tor\|psiphon\|firefox\|wireguard\|vless\|vmess\|trojan\|shadowsocks\|hysteria2\|tuic\|anytls [--host H --port P] [--username U --password PW] [--region DE] [--wg-config-file F] [--sleep-after-minutes M] [--enabled true\|false]` | tor region = exit country, psiphon region = tunnel region. VLESS: `--server H --port P --uuid U [--security none\|tls\|reality] [--transport tcp\|ws\|grpc] [--flow xtls-rprx-vision] [--sni H] [--fingerprint chrome] [--public-key PBK] [--short-id SID] [--path /ws] [--service-name S] [--ws-host H]` (defaults security=tls, transport=tcp, sni=server, fingerprint=chrome, path=/ws, service=grpc; reality requires public_key; vision requires tcp+tls/reality). `list` masks `uuid` (`has_uuid:true`); `get --secrets`/export carry full record; blank uuid/public_key on edit = kept |
| `outbounds edit <id> [create flags]` | partial; blank secrets kept |
| `outbounds remove\|test\|activate\|sleep\|wake <id>` | activate unhealthy = error + fail-closed block, never silent direct |
| `outbounds toggle <id> [--enabled true\|false]` | |
| `outbounds warp-register [--name N]` | free WARP registration |
| `outbounds export --secrets` | backup JSON incl. secrets/rules/assignments |
| `outbounds import --file F \| --stdin \| --text '...'` | share links / base64 subscription / Xray JSON / sing-box JSON / backup JSON; append-only, exact duplicates skipped, name collisions renamed, per-item `imported`/`skipped` report, errors never echo secrets. Supported links: `vless:// vmess://` (query + classic base64-JSON) `trojan:// ss://` (SIP002 + legacy, incl. SS2022) `socks:// socks5:// http:// https:// hysteria2:// hy2:// tuic:// anytls:// awg:// wg:// amneziawg:// wireguard://` + WG `.conf` blocks. Xray: full config/single/array, vless/vmess/trojan/shadowsocks/socks/http/wireguard, freedom→direct, streamSettings tcp/ws/grpc/httpupgrade/xhttp + tls/reality/none (flat and vnext/servers settings). VLESS encryption other than `none` and xhttp transport import and run via a managed pinned Xray-core helper (authenticated loopback SOCKS, TCP+UDP, fail-closed; see docs/en/altare.md v1.6.1). Skipped with reasons (never silently dropped): kcp/quic/h2, TCP header camouflage, ss `plugin=`, hysteria2 port hopping, dialerProxy/detour chaining, blackhole, selector/urltest, dns outbound, routing/balancer sections, reality without public key. Unknown link params are kept in `extra` and re-exported. `pinSHA256` is stored/re-exported but sing-box cannot enforce a certificate-fingerprint pin (its pin is SPKI-based): a pinned self-signed server connects with `insecure` — SPKI `certificate_public_key_sha256` from sing-box import IS enforced. Hysteria2/TUIC are UDP: health is "not exit-tested yet" until `test` proves egress; failures fail closed, never direct |
| `outbounds link <id\|name>` | canonical share link built from the full stored record (contains the secret — SSH only); types without a link form return a plain reason |
| multi-profile WireGuard | `create`/`edit --stdin` with `{"name":"Proton","type":"wireguard","profiles":[{"name":"NL-1","wg_config":"<conf>"},{"name":"DE-1","wg_config":"<conf>"}]}` (max 32; single `wg_config` still works). sing-box gets one endpoint per profile (`out-<id>-p1..pN`) + a `urltest` group on the outbound tag (30s interval, tolerance 50, `interrupt_exist_connections:false`): each new connection uses the fastest-pinging alive profile and keeps that exit IP for its whole life; after it ends the next connection re-picks. `list` rows carry `profile_count` + `profile_names` (no secrets); `get --secrets` returns `profiles:[{name,wg_config}]`; `wg_config` mirrors profile 1. `test` returns status JSON plus `test_ok` and `test:{ok,method:"clash-delay"|"exit-test",profiles:[{name,tag,ok,delay_ms,exit_ip,error}]}` |
| AmneziaWG profiles (v1.5.0) | A profile whose `.conf` carries AWG params (Jc/Jmin/Jmax/S1-S4/H1-H4/I1-I5, AWG 3.x HeaderProtectionKey/timings/RandomTrailers/DisableCookies) is an AWG profile, mixed freely with plain WG profiles in one outbound. Anywhere a `wg_config` is accepted (`--wg-config`, `--wg-config-file`, `profiles[]`, `append_profiles[]`, backup import) an `awg://`/`wg://`/`amneziawg://`/`wireguard://` link also works — query dialect (incl. Throne `private_key`/`enable_amnezia` and Shadowrocket `publicKey`/`privateKey`/`ip`/`obfs`) or base64/base64url-of-`.conf`; several links one-per-line expand to several profiles. `list` rows carry `awg_profile_count` and `profiles[].awg`. Each AWG profile runs a pinned SHA-256-verified wireproxy-awg helper on loopback SOCKS (ports in `awg_ports`, aligned with profiles); sing-box urltests helpers with plain endpoints. Helper SOCKS is TCP-only: UDP for AWG-only outbound users is blocked in routing, never direct. `test` ensures helpers first and fails with the real handshake/log error when no AWG profile establishes |
| saved/append profiles (warp/wireguard/firefox) | Edit `profiles` is always the **full** list: an entry with `wg_config:"__SAVED__"` or `""` keeps the stored config exactly, matched by name first, else by same index (rename-by-index works; unnamed keeps the stored name); no stored match = 400 naming `profiles[i]`, nothing stored. A stored profile omitted from the list is removed. (`profiles:[]` = omitted, i.e. keep existing — it does not clear.) Append without resending existing: edit payload `{"append_profiles":[{"name":"FR-1","wg_config":"<conf>"}]}` (e.g. `outbounds edit <id> --stdin`) appends to the existing profiles without touching them; new configs are validated, duplicate names dedupe with a ` (2)` suffix, unnamed entries become `profile-<position>`, and the 32-profile total cap is enforced (400, nothing stored on any error). `"__SAVED__"`/empty inside `append_profiles` is a 400 naming `append_profiles[i]` — appended profiles must carry a real config. On create, `append_profiles` alone acts as `profiles`; if both `profiles` and `append_profiles` are sent, `profiles` applies first, then the append (deduped/capped against the result). Without `profiles`, a real single `wg_config` paste still replaces the base before appending; `"__SAVED__"`/blank top-level `wg_config` keeps existing. After any edit/append, top-level `wg_config` mirrors the first profile's config |
| `inbounds list` / `inbounds get <id\|name> [--secrets]` | |
| `inbounds create --name N --protocol vless-reality\|vless-ws\|vless-grpc\|vmess-ws\|vmess-tcp\|trojan\|shadowsocks\|anytls\|hysteria2\|tuic --port P [--sni H] [--path /ws] [--service-name S] [--enabled ...] [--in-sub ...]` | port = Altare allocation port; conflicts/SSH-port refused with holder named; failed sync reverts. VMess: alterId 0, users sync like VLESS, `vmess://` base64-JSON links; vmess-ws is TLS (pinned), vmess-tcp plain |
| cert pinning | TLS inbounds (vless-ws/grpc, vmess-ws, trojan, anytls, hysteria2, tuic) use a persisted self-signed cert (`etc/certs/<id>.crt`, reused across restarts/reinstalls). Subs pin it instead of `allowInsecure`: vless/trojan links carry `pinSHA256=<sha256-hex>`, vmess JSON carries `pinSHA256`, sing-box sub embeds `tls.certificate` PEM with `insecure:false`, Clash sets `skip-cert-verify:false` + `fingerprint:` (colon hex). AnyTLS/Hysteria2/TUIC share links have no standard pin parameter, so they keep `insecure=1` alongside `pinSHA256` (their sing-box/Clash entries are pinned). `inbounds list` rows carry `cert_fingerprint` + `cert_pinned` |
| `inbounds edit <id> [--name N] [--port P] [--sni H] ...` | |
| `inbounds remove\|enable\|disable <id>` | primary Reality: disable only |
| `sub fetch <name\|uuid\|token> [--format base64\|plain\|singbox\|clash]` | `{ok,user,format,links,body}`; ineligible user = error 403 |
| `sub check <name\|uuid\|token>` | eligible/expired/disabled, days left, remaining bytes, link count, `uuid_sub_path` |

Any create/edit also accepts `--json '<obj>'` (merged under flags)
or `--stdin` (JSON object on stdin) for full panel-API fields —
the stable machine interface if flags ever lag the panel.

Emoji (and any Unicode) in outbound/user/inbound names and in
`remark_template` is supported end to end: names roundtrip exact
in JSON (max 64 chars, control chars rejected), internal ids and
sing-box tags stay ASCII (`🇳🇱 Proton ⚡` → id `proton`, tag
`out-proton`; emoji-only names fall back to `outbound`/`inbound`
plus a numeric suffix). Share-link remarks are percent-encoded
UTF-8 in the `#fragment` and decode back to the exact remark;
sing-box tags and Clash names carry the emoji verbatim.

Sub-outbound cap: the old **max 16** per user (and 64 links per
sub) is gone; only a 512 sanity bound remains.

## Examples

```bash
# SSH one-liners
ssh root@<node>.altare.global -p <ssh-port> \
  '~/.gak-panel/bin/gak-api users add --name ali --days 30 --volume-gb 100'
ssh root@<node>.altare.global -p <ssh-port> \
  '~/.gak-panel/bin/gak-api sub fetch ali --format plain'
ssh root@<node>.altare.global -p <ssh-port> \
  '~/.gak-panel/bin/gak-api outbounds create --name PS-DE --type psiphon --region DE'
ssh root@<node>.altare.global -p <ssh-port> \
  '~/.gak-panel/bin/gak-api logs --which singbox --lines 100'
ssh root@<node>.altare.global -p <ssh-port> \
  '~/.gak-panel/bin/gak-api services restart all'   # detached; then poll services status
ssh root@<node>.altare.global -p <ssh-port> \
  '~/.gak-panel/bin/gak-api update'            # detached reinstall; poll update --check
ssh root@<node>.altare.global -p <ssh-port> \
  '~/.gak-panel/bin/gak-api sub-settings set --format singbox --sni www.microsoft.com'
```

GitHub Actions (example only — no workflow ships in this repo;
store the SSH key/host/port as repo secrets):

```yaml
- name: Add user via SSH API
  env:
    SSH_KEY: ${{ secrets.SANDBOX_SSH_KEY }}
  run: |
    install -m 600 /dev/null key && printf '%s' "$SSH_KEY" > key
    ssh -i key -o StrictHostKeyChecking=accept-new \
      root@${{ secrets.SANDBOX_HOST }} -p ${{ secrets.SANDBOX_SSH_PORT }} \
      '~/.gak-panel/bin/gak-api users add --name ci-user --days 7 --volume-gb 10'
```

Vercel panel later: call from a server-side function only (never
the browser), SSH key in an env var, e.g. with `ssh2`:
connect → `exec("~/.gak-panel/bin/gak-api users list")` → parse
the single JSON object from stdout; nonzero exit = `error` field.
