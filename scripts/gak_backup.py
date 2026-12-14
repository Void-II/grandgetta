#!/usr/bin/env python3
"""Full backup / verify / restore for Grandgetta — built for free servers
that can vanish overnight. One archive holds panel DB, configs, certs,
Tor/MTProto/DNS settings and the summary; a manifest with SHA-256 per file
is verified before any restore. Optional AES-256 encryption (openssl,
passphrase ONLY from env GAK_BACKUP_PASSPHRASE — never argv, never chat).

  gak_backup.py create  [--out DIR|FILE] [--include PATH ...] [--encrypt] [--keep N]
  gak_backup.py verify  ARCHIVE
  gak_backup.py restore ARCHIVE [--target-prefix DIR] [--dry-run] [--yes]
  gak_backup.py list    [DIR]

Restore safety: checksums verified first, path-traversal entries rejected,
a pre-restore safety snapshot of overwritten files is taken automatically,
--dry-run shows exactly what would change. Move a dead free server to a new
one: install panel -> restore archive -> health check. Users, volumes,
expiries and subscription links survive because the panel DB is inside.
"""
import argparse, hashlib, json, os, shutil, socket, subprocess, sys, tarfile, tempfile, time

DEFAULT_PATHS = ["/etc/x-ui", "/etc/gak-panel", "/etc/tor/torrc",
                 "/etc/haproxy", "/root/gak-panel-summary.txt",
                 os.path.expanduser("~/.gak-panel")]
MANIFEST = "gak-manifest.json"

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    return h.hexdigest()

def collect(paths):
    files = []
    for p in paths:
        if os.path.isfile(p): files.append(p)
        elif os.path.isdir(p):
            for root, dirs, names in os.walk(p):
                dirs[:] = [d for d in dirs if d not in ("__pycache__", ".git")]
                for n in names:
                    fp = os.path.join(root, n)
                    if os.path.isfile(fp) and not os.path.islink(fp): files.append(fp)
    return sorted(set(files))

def create(out, includes, encrypt, keep):
    paths = includes or [p for p in DEFAULT_PATHS if os.path.exists(p)]
    files = collect(paths)
    if not files:
        print("❌ nothing to back up (no panel files found). Use --include.", file=sys.stderr); return 1
    stamp = time.strftime("%Y%m%d-%H%M%S")
    if out and (out.endswith(".tar.gz") or out.endswith(".tgz")):
        archive = out
    else:
        outdir = out or os.path.expanduser("~/gak-backups")
        os.makedirs(outdir, exist_ok=True)
        archive = os.path.join(outdir, f"gak-backup-{stamp}.tar.gz")
    manifest = {"created": stamp, "host": socket.gethostname(),
                "tool": "gak_backup.py", "files": []}
    with tarfile.open(archive, "w:gz") as tar:
        for fp in files:
            arc = fp.lstrip("/")
            manifest["files"].append({"path": fp, "arc": arc,
                                      "sha256": sha256(fp), "size": os.path.getsize(fp)})
            tar.add(fp, arcname=arc)
        data = json.dumps(manifest, ensure_ascii=False, indent=2).encode()
        info = tarfile.TarInfo(MANIFEST); info.size = len(data); info.mode = 0o600
        import io; tar.addfile(info, io.BytesIO(data))
    os.chmod(archive, 0o600)
    final = archive
    if encrypt:
        final = _encrypt(archive)
        if not final: return 1
        os.remove(archive)
    print(f"✅ backup: {final}  ({len(files)} files, {os.path.getsize(final)//1024} KB)")
    print("   ⚠️ copy it OFF this server now (free servers die without warning).")
    if keep and os.path.isdir(os.path.dirname(final) or "."):
        _prune(os.path.dirname(final) or ".", keep)
    return 0

def _passphrase():
    pw = os.environ.get("GAK_BACKUP_PASSPHRASE", "")
    if not pw:
        print("❌ set GAK_BACKUP_PASSPHRASE in env (never in chat/argv)", file=sys.stderr)
    return pw

def _encrypt(path):
    if not _passphrase() or not shutil.which("openssl"):
        print("❌ openssl or passphrase missing", file=sys.stderr); return None
    out = path + ".enc"
    r = subprocess.run(["openssl","enc","-aes-256-cbc","-pbkdf2","-salt",
                        "-in",path,"-out",out,"-pass","env:GAK_BACKUP_PASSPHRASE"],
                       capture_output=True)
    if r.returncode: print("❌ encryption failed", file=sys.stderr); return None
    os.chmod(out, 0o600); return out

def _decrypt(path):
    if not _passphrase(): return None
    tmp = tempfile.mktemp(suffix=".tar.gz")
    r = subprocess.run(["openssl","enc","-d","-aes-256-cbc","-pbkdf2",
                        "-in",path,"-out",tmp,"-pass","env:GAK_BACKUP_PASSPHRASE"],
                       capture_output=True)
    if r.returncode:
        print("❌ decryption failed (wrong passphrase?)", file=sys.stderr); return None
    return tmp

def _open_archive(path):
    """Return (tar_path, cleanup) handling .enc transparently."""
    if path.endswith(".enc"):
        tmp = _decrypt(path)
        return (tmp, True) if tmp else (None, False)
    return path, False

def read_manifest(tar):
    try:
        m = tar.extractfile(MANIFEST)
        return json.loads(m.read().decode()) if m else None
    except Exception:
        return None

def verify(path, quiet=False):
    tar_path, cleanup = _open_archive(path)
    if not tar_path: return 1
    try:
        with tarfile.open(tar_path, "r:gz") as tar:
            man = read_manifest(tar)
            if not man:
                print("❌ no manifest — not a Gak backup", file=sys.stderr); return 1
            bad = []
            for entry in man["files"]:
                f = tar.extractfile(entry["arc"])
                if f is None: bad.append(entry["arc"] + " (missing)"); continue
                h = hashlib.sha256()
                for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
                if h.hexdigest() != entry["sha256"]: bad.append(entry["arc"])
            if bad:
                print(f"❌ checksum mismatch: {bad}", file=sys.stderr); return 1
            if not quiet:
                print(f"✅ verified: {len(man['files'])} files, created {man['created']} on {man['host']}")
            return 0
    except Exception as e:
        print(f"❌ unreadable archive: {e}", file=sys.stderr); return 1
    finally:
        if cleanup: os.remove(tar_path)

def _safe_target(arc, prefix):
    dest = os.path.normpath(os.path.join(prefix, arc))
    if not dest.startswith(os.path.normpath(prefix) + os.sep):
        raise ValueError(f"unsafe path in archive: {arc}")
    return dest

def restore(path, prefix, dry_run, yes):
    if verify(path, quiet=True) != 0:
        print("❌ refusing to restore an unverified archive", file=sys.stderr); return 1
    tar_path, cleanup = _open_archive(path)
    try:
        with tarfile.open(tar_path, "r:gz") as tar:
            man = read_manifest(tar)
            plan = []
            for entry in man["files"]:
                dest = _safe_target(entry["arc"], prefix)
                plan.append((entry, dest, os.path.exists(dest)))
            print(f"Restore plan ({len(plan)} files -> {prefix}):")
            for entry, dest, exists in plan:
                print(f"  {'overwrite' if exists else 'create   '} {dest}")
            if dry_run:
                print("dry-run: nothing changed."); return 0
            if not yes:
                print("Re-run with --yes to apply (agent: confirm with the user first).")
                return 2
            # safety snapshot of what we are about to overwrite
            overwritten = [d for _, d, e in plan if e]
            if overwritten:
                snap = os.path.expanduser(f"~/gak-backups/pre-restore-{time.strftime('%Y%m%d-%H%M%S')}.tar.gz")
                os.makedirs(os.path.dirname(snap), exist_ok=True)
                with tarfile.open(snap, "w:gz") as st:
                    for d in overwritten: st.add(d, arcname=d.lstrip("/"))
                print(f"🛟 safety snapshot: {snap}")
            for entry, dest, _ in plan:
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                src = tar.extractfile(entry["arc"])
                with open(dest, "wb") as out: shutil.copyfileobj(src, out)
                os.chmod(dest, 0o600 if any(k in dest for k in (".db",".env","key","summary")) else 0o644)
            print("✅ restored. Next: restart services + health check "
                  "(gakctl.sh restart && gakctl.sh health). Subscription links stay the same "
                  "if domain/IP in configs still match this server.")
            return 0
    finally:
        if cleanup and tar_path and os.path.exists(tar_path): os.remove(tar_path)

def _prune(outdir, keep):
    backs = sorted([os.path.join(outdir, f) for f in os.listdir(outdir)
                    if f.startswith("gak-backup-")], key=os.path.getmtime, reverse=True)
    for old in backs[keep:]:
        os.remove(old); print(f"   pruned old backup {os.path.basename(old)}")

def list_backups(outdir):
    outdir = outdir or os.path.expanduser("~/gak-backups")
    if not os.path.isdir(outdir):
        print(f"no backups in {outdir}"); return 0
    for f in sorted(os.listdir(outdir), reverse=True):
        p = os.path.join(outdir, f)
        print(f"{f}  {os.path.getsize(p)//1024} KB")
    return 0

if __name__ == "__main__":
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create"); c.add_argument("--out"); c.add_argument("--include", nargs="*")
    c.add_argument("--encrypt", action="store_true"); c.add_argument("--keep", type=int, default=7)
    v = sub.add_parser("verify"); v.add_argument("archive")
    r = sub.add_parser("restore"); r.add_argument("archive")
    r.add_argument("--target-prefix", default="/"); r.add_argument("--dry-run", action="store_true")
    r.add_argument("--yes", action="store_true")
    l = sub.add_parser("list"); l.add_argument("dir", nargs="?")
    a = ap.parse_args()
    if a.cmd == "create": sys.exit(create(a.out, a.include, a.encrypt, a.keep))
    if a.cmd == "verify": sys.exit(verify(a.archive))
    if a.cmd == "restore": sys.exit(restore(a.archive, a.target_prefix, a.dry_run, a.yes))
    if a.cmd == "list": sys.exit(list_backups(a.dir))
