#!/usr/bin/env python3
"""Tests: server probe profiles/access modes + backup/restore roundtrip."""
import os, sys, tarfile, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import server_probe as sp
import gak_backup as gb

fails = []
def check(name, cond):
    print(("PASS " if cond else "FAIL ") + name)
    if not cond: fails.append(name)

# profiles
check("nano profile", sp.profile_for(512, 5000) == "nano")
check("micro profile", sp.profile_for(1024, 5000) == "micro")
check("small profile", sp.profile_for(2048, 9000) == "small")
check("medium profile", sp.profile_for(8192, 9000) == "medium")
check("tiny disk forces nano", sp.profile_for(8192, 500) == "nano")
# access modes
check("root mode", sp.access_mode(0, False, True) == "root")
check("sudo mode", sp.access_mode(1000, True, False) == "sudo")
check("user mode", sp.access_mode(1000, False, False) == "user")
# feature matrix honesty
nano = sp.feature_matrix("nano", "root", True)
check("nano tor off", nano["tor_exit"].startswith("off"))
check("nano checker 30m", "30" in nano["checker"])
user = sp.feature_matrix("small", "user", False)
check("user bbr off honest", "needs root" in user["bbr_sysctl"])
check("user high ports", ">1024" in user["ports"])
check("user pidfile supervisor", "pidfile" in user["systemd_service"])
check("no-udp honest", "off" in sp.feature_matrix("small", "root", True, udp_ok=False)["hysteria2_udp"])
r = sp.probe()
check("probe shape", all(k in r for k in ("access_mode","profile","features","next_step","honest_limits")))

# backup roundtrip
with tempfile.TemporaryDirectory() as td:
    src = os.path.join(td, "etc", "x-ui"); os.makedirs(src)
    with open(os.path.join(src, "x-ui.db"), "wb") as f: f.write(b"fake-db" * 100)
    with open(os.path.join(src, "config.json"), "w") as f: f.write("{}")
    out = os.path.join(td, "backups")
    check("create", gb.create(out, [src], encrypt=False, keep=7) == 0)
    arc = os.path.join(out, os.listdir(out)[0])
    check("verify ok", gb.verify(arc, quiet=True) == 0)
    target = os.path.join(td, "restored")
    check("restore dry-run", gb.restore(arc, target, dry_run=True, yes=False) == 0
          and not os.path.exists(target))
    check("restore needs yes", gb.restore(arc, target, dry_run=False, yes=False) == 2)
    check("restore yes", gb.restore(arc, target, dry_run=False, yes=True) == 0)
    restored_db = None
    for root, _, names in os.walk(target):
        if "x-ui.db" in names: restored_db = os.path.join(root, "x-ui.db")
    check("db restored identical", restored_db and open(restored_db,"rb").read() == b"fake-db"*100)
    # tamper detection: rebuild archive with changed file, same manifest
    bad = os.path.join(td, "bad.tar.gz")
    with tarfile.open(arc) as t: members = {m.name: t.extractfile(m).read() for m in t.getmembers() if m.isfile()}
    with tarfile.open(bad, "w:gz") as t:
        import io
        for name, data in members.items():
            if name.endswith("x-ui.db"): data = b"tampered"
            info = tarfile.TarInfo(name); info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    check("tamper detected", gb.verify(bad, quiet=True) == 1)
    check("restore refuses tampered", gb.restore(bad, target, dry_run=True, yes=True) == 1)
    # encryption roundtrip (if openssl present)
    if gb.shutil.which("openssl"):
        os.environ["GAK_BACKUP_PASSPHRASE"] = "test-pass-123"
        check("create encrypted", gb.create(out, [src], encrypt=True, keep=7) == 0)
        enc = [os.path.join(out, f) for f in os.listdir(out) if f.endswith(".enc")]
        check("encrypted exists", len(enc) == 1)
        check("verify encrypted", gb.verify(enc[0], quiet=True) == 0)
        os.environ["GAK_BACKUP_PASSPHRASE"] = "wrong"
        check("wrong passphrase fails", gb.verify(enc[0], quiet=True) == 1)
        del os.environ["GAK_BACKUP_PASSPHRASE"]

print(f"\n{len(fails)} failures" if fails else "\nALL FREE-SERVER TESTS PASSED")
sys.exit(1 if fails else 0)
