import os, pathlib, sys, tempfile
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "scripts"))
import gak_apply

def _plan(tmp, content="v1\n", verify=None, irreversible=False):
    f = os.path.join(tmp, "a.conf")
    step = {"id": "s1", "title_fa": "تست", "irreversible": irreversible,
            "files": [{"path": f, "content": content}]}
    if verify:
        step["verify_contains"] = {f: verify}
    return {"steps": [step]}, f

def test_dry_run_changes_nothing():
    with tempfile.TemporaryDirectory() as tmp:
        data, f = _plan(tmp)
        p = gak_apply.plan(data)
        assert p["steps"][0]["action"] == "apply" and not os.path.exists(f)

def test_apply_then_idempotent_skip():
    with tempfile.TemporaryDirectory() as tmp:
        data, f = _plan(tmp)
        out, code = gak_apply.apply(data, snap_root=tmp)
        assert code == 0 and open(f).read() == "v1\n"
        out2, code2 = gak_apply.apply(data, snap_root=tmp)
        assert code2 == 0 and out2["applied"] == []  # idempotent

def test_verify_failure_rolls_back():
    with tempfile.TemporaryDirectory() as tmp:
        data, f = _plan(tmp, content="new\n", verify="NOT-THERE")
        open(f, "w").write("old\n")
        out, code = gak_apply.apply(data, snap_root=tmp)
        assert code == 2 and out["rolled_back"] and open(f).read() == "old\n"

def test_irreversible_refused_without_confirm():
    with tempfile.TemporaryDirectory() as tmp:
        data, f = _plan(tmp, irreversible=True)
        out, code = gak_apply.apply(data, snap_root=tmp)
        assert code == 3 and not os.path.exists(f)
        out, code = gak_apply.apply(data, yes_irreversible=True, snap_root=tmp)
        assert code == 0 and os.path.exists(f)

if __name__ == "__main__":
    for n, fn in sorted(globals().items()):
        if n.startswith("test_"):
            fn(); print("PASS", n)
    print("ALL APPLY TESTS PASSED")
