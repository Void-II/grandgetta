import sys, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent.parent / "scripts"))
from intake import recommend

def test_free_personal_is_economic():
    r = recommend(0, 5, True, False, "personal", [])
    assert r["profile"] == "economic" and r["version"] == "v1"
    assert any("حذف" in x for x in r["risks_fa"])

def test_selling_profile_and_risks():
    r = recommend(20, 100, True, True, "selling", ["irancell"])
    assert r["profile"] == "selling"
    assert any("abuse" in x for x in r["risks_fa"])

def test_no_root_warns():
    r = recommend(0, 3, False, False, "family", ["mokhaberat"])
    assert any("بدون روت" in x for x in r["risks_fa"])
    assert any("carriers-full" in x for x in r["next_steps_fa"])

def test_budget_antifilter():
    assert recommend(15, 10, True, True, "personal", [])["profile"] == "antifilter"

def test_cost_estimate_and_budget_warning():
    r = recommend(2, 50, True, True, "selling", [], country="NL",
                  volume_gb=500, ram_mb=512, clean_ip=False, risk="low")
    assert r["estimated_monthly_usd"]["min"] >= 10
    assert r["budget_warnings_fa"]  # budget below band + RAM warning
    assert any("CDN" in x for x in r["risks_fa"])  # dirty IP
    assert any("NL" in x for x in r["next_steps_fa"])

if __name__ == "__main__":
    for n, f in sorted(globals().items()):
        if n.startswith("test_"): f(); print("ok", n)
    print("ALL INTAKE TESTS PASSED")
