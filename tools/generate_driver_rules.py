"""Compile the reviewed JSON into a static table. Standard library only; no network."""
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
source = ROOT / "rules/drivers.json"
data = json.loads(source.read_text(encoding="utf-8"))
assert data["schema"] == 1
seen = set()
rows = []
for rule in data["rules"]:
    assert re.fullmatch("[0-9a-f]{64}", rule["sha256"]) and rule["sha256"] not in seen
    assert rule["kind"] in ("vulnerable", "malicious")
    assert rule["source"].startswith("https://github.com/magicsword-io/LOLDrivers/blob/" + data["upstream_commit"] + "/yaml/")
    seen.add(rule["sha256"])
    rows.append("    {" + ",".join(json.dumps(rule[key], ensure_ascii=True) for key in ("sha256", "id", "name", "kind", "source")) + "},")
result = """// Generated from rules/drivers.json by tools/generate_driver_rules.py.
// Derived from LOLDrivers contributors (Apache-2.0); selected metadata only.
// JSON-SHA256: %s
#pragma once
#include <array>
namespace scanner {
inline constexpr char kDriverRuleVersion[] = %s;
inline constexpr std::array<DriverHashRule, %d> kDriverHashRules{{
%s
}};
}
""" % (hashlib.sha256(source.read_bytes()).hexdigest(), json.dumps(data["version"]), len(rows), "\n".join(rows))
output = ROOT / "src/scanner/DriverRules.generated.hpp"
if "--check" in sys.argv:
    assert output.read_text(encoding="utf-8") == result, "Regenerate driver rules before building"
    print(f"PASS {len(rows)} compiled driver rules exactly match reviewed JSON")
else:
    output.write_text(result, encoding="utf-8")
    print(f"Generated {len(rows)} driver rules")
