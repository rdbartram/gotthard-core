"""JSON transport for the Rust KAT tests using the CI Python standard library."""
import json
from pathlib import Path
import sys


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate vector field")
    return obj


path = Path(sys.argv[2])
deterministic = sys.argv[3] == "true"
if sys.argv[1] == "read":
    doc = json.loads(path.read_bytes(), object_pairs_hook=unique)
    assert set(doc) == {"deterministic", "cases"}
    assert doc["deterministic"] is deterministic
    for case, fields in doc["cases"].items():
        assert fields
        for key, value in fields.items():
            if key == "plaintext_gen":
                assert set(value) == {"pattern", "len"} and type(value["len"]) is int
                assert isinstance(value["pattern"], str)
                value = f'{value["pattern"]} {value["len"]}'
            elif key == "ciphertext_len":
                assert type(value) is int
                value = str(value)
            assert all(isinstance(s, str) and not any(c in s for c in "\t\r\n")
                       for s in (case, key, value))
            print(case, key, value, sep="\t")
else:
    cases = {}
    for line in sys.stdin:
        case, key, value = line.rstrip("\n").split("\t")
        if key == "plaintext_gen":
            pattern, length = value.split()
            value = {"pattern": pattern, "len": int(length)}
        elif key == "ciphertext_len":
            value = int(value)
        cases.setdefault(case, {})[key] = value
    doc = {"deterministic": deterministic, "cases": cases}
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
