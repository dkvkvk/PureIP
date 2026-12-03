import json
from pathlib import Path


def fixture(name):
    path = Path(__file__).with_name("fixtures") / (name + ".json")
    return json.loads(path.read_text(encoding="utf-8"))
