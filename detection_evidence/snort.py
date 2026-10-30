"""Import the explicit Snort 3 alert_json subset documented in docs/adapters.md."""
from __future__ import annotations
import ipaddress
import json
import math
import re
from datetime import datetime, timezone
from pathlib import Path
from .core import InputError, identifier, iso, read_jsonl, text


def normalise_snort(path: Path, asset_field: str) -> list[dict]:
    if asset_field not in {"src_addr", "dst_addr"}:
        raise InputError("asset_field must be src_addr or dst_addr")
    output = []
    for number, row in enumerate(read_jsonl(path), 1):
        label = f"{path.name}:record {number}"
        seconds = row.get("seconds")
        if isinstance(seconds, bool) or not isinstance(seconds, (int, float)):
            raise InputError(f"{label}: numeric epoch 'seconds' required; timestamp without a year is not guessed")
        try:
            if not math.isfinite(seconds) or seconds < 0:
                raise ValueError("invalid epoch")
            moment = datetime.fromtimestamp(seconds, timezone.utc)
        except (ValueError, OverflowError, OSError) as exc:
            raise InputError(f"{label}: invalid epoch seconds") from exc
        rule = text(row.get("rule"), label + ":rule")
        match = re.fullmatch(r"(\d+):(\d+):(\d+)", rule)
        if not match:
            raise InputError(f"{label}: require full GID:SID:REV rule identifier")
        rule = identifier(":".join(str(int(v)) for v in match.groups()), label + ":rule")
        raw_address = text(row.get(asset_field), label + ":" + asset_field)
        try:
            address = str(ipaddress.ip_address(raw_address))
        except ValueError as exc:
            raise InputError(f"{label}: valid {asset_field} IP address required") from exc
        output.append({"alert_id": f"snort-{number:06d}", "timestamp": iso(moment), "asset_id": address, "rule_id": rule, "message": text(row.get("msg", ""), label + ":msg", empty=True)})
    return output


def save_jsonl(rows: list[dict], output: Path) -> None:
    # Exclusive creation prevents accidental loss of existing evidence.
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("x", encoding="utf-8", newline="\n") as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, allow_nan=False) + "\n")
