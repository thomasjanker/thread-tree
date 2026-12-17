"""Everything Thread Tree knows about Matter, for the Matter page: the sources, the fabrics, every device and the
Matter hosts of the LAN that are no Thread device seen here. All of it is read passively (matter.py, mdns.py)."""

from __future__ import annotations

from . import behavior as B
from . import matter
from .engine import Engine


def _device(raw, n: dict | None, findings: list[dict], now: float) -> dict:
    b = raw.behavior or {}
    sd = b.get("matter_sd")
    txt = (sd or {}).get("txt", {})
    instances = [{"fabric": i.split("-")[0], "node": i.split("-")[1], "ts": ts} for i, ts in matter.live_instances(sd, now)]
    return {
        "id": raw.id, "name": n["name"] if n else None, "rloc16": n["rloc16"] if n else None, "ext": raw.ext,
        "role": n["role"] if n else None, "online": bool(n and n["online"]), "placeholder": bool(n and n.get("placeholder")),
        "host": (sd or {}).get("host"), "instances": instances,
        "sii": txt.get("sii"), "sai": txt.get("sai"), "sat": txt.get("sat"), "icd": txt.get("icd"),
        "vp": txt.get("vp"), "dn": txt.get("dn"), "txt": txt,
        "commissionable": (sd or {}).get("commissionable"),
        "source": (sd or {}).get("source"), "ts": (sd or {}).get("ts"),
        "traffic": b.get("matter"),
        "poll_usual": B.usual_interval(b), "csl": bool(b.get("csl")),
        "slow_poll": any(f["code"] == "matter_slow_poll" for f in findings),
        "srp_host": (b.get("srp") or {}).get("host"),
    }


def matter_report(engine: Engine, snap: dict, analysis: dict, now: float) -> dict:
    """{'scan', 'summary', 'fabrics', 'devices', 'lan'}: devices with Matter DNS-SD records or Matter traffic."""
    with engine.lock:
        devices = []
        for nid, raw in engine.nodes.items():
            b = raw.behavior or {}
            if not b.get("matter_sd") and not b.get("matter"):
                continue
            findings = analysis["nodes"].get(nid, {}).get("findings", [])
            devices.append(_device(raw, snap["nodes"].get(nid), findings, now))
        lan = dict(engine.matter_lan)
        lan["others"] = [dict(o, fabrics=sorted({i.split("-")[0] for i in o["instances"]})) for o in lan["others"]]
        srp_last = max((d["ts"] for d in devices if d["source"] == "srp" and d["ts"]), default=None)
    devices.sort(key=lambda d: ((d["name"] or "").lower() or "\uffff", d["id"]))

    fabrics: dict[str, dict] = {}
    for d in devices:
        for inst in d["instances"]:
            f = fabrics.setdefault(inst["fabric"], {"id": inst["fabric"], "devices": {}, "last": 0.0})
            f["devices"].setdefault(d["id"], []).append(inst["node"])
            f["last"] = max(f["last"], inst["ts"])
    fabric_list = [{"id": f["id"], "last": f["last"],
                    "devices": [{"id": did, "nodes": sorted(nodes)} for did, nodes in sorted(f["devices"].items())]}
                   for f in sorted(fabrics.values(), key=lambda f: (-len(f["devices"]), f["id"]))]

    summary = {
        "devices": len(devices),
        "with_records": sum(1 for d in devices if d["host"] or d["instances"]),
        "with_traffic": sum(1 for d in devices if d["traffic"]),
        "fabrics": len(fabric_list),
        "pairing_mode": sum(1 for d in devices if d["commissionable"]) + sum(1 for o in lan["others"] if o["commissionable"]),
        "slow_poll": sum(1 for d in devices if d["slow_poll"]),
        "lan_hosts": len(lan["others"]),
    }
    scan = {"mdns_interval": lan["interval"], "mdns_last": lan["ts"], "mdns_error": lan["error"],
            "mdns_answers": lan["answers"], "srp_last": srp_last}
    return {"generated": now, "scan": scan, "summary": summary, "fabrics": fabric_list, "devices": devices,
            "lan": lan["others"]}
