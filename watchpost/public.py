"""Aggregate-only pulse for the signed-out live landing (SIEM_PUBLIC_DEMO=1).

Counts, fictional city names from the synthetic geo table, rule ids from the shipped rule set, and a
graph reduced to node type, severity and incident number. Never an IP address, username, hostname,
event message or alert title: the landing is public.
"""

import threading
import time

from . import geo, graph, queries

CACHE_SECONDS = 5.0
ARC_LIMIT = 8
HQ_ADDRESS = "10.0.0.10"  # the protected site the demo data attacks; geo maps it to the HQ city

_RANK = {name: rank for rank, name in queries.RANK_SEVERITY.items()}
_cache = {}
_lock = threading.Lock()


def _city(ip):
    """A fictional source city, or None for unknown and internal addresses."""
    loc = geo.locate(ip)
    if loc is None or geo.is_internal(ip):
        return None
    return loc


def _incident_by_city(conn):
    """Which incident each source city mostly feeds, by evidence events."""
    best = {}
    for row in conn.execute(
            "SELECT ia.incident_id AS incident, e.src_ip AS ip, COUNT(*) AS n FROM incident_alerts ia"
            " JOIN alert_events ae ON ae.alert_id = ia.alert_id JOIN events e ON e.id = ae.event_id"
            " WHERE e.src_ip IS NOT NULL AND e.src_ip != '' GROUP BY ia.incident_id, e.src_ip"):
        loc = _city(row["ip"])
        if loc is None:
            continue
        current = best.get(loc["city"])
        if current is None or row["n"] > current[1] or (row["n"] == current[1] and row["incident"] > current[0]):
            best[loc["city"]] = (row["incident"], row["n"])
    return {city: incident for city, (incident, _) in best.items()}


def _arcs(summary, incidents):
    cities = {}
    for source in summary["attackers"]:
        loc = _city(source["ip"])
        if loc is None:
            continue
        row = cities.setdefault(loc["city"], {"city": loc["city"], "lat": loc["lat"], "lon": loc["lon"],
                                              "count": 0, "severity": "info"})
        row["count"] += int(source["events"] or 0)
        if _RANK.get(source["max_severity"], 0) > _RANK.get(row["severity"], 0):
            row["severity"] = source["max_severity"]
    for row in cities.values():
        row["incident"] = incidents.get(row["city"])
    ranked = sorted(cities.values(), key=lambda r: (-r["count"], r["city"]))
    return ranked[:ARC_LIMIT]


def _graph(conn):
    snap = graph.snapshot(conn)
    incident_of = {}
    for edge in snap["edges"]:
        if edge["type"] == "membership":
            incident_of[edge["source"]] = snap["nodes"][edge["target"]]["ref"]
    nodes = []
    for node in snap["nodes"]:
        kind = node["type"]
        item = {"type": kind}
        if kind == "incident":
            item["incident"] = node["ref"]
        elif kind == "alert":
            item["incident"] = incident_of.get(node["id"])
        if node.get("severity"):
            item["severity"] = node["severity"]
        if kind == "src_ip":
            loc = _city(node["label"])
            if loc is not None:
                item["city"] = loc["city"]
        nodes.append(item)
    edges = [[e["source"], e["target"], e["type"]] for e in snap["edges"]]
    return {"nodes": nodes, "edges": edges}


def _latest(conn, incidents_by_city):
    row = conn.execute(
        "SELECT a.id, a.rule_id, a.severity, a.last_seen, ia.incident_id FROM alerts a"
        " LEFT JOIN incident_alerts ia ON ia.alert_id = a.id ORDER BY a.last_seen DESC, a.id DESC LIMIT 1").fetchone()
    if row is None:
        return None
    city = None
    for ev in conn.execute(
            "SELECT e.src_ip FROM alert_events ae JOIN events e ON e.id = ae.event_id"
            " WHERE ae.alert_id = ? AND e.src_ip IS NOT NULL ORDER BY ae.event_id DESC LIMIT 16", (row["id"],)):
        loc = _city(ev["src_ip"])
        if loc is not None:
            city = loc["city"]
            break
    return {"rule": row["rule_id"], "severity": row["severity"], "city": city,
            "incident": row["incident_id"] if row["incident_id"] is not None else incidents_by_city.get(city),
            "ts": row["last_seen"]}


def build(conn, replay_minutes=0, replaying=False):
    summary = queries.dashboard(conn)
    incidents = _incident_by_city(conn)
    hq = geo.locate(HQ_ADDRESS)
    per_minute = summary["events_per_minute"]
    open_incidents = conn.execute("SELECT COUNT(*) FROM incidents WHERE status != 'resolved'").fetchone()[0]
    return {
        "live": True,
        "replaying": bool(replaying),
        "replay_minutes": replay_minutes,
        "updated": summary["generated_at"],
        "kpis": {
            "open": summary["alerts_open"] + summary["alerts_investigating"],
            "critical": summary["alerts_critical_open"],
            "incidents": open_incidents,
            "events": summary["events_total"],
            "events_per_min": per_minute[-1]["count"] if per_minute else 0,
        },
        "hq": {"name": hq["city"], "lat": hq["lat"], "lon": hq["lon"]},
        "arcs": _arcs(summary, incidents),
        "latest": _latest(conn, incidents),
        "graph": _graph(conn),
    }


def pulse(conn, config, replaying=False):
    """The cached pulse for this database. At most one rebuild per CACHE_SECONDS."""
    key = config.db_path
    now = time.monotonic()
    with _lock:
        hit = _cache.get(key)
        if hit and now - hit[0] < CACHE_SECONDS:
            return hit[1]
    data = build(conn, config.demo_loop_minutes, replaying)
    with _lock:
        _cache[key] = (now, data)
    return data


def clear_cache():
    with _lock:
        _cache.clear()
