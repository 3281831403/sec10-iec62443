"""IEC 62443 zone certification: zone targets, component security levels,
conduit protocol and direction rules and the staged certification.

A certification walks ``inventoried -> zoned -> evaluated -> certified -> reported``.
"""

from __future__ import annotations

import copy
import string

STAGES = ("inventoried", "zoned", "evaluated", "certified", "reported")
PROTOCOLS = ("modbus", "opcua", "https")
DIRECTIONS = ("in", "out", "both")
REASONS = ("gap", "protocol", "direction")
MAX_COMPONENTS = 6
MAX_CONDUITS = 4
MAX_SL = 4
AUDIT_EVENTS = ("zoned", "evaluated", "certified", "reported")

_LOWER = set(string.ascii_lowercase)
_SLUG = _LOWER | set(string.digits) | {"-"}


def _slug(text, minimum, maximum, what):
    if not isinstance(text, str) or not minimum <= len(text) <= maximum:
        raise ValueError("%s must be %d to %d characters" % (what, minimum, maximum))
    if text[0] not in _LOWER:
        raise ValueError("%s must start with a letter" % what)
    if text[-1] == "-":
        raise ValueError("%s may not end with a dash" % what)
    if any(char not in _SLUG for char in text):
        raise ValueError("%s characters are not allowed" % what)
    return text


def _integer(value, minimum, maximum, what):
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("%s must be an integer" % what)
    if not minimum <= value <= maximum:
        raise ValueError("%s must be %d to %d" % (what, minimum, maximum))
    return value


def parse_zone(raw):
    """Validate one security zone."""
    if not isinstance(raw, dict):
        raise ValueError("zones are mappings")
    if set(raw) - {"name", "target_sl", "protocols"}:
        raise ValueError("zone has unknown fields")
    name = _slug(raw.get("name"), 3, 16, "zone name")
    target_sl = _integer(raw.get("target_sl"), 1, MAX_SL, "target level")
    raw_protocols = raw.get("protocols")
    if not isinstance(raw_protocols, (list, tuple)) or not 1 <= len(raw_protocols) <= 3:
        raise ValueError("zones allow one to three protocols")
    protocols = []
    for item in raw_protocols:
        if item not in PROTOCOLS:
            raise ValueError("protocol is not supported")
        if item in protocols:
            raise ValueError("protocols must be unique")
        protocols.append(item)
    return {"name": name, "target_sl": target_sl, "protocols": protocols}


def parse_component(raw):
    """Validate one automation component inside a zone."""
    if not isinstance(raw, dict):
        raise ValueError("components are mappings")
    if set(raw) - {"id", "zone", "sl", "criticality"}:
        raise ValueError("component has unknown fields")
    component_id = _slug(raw.get("id"), 4, 24, "component id")
    zone = _slug(raw.get("zone"), 3, 16, "zone name")
    sl = _integer(raw.get("sl"), 1, MAX_SL, "security level")
    criticality = _integer(raw.get("criticality"), 1, 3, "criticality")
    return {"id": component_id, "zone": zone, "sl": sl, "criticality": criticality}


def parse_conduit(raw):
    """Validate one conduit between two zones."""
    if not isinstance(raw, dict):
        raise ValueError("conduits are mappings")
    if set(raw) - {"from", "to", "protocol", "direction"}:
        raise ValueError("conduit has unknown fields")
    source = _slug(raw.get("from"), 3, 16, "zone name")
    target = _slug(raw.get("to"), 3, 16, "zone name")
    if source == target:
        raise ValueError("conduits join two different zones")
    protocol = raw.get("protocol")
    if protocol not in PROTOCOLS:
        raise ValueError("protocol is not supported")
    direction = raw.get("direction")
    if direction not in DIRECTIONS:
        raise ValueError("direction is not supported")
    return {"from": source, "to": target, "protocol": protocol, "direction": direction}


def evaluate_zone(zone, components):
    """Compute the achieved level of a zone as the weakest component."""
    if not isinstance(zone, dict) or "target_sl" not in zone:
        raise ValueError("zones must be parsed before evaluation")
    if not isinstance(components, (list, tuple)) or not 1 <= len(components) <= MAX_COMPONENTS:
        raise ValueError("zones hold one to six components")
    for component in components:
        if component["zone"] != zone["name"]:
            raise ValueError("components must belong to their zone")
    achieved = min(component["sl"] for component in components)
    gap = max(0, zone["target_sl"] - achieved)
    return {
        "name": zone["name"],
        "achieved": achieved,
        "target_sl": zone["target_sl"],
        "gap": gap,
        "compliant": achieved >= zone["target_sl"],
    }


def certify_zone(zone, components, conduits):
    """Check level, protocol and direction for one zone and its conduits."""
    evaluation = evaluate_zone(zone, components)
    if not isinstance(conduits, (list, tuple)) or len(conduits) > MAX_CONDUITS:
        raise ValueError("zones carry zero to four conduits")
    reasons = []
    if not evaluation["compliant"]:
        reasons.append("gap")
    allowed = zone["protocols"]
    protocols_ok = True
    directions_ok = True
    for conduit in conduits:
        inbound = conduit["to"] == zone["name"]
        outbound = conduit["from"] == zone["name"]
        if not inbound and not outbound:
            raise ValueError("conduits must touch the zone")
        if conduit["protocol"] not in allowed:
            protocols_ok = False
        if inbound and conduit["direction"] not in ("in", "both"):
            directions_ok = False
        if outbound and conduit["direction"] not in ("out", "both"):
            directions_ok = False
    if not protocols_ok:
        reasons.append("protocol")
    if not directions_ok:
        reasons.append("direction")
    ordered = [reason for reason in REASONS if reason in reasons]
    return {
        "name": zone["name"],
        "achieved": evaluation["achieved"],
        "gap": evaluation["gap"],
        "certified": not ordered,
        "reasons": ordered,
    }


def open_certification(zone, components, conduits):
    """Open a certification in the inventoried stage."""
    if not isinstance(zone, dict) or not isinstance(components, (list, tuple)):
        raise ValueError("certifications take a zone and its components")
    if not isinstance(conduits, (list, tuple)):
        raise ValueError("certifications take a conduit list")
    return {
        "stage": "inventoried",
        "input_zone": copy.deepcopy(zone),
        "input_components": copy.deepcopy(list(components)),
        "input_conduits": copy.deepcopy(list(conduits)),
        "zone": None,
        "components": None,
        "conduits": None,
        "evaluation": None,
        "verdict": None,
        "audit": None,
        "report": None,
    }


def advance_certification(session, stage):
    """Move a certification exactly one stage forward and return the new session."""
    if not isinstance(session, dict) or session.get("stage") not in STAGES:
        raise ValueError("session must be a live certification")
    if not isinstance(stage, str) or stage not in STAGES:
        raise ValueError("unknown stage")
    current = STAGES.index(session["stage"])
    target = STAGES.index(stage)
    if target != current + 1:
        raise ValueError("certifications advance one stage at a time")
    state = copy.deepcopy(session)
    if stage == "zoned":
        state["zone"] = parse_zone(state["input_zone"])
        state["components"] = [parse_component(item) for item in state["input_components"]]
        state["conduits"] = [parse_conduit(item) for item in state["input_conduits"]]
        identifiers = [component["id"] for component in state["components"]]
        if len(identifiers) != len(set(identifiers)):
            raise ValueError("component ids must be unique within a zone")
    elif stage == "evaluated":
        if state["zone"] is None:
            raise ValueError("zones must be parsed before evaluation")
        state["evaluation"] = evaluate_zone(state["zone"], state["components"])
    elif stage == "certified":
        if state["evaluation"] is None:
            raise ValueError("zones must be evaluated before certification")
        state["verdict"] = certify_zone(state["zone"], state["components"], state["conduits"])
    else:
        if state["verdict"] is None:
            raise ValueError("zones must be certified before reporting")
        state["audit"] = [{"seq": index, "event": event} for index, event in enumerate(AUDIT_EVENTS)]
        state["report"] = {
            "zone": state["verdict"]["name"],
            "target_sl": state["evaluation"]["target_sl"],
            "achieved": state["verdict"]["achieved"],
            "gap": state["verdict"]["gap"],
            "certified": state["verdict"]["certified"],
            "reasons": list(state["verdict"]["reasons"]),
            "audit": list(state["audit"]),
        }
    state["stage"] = stage
    return state


def run_certification(zone, components, conduits):
    """Inventory, evaluate, certify and report one zone in a single call."""
    session = open_certification(zone, components, conduits)
    for stage in ("zoned", "evaluated", "certified", "reported"):
        session = advance_certification(session, stage)
    return dict(session["report"])