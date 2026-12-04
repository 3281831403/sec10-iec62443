"""Public contract tests for IEC 62443 zone certification."""

from __future__ import annotations

import pytest

from iec62443 import (
    advance_certification,
    certify_zone,
    evaluate_zone,
    open_certification,
    parse_component,
    parse_conduit,
    parse_zone,
    run_certification,
)

ZONE = {"name": "cell-1", "target_sl": 3, "protocols": ["modbus", "opcua"]}
COMPONENTS = [
    {"id": "plc-0001", "zone": "cell-1", "sl": 4, "criticality": 3},
    {"id": "hmi-0002", "zone": "cell-1", "sl": 3, "criticality": 1},
]
CONDUITS = [{"from": "cell-1", "to": "dmz-1", "protocol": "opcua", "direction": "out"}]


def test_zone_component_and_conduit_grammar() -> None:
    zone = parse_zone(ZONE)
    assert zone == {"name": "cell-1", "target_sl": 3, "protocols": ["modbus", "opcua"]}
    assert parse_zone(dict(ZONE, name="z" * 16))["name"] == "z" * 16
    component = parse_component(COMPONENTS[0])
    assert component == {"id": "plc-0001", "zone": "cell-1", "sl": 4, "criticality": 3}
    assert parse_component(dict(COMPONENTS[0], sl=4))["sl"] == 4
    assert parse_conduit(CONDUITS[0]) == CONDUITS[0]
    for bad_zone in (
        dict(ZONE, name="z" * 17),
        dict(ZONE, name="ce"),
        dict(ZONE, name="Cell-1"),
        dict(ZONE, target_sl=0),
        dict(ZONE, target_sl=5),
        dict(ZONE, protocols=[]),
        dict(ZONE, protocols=["modbus", "modbus"]),
        dict(ZONE, protocols=["ethernet-ip"]),
        dict(ZONE, protocols=["modbus", "opcua", "https", "modbus"]),
        dict(ZONE, extra=1),
    ):
        with pytest.raises(ValueError):
            parse_zone(bad_zone)
    for bad_component in (
        dict(COMPONENTS[0], id="p-1"),
        dict(COMPONENTS[0], sl=0),
        dict(COMPONENTS[0], sl=5),
        dict(COMPONENTS[0], criticality=4),
        dict(COMPONENTS[0], zone="ce"),
        dict(COMPONENTS[0], extra=1),
    ):
        with pytest.raises(ValueError):
            parse_component(bad_component)
    for bad_conduit in (
        {"from": "cell-1", "to": "cell-1", "protocol": "opcua", "direction": "out"},
        {"from": "cell-1", "to": "dmz-1", "protocol": "smb", "direction": "out"},
        {"from": "cell-1", "to": "dmz-1", "protocol": "opcua", "direction": "up"},
        {"from": "cell-1", "to": "dmz-1", "protocol": "opcua"},
    ):
        with pytest.raises(ValueError):
            parse_conduit(bad_conduit)


def test_achieved_level_is_the_weakest_component() -> None:
    zone = parse_zone(ZONE)
    strong = [parse_component(item) for item in COMPONENTS]
    evaluation = evaluate_zone(zone, strong)
    assert evaluation == {
        "name": "cell-1",
        "achieved": 3,
        "target_sl": 3,
        "gap": 0,
        "compliant": True,
    }
    weak = [parse_component(dict(COMPONENTS[0], sl=2)), parse_component(dict(COMPONENTS[1], sl=4))]
    limited = evaluate_zone(zone, weak)
    assert limited["achieved"] == 2
    assert limited["gap"] == 1
    assert limited["compliant"] is False
    single = evaluate_zone(zone, [parse_component(dict(COMPONENTS[0], sl=1))])
    assert single["gap"] == 2
    with pytest.raises(ValueError):
        evaluate_zone(zone, [parse_component(dict(COMPONENTS[0], zone="cell-2"))])


def test_compliance_boundary() -> None:
    zone = parse_zone(ZONE)
    exact = [parse_component(dict(COMPONENTS[0], sl=3))]
    assert evaluate_zone(zone, exact)["compliant"] is True
    above = [parse_component(dict(COMPONENTS[0], sl=4))]
    assert evaluate_zone(zone, above)["compliant"] is True
    below = [parse_component(dict(COMPONENTS[0], sl=2))]
    assert evaluate_zone(zone, below)["compliant"] is False
    verdict = certify_zone(zone, exact, [])
    assert verdict["certified"] is True
    assert verdict["gap"] == 0
    assert certify_zone(zone, below, []) == {
        "name": "cell-1",
        "achieved": 2,
        "gap": 1,
        "certified": False,
        "reasons": ["gap"],
    }


def test_conduit_protocol_and_direction() -> None:
    zone = parse_zone(ZONE)
    components = [parse_component(item) for item in COMPONENTS]
    allowed = [parse_conduit(item) for item in CONDUITS]
    assert certify_zone(zone, components, allowed)["certified"] is True
    inbound = [parse_conduit({"from": "dmz-1", "to": "cell-1", "protocol": "modbus", "direction": "in"})]
    assert certify_zone(zone, components, inbound)["certified"] is True
    both = [parse_conduit({"from": "dmz-1", "to": "cell-1", "protocol": "opcua", "direction": "both"})]
    assert certify_zone(zone, components, both)["certified"] is True
    wrong_protocol = [parse_conduit(dict(CONDUITS[0], protocol="https"))]
    assert certify_zone(zone, components, wrong_protocol)["reasons"] == ["protocol"]
    wrong_direction = [parse_conduit({"from": "dmz-1", "to": "cell-1", "protocol": "opcua", "direction": "out"})]
    assert certify_zone(zone, components, wrong_direction)["reasons"] == ["direction"]
    both_wrong = [parse_conduit({"from": "dmz-1", "to": "cell-1", "protocol": "https", "direction": "out"})]
    assert certify_zone(zone, components, both_wrong)["reasons"] == ["protocol", "direction"]


def test_certification_stages_and_report() -> None:
    session = open_certification(ZONE, COMPONENTS, CONDUITS)
    assert session["stage"] == "inventoried"
    with pytest.raises(ValueError):
        advance_certification(session, "evaluated")
    zoned = advance_certification(session, "zoned")
    with pytest.raises(ValueError):
        advance_certification(zoned, "zoned")
    evaluated = advance_certification(zoned, "evaluated")
    certified = advance_certification(evaluated, "certified")
    assert certified["verdict"]["certified"] is True
    reported = advance_certification(certified, "reported")
    assert reported["report"] == {
        "zone": "cell-1",
        "target_sl": 3,
        "achieved": 3,
        "gap": 0,
        "certified": True,
        "reasons": [],
        "audit": [
            {"seq": 0, "event": "zoned"},
            {"seq": 1, "event": "evaluated"},
            {"seq": 2, "event": "certified"},
            {"seq": 3, "event": "reported"},
        ],
    }
    assert run_certification(ZONE, COMPONENTS, CONDUITS) == reported["report"]
    duplicates = COMPONENTS + [dict(COMPONENTS[0])]
    with pytest.raises(ValueError):
        run_certification(ZONE, duplicates, CONDUITS)
    with pytest.raises(ValueError):
        advance_certification(reported, "reported")
    assert session["stage"] == "inventoried"