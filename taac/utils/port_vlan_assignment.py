# Copyright (c) Meta Platforms, Inc. and affiliates.

"""Apply a scoped L2 snake without changing speed, profiles, or other ports."""

import copy


def apply_port_vlan_assignment(sw: dict, groups: list[dict]) -> None:
    """Set PVID and membership together; permit a tagged head/tail trunk."""
    ports = {port["name"]: port for port in sw["ports"]}
    selected = {name for group in groups for name in group["ports"]}
    if not selected <= ports.keys():
        raise ValueError(f"Unknown snake ports: {selected - ports.keys()}")
    memberships = {}
    for group in groups:
        vlan = group["vlan"]
        if not 1 <= vlan <= 4094 or len(set(group["ports"])) != 2:
            raise ValueError("Every snake VLAN must contain exactly two ports")
        for name in group["ports"]:
            memberships.setdefault(name, []).append(vlan)
    for name, vlans in memberships.items():
        if len(vlans) > 1 and any(
            name not in group.get("tagged_ports", [])
            for group in groups
            if name in group["ports"]
        ):
            raise ValueError("Only a tagged head/tail may belong to two VLANs")
    # An explicit port interface keeps FBOSS's single-interface invariant for
    # the tagged head/tail while its two VLANs carry the L2 forwarding path.
    for name, vlans in memberships.items():
        if len(vlans) > 1:
            port_id = ports[name]["logicalID"]
            if not any(item.get("portID") == port_id for item in sw["interfaces"]):
                intf_id = 3900 + len(sw["interfaces"])
                if any(item["intfID"] == intf_id for item in sw["interfaces"]):
                    raise ValueError("Tagged port interface ID collision")
                sw["interfaces"].append(
                    {
                        "intfID": intf_id,
                        "vlanID": 0,
                        "routerID": 0,
                        "name": f"taac_m123_trunk_{port_id}",
                        "ipAddresses": [],
                        "mtu": 9000,
                        "isVirtual": False,
                        "isStateSyncDisabled": False,
                        "scope": 0,
                        "type": 3,
                        "portID": port_id,
                    }
                )
    ids = {ports[name]["logicalID"] for name in selected}
    old_memberships = {
        item["logicalPort"]: copy.deepcopy(item)
        for item in sw["vlanPorts"]
        if item["logicalPort"] in ids
    }
    sw["vlanPorts"] = [
        item for item in sw["vlanPorts"] if item["logicalPort"] not in ids
    ]
    for name, vlans in memberships.items():
        ports[name]["ingressVlan"] = vlans[0]
    for group in groups:
        vlan = group["vlan"]
        if not any(item["id"] == vlan for item in sw["vlans"]):
            sw["vlans"].append(
                {
                    "id": vlan,
                    "name": f"taac_m123_{vlan}",
                    "recordStats": True,
                    "routable": False,
                    "ipAddresses": [],
                }
            )
        if not any(item.get("vlanID") == vlan for item in sw["interfaces"]):
            sw["interfaces"].append(
                {
                    "intfID": vlan,
                    "vlanID": vlan,
                    "routerID": 0,
                    "name": f"taac_m123_{vlan}",
                    "ipAddresses": [],
                    "mtu": 9000,
                    "isVirtual": False,
                    "isStateSyncDisabled": False,
                    "scope": 0,
                    "type": 1,
                }
            )
        for name in group["ports"]:
            item = copy.deepcopy(old_memberships[ports[name]["logicalID"]])
            item.update(vlanID=vlan, emitTags=name in group.get("tagged_ports", []))
            sw["vlanPorts"].append(item)
    for group in groups:
        members = [item for item in sw["vlanPorts"] if item["vlanID"] == group["vlan"]]
        if len(members) != 2:
            raise ValueError("Snake VLAN collided with existing membership")
