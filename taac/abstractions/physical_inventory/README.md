# DICE Physical Inventory

`PhysicalInventory` is a framework component, parallel to `LogicalTopology`.
It describes physical resources and metadata that DICE binds to logical
intent. The schema is not owned by routing testconfigs.

## Layout

- `physical_inventory.py`: domain-neutral framework definition.
- `ixia_chassis.py`: shared ASH6 chassis addresses and optional KNC capability.
- `routing_ebb_testbed.py`: BAG and EB-family routing inventories.
- `routing_bbf_testbed.py`: BBF data-leaf, spine, and control-leaf inventories.
- `routing_dcn_testbed.py`: FBOSS and DCN routing inventories.
- `routing_cte_testbed.py`: CTE routing inventories.
- `__init__.py`: public inventory import surface.

Each testbed family owns its concrete instances and any small family-local
construction helpers. Do not add a shared routing-default module. A new DICE
consumer should add its own `<domain>_<testbed>_testbed.py` module without
moving its domain policy into the `PhysicalInventory` schema.

Use the framework type through:

```python
from taac.abstractions import PhysicalInventory
```

Use concrete inventories through the package or their owning family module:

```python
from taac.abstractions.physical_inventory import NRQEB006_ASH6
from taac.abstractions.physical_inventory.routing_dcn_testbed import (
    FSW_FUJI_QZD1,
)
```

`testconfigs/routing/physical_inventory.py` is a compatibility facade only.
New code must not define framework types or concrete inventories there.

---

## File shape for `<domain>_<testbed>_testbed.py`

Every testbed-family module has two parts. `routing_ebb_testbed.py` is
the canonical reference — mirror it when you author or extend another
family module.

```
1. Module docstring
     §1 Purpose (1-2 lines)
     §2 IXIA (or other resource) inventory table
     §3 Figure A — full physical topology (ASCII)
     §4 Figure B — feature-pair / ownership zoom  [OPTIONAL]
                    Include only if the testbed uses a pair-of-DUTs
                    ownership pattern (e.g. two BAGs cabled back-to-back
                    with an OpenR-standalone Port-Channel per side). A
                    single-DUT testbed, or a fabric that uses OpenR
                    standalone without paired ownership, does not need
                    this figure.
     §5 Naming conventions  [OPTIONAL — only for testbeds that adopt one]
                    E.g. the EBB BAG family's `port_channel_id → owner`
                    mapping. Skip if no family-local convention exists.
     §6 See-also cross-refs (including any framework-mode contract this
        family participates in)

2. Artifacts, grouped by role
     - Feature-participating artifacts first, with pair/group header
       comments referring back to the module-docstring figures.
     - Non-participating artifacts of the same device family next,
       calling out why they don't participate (e.g.
       `# openr_standalone_link=None`).
     - Ancillary lab / dev / non-conveyor boxes at the bottom.
```

**Rationale.**
- The **module docstring** loads the reader with the physical picture
  before any code.
- The **artifact block** places DUT declarations where the reader
  arrives already knowing what the fields mean; no back-scrolling.
- **Framework contracts do not live here.** If a testbed's artifacts
  set a framework field whose runtime consumption is non-trivial
  (e.g. `openr_standalone_link`), the contract is documented once in
  `abstractions/README.md`, next to the model definition — not repeated
  per testbed family. Cross-reference from the docstring's §6 See-also.

---

## Add an EBB Open/R pair

1. **Verify the pair and wiring.** Record both DUTs, both 400G fabric links, and the first IXIA03 port and IXIA11 card for the pair. Use consecutive DUT numbers with the lower number even. The DUT numbers form the host octets of the pair's `/31` prefixes.
2. **Verify address and port-channel allocations.** Each DUT owns `Port-Channel(100300 + DUT number)`. For each owner, reserve one IPv4 `/31`, one global IPv6 `/127`, and two IPv6 link-local addresses in the same `/64`. Compare these allocations with `_nrqeb_openr_link` in `routing_ebb_testbed.py`. The first link uses `Ethernet3/1/1` at both ends. The second uses `Ethernet3/2/1` at both ends.
3. **Declare the pair.** Call `_nrqeb_pair` in `routing_ebb_testbed.py` with the verified IXIA positions, usage, and two Configerator paths in DUT order. The factory constructs both inventories and reciprocal links. Keep the Configerator paths explicit so the config-drift manifest can cite them.
4. **Update the topology table and exports.** Add the pair to Figure A and export both inventories from `abstractions/physical_inventory/__init__.py`.
5. **Verify before use.** Run lint and the inventory tests. Verify the Configerator assets and both ends of each standing link before enabling standalone Open/R. Add a global isolation claim only after the standing link is provisioned. See `abstractions/README.md` for the standalone Open/R contract.

`NRQEB010_ASH6` contains both IXIA profiles. The IXIA11 secondary uses ports `7/1–4`. IxANVL takes `7/2–4` from that same profile in DIface order. IxANVL uses a separate lock from Basset. Use `--ixia-profile primary --no-force-ixia-port-ownership` by default. Select `--ixia-profile secondary` only when IxANVL is idle and the DUT and tester ports are available for the run.

---

## What NOT to do

- **Do not put two DUTs' OpenR next-hops on a single shared Port-Channel.**
  Breaks the single-ownership invariant and future teardown scope. Each
  DUT must own its own PC.

- **Do not reuse a `port_channel_id` across pairs.** To find the owner, subtract `100300` from the ID and find that DUT in the topology table.

- **Do not run OpenR on the helper DUT.** The helper's role is strictly
  to bring up the far-side member so the Port-Channel is operational.
  Running OpenR on both sides would form real adjacencies and defeat
  Approach 3's control over the fake KvStore snapshot.

- **Do not add helper-owned `adj:` entries** to the KvStore injection
  path (`internal/utils/openr_route_utils.py`). Only the owner injects.

- **Do not clone this file's shape ad-hoc** for other testbed families.
  Follow the "File shape" template above. Testbed-family docs cover only
  testbed-local topology, IXIA inventory, naming conventions, and
  see-also cross-refs — never framework contracts. Runtime-contract
  documentation for any framework field (e.g. `openr_standalone_link`,
  future `openr_mode` values, new `RoutingDeviceConfig` fields) belongs
  in `abstractions/README.md` next to the model definition, not in a
  per-testbed banner.
