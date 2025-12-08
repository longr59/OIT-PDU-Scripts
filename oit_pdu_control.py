import asyncio
import argparse

from pysnmp.hlapi.v1arch.asyncio import (
    SnmpDispatcher,
    CommunityData,
    UdpTransportTarget,
    ObjectType,
    ObjectIdentity,
    get_cmd,
    set_cmd,
)
from pysnmp.proto.rfc1902 import OctetString

# ========= INVENTORY / CONFIG =========

# Default PDUs if no --pdu or --group is given
DEFAULT_PDUS = ["172.25.0.80"]

# Inventory grouping: group name -> list of PDU IPs
INVENTORY = {
    # Example groups – EDIT THESE FOR YOUR ENV
    "cont01": [
        "172.25.0.80",
        "172.25.0.81",
        "172.25.0.82",
        "172.25.0.83",
        "172.25.0.84",
        "172.25.0.85",
        "172.25.0.86",
        "172.25.0.87",
        "172.25.0.88",
        "172.25.0.89",
        "172.25.0.90",
        "172.25.0.91",
        "172.25.0.92",
        "172.25.0.93",
        "172.25.0.94",
        "172.25.0.95",
        "172.25.0.96",
        "172.25.0.97"
        ],
    "cont02": [
        "172.25.0.140",
        "172.25.0.141",
        "172.25.0.142",
        "172.25.0.143",
        "172.25.0.144",
        "172.25.0.145",
        "172.25.0.146",
        "172.25.0.147",
        "172.25.0.148",
        "172.25.0.149",
        "172.25.0.150",
        "172.25.0.151",
        "172.25.0.152",
        "172.25.0.153",
        "172.25.0.154",
        "172.25.0.155",
        "172.25.0.156",
        "172.25.0.157"
        ],
    # A convenience group that references all above
    "all": [
        "172.25.0.80",
        "172.25.0.81",
        "172.25.0.82",
        "172.25.0.83",
        "172.25.0.84",
        "172.25.0.85",
        "172.25.0.86",
        "172.25.0.87",
        "172.25.0.88",
        "172.25.0.89",
        "172.25.0.90",
        "172.25.0.91",
        "172.25.0.92",
        "172.25.0.93",
        "172.25.0.94",
        "172.25.0.95",
        "172.25.0.96",
        "172.25.0.97",
        "172.25.0.140",
        "172.25.0.141",
        "172.25.0.142",
        "172.25.0.143",
        "172.25.0.144",
        "172.25.0.145",
        "172.25.0.146",
        "172.25.0.147",
        "172.25.0.148",
        "172.25.0.149",
        "172.25.0.150",
        "172.25.0.151",
        "172.25.0.152",
        "172.25.0.153",
        "172.25.0.154",
        "172.25.0.155",
        "172.25.0.156",
        "172.25.0.157"
        ],
}

READ_COMMUNITY = "PDU-READ"
WRITE_COMMUNITY = "PDU-WRITE"

# Outlet status OID base:
#   1.3.6.1.4.1.23273.3.1.1.6.<outlet>.0 => "ON"/"OFF"
BASE_STATUS_OID = "1.3.6.1.4.1.23273.3.1.1.6"

DEFAULT_DELAY = 1.0      # seconds between ports for safeoff/allon


# ========= SNMP HELPERS =========
async def get_outlet_state(dispatcher, ip: str, outlet: int) -> str:
    """Read current state ('ON'/'OFF') for one outlet on one PDU."""
    oid = f"{BASE_STATUS_OID}.{outlet}.0"

    iterator = await get_cmd(
        dispatcher,
        CommunityData(READ_COMMUNITY, mpModel=1),  # SNMPv2c
        await UdpTransportTarget.create((ip, 161)),
        ObjectType(ObjectIdentity(oid)),
    )

    errInd, errStatus, errIndex, varBinds = iterator

    if errInd:
        raise RuntimeError(f"[{ip}] SNMP GET error: {errInd}")

    if errStatus:
        raise RuntimeError(
            f"[{ip}] SNMP GET error: {errStatus.prettyPrint()} at "
            f"{errIndex and varBinds[int(errIndex) - 1][0] or '?'}"
        )

    for _oid, val in varBinds:
        return str(val)

    raise RuntimeError(f"[{ip}] No varBinds returned from SNMP GET")


async def set_outlet_state(dispatcher, ip: str, outlet: int, state: str) -> str:
    """
    Set outlet to 'ON' or 'OFF' on one PDU.
    Returns the value reported back by the PDU.
    """
    state = state.upper()
    if state not in ("ON", "OFF"):
        raise ValueError("State must be ON or OFF")

    oid = f"{BASE_STATUS_OID}.{outlet}.0"

    iterator = await set_cmd(
        dispatcher,
        CommunityData(WRITE_COMMUNITY, mpModel=1),  # SNMPv2c write
        await UdpTransportTarget.create((ip, 161)),
        ObjectType(ObjectIdentity(oid), OctetString(state)),
    )

    errInd, errStatus, errIndex, varBinds = iterator

    if errInd:
        raise RuntimeError(f"[{ip}] SNMP SET error: {errInd}")

    if errStatus:
        raise RuntimeError(
            f"[{ip}] SNMP SET error: {errStatus.prettyPrint()} at "
            f"{errIndex and varBinds[int(errIndex) - 1][0] or '?'}"
        )

    for _oid, val in varBinds:
        return str(val)

    raise RuntimeError(f"[{ip}] No varBinds returned from SNMP SET")


# ========= HIGH-LEVEL OPERATIONS =========
async def safe_shutdown_pdu(dispatcher, ip: str, delay: float = DEFAULT_DELAY):
    """
    Turn OFF outlets 2–24 using a 3-pass strategy:

    PASS 1: Set each outlet OFF once (no checking)
    PASS 2 & 3: Check outlet state; if still not OFF, send OFF again.
    """
    print(f"\n[INFO] Safe-off PDU {ip}")

    # Show outlet 1 state (we leave it alone)
    try:
        s1 = await get_outlet_state(dispatcher, ip, 1)
        print(f"[{ip}] Outlet  1 current state: {s1}")
    except Exception as e:
        print(f"[{ip}] Outlet  1 ERROR (read): {e}")

    # ---------- PASS 1 ----------
    print(f"[{ip}] ----- PASS 1: Sending OFF to outlets 2–24 -----")
    for outlet in range(2, 25):
        try:
            await set_outlet_state(dispatcher, ip, outlet, "OFF")
            print(f"[{ip}] Sent OFF to outlet {outlet:2d}")
        except Exception as e:
            print(f"[{ip}] Outlet {outlet:2d} SEND ERROR: {e}")
        await asyncio.sleep(delay)

    # ---------- PASS 2 & 3 ----------
    for pass_num in (2, 3):
        print(f"[{ip}] ----- PASS {pass_num}: Verifying & retrying if needed -----")
        for outlet in range(2, 25):
            try:
                state = await get_outlet_state(dispatcher, ip, outlet)
            except Exception as e:
                print(f"[{ip}] Outlet {outlet:2d} READ ERROR: {e}")
                await asyncio.sleep(delay)
                continue

            if state.upper() == "OFF":
                print(f"[{ip}] Outlet {outlet:2d} is OFF (ok)")
            else:
                print(f"[{ip}] Outlet {outlet:2d} is STILL {state}, sending OFF again...")
                try:
                    await set_outlet_state(dispatcher, ip, outlet, "OFF")
                    print(f"[{ip}] Re-sent OFF to outlet {outlet:2d}")
                except Exception as e:
                    print(f"[{ip}] Outlet {outlet:2d} RETRY ERROR: {e}")

            await asyncio.sleep(delay)

    print(f"[{ip}] ----- Safe-off complete -----")


async def all_on_pdu(dispatcher, ip: str, delay: float = DEFAULT_DELAY):
    """
    Turn ON all outlets 1–24 using a 3-pass strategy:

    PASS 1: Set each outlet ON once (no checking)
    PASS 2 & 3: Check outlet state; if still not ON, send ON again.
    """
    print(f"\n[INFO] All-on PDU {ip}")

    # ---------- PASS 1 ----------
    print(f"[{ip}] ----- PASS 1: Sending ON to outlets 1–24 -----")
    for outlet in range(1, 25):
        try:
            await set_outlet_state(dispatcher, ip, outlet, "ON")
            print(f"[{ip}] Sent ON to outlet {outlet:2d}")
        except Exception as e:
            print(f"[{ip}] Outlet {outlet:2d} SEND ERROR: {e}")
        await asyncio.sleep(delay)

    # ---------- PASS 2 & 3 ----------
    for pass_num in (2, 3):
        print(f"[{ip}] ----- PASS {pass_num}: Verifying & retrying if needed -----")
        for outlet in range(1, 25):
            try:
                state = await get_outlet_state(dispatcher, ip, outlet)
            except Exception as e:
                print(f"[{ip}] Outlet {outlet:2d} READ ERROR: {e}")
                await asyncio.sleep(delay)
                continue

            if state.upper() == "ON":
                print(f"[{ip}] Outlet {outlet:2d} is ON (ok)")
            else:
                print(f"[{ip}] Outlet {outlet:2d} is STILL {state}, sending ON again...")
                try:
                    await set_outlet_state(dispatcher, ip, outlet, "ON")
                    print(f"[{ip}] Re-sent ON to outlet {outlet:2d}")
                except Exception as e:
                    print(f"[{ip}] Outlet {outlet:2d} RETRY ERROR: {e}")

            await asyncio.sleep(delay)

    print(f"[{ip}] ----- All-on complete -----")


# ========= INVENTORY RESOLUTION =========
def resolve_pdus(cli_pdus, cli_groups):
    """
    Merge PDUs from:
      - explicit --pdu IPs
      - each --group (lookup in INVENTORY)
    If neither is given, fall back to DEFAULT_PDUS.
    Returns a de-duplicated list preserving order.
    """
    resolved = []

    # 1) from groups
    if cli_groups:
        for g in cli_groups:
            if g not in INVENTORY:
                raise SystemExit(f"Unknown group '{g}'. Known groups: {', '.join(INVENTORY.keys())}")
            for ip in INVENTORY[g]:
                if ip not in resolved:
                    resolved.append(ip)

    # 2) from explicit --pdu
    if cli_pdus:
        for ip in cli_pdus:
            if ip not in resolved:
                resolved.append(ip)

    # 3) fallback
    if not resolved:
        resolved = list(DEFAULT_PDUS)

    return resolved


# ========= CLI / MAIN =========
async def async_main():
    parser = argparse.ArgumentParser(
        description="Control OIT 24-port smart PDUs over SNMPv2c"
    )

    parser.add_argument(
        "--pdu",
        dest="pdus",
        action="append",
        help="Target PDU IP. Use multiple --pdu for multiple PDUs.",
    )

    parser.add_argument(
        "--group",
        dest="groups",
        action="append",
        help="Inventory group name (e.g., cont01, cont02, all). "
             "Can be used multiple times.",
    )

    parser.add_argument(
        "--delay",
        type=float,
        default=DEFAULT_DELAY,
        help="Delay in seconds between ports for safeoff/allon (default: 1.0)",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    # get
    p_get = subparsers.add_parser("get", help="Read one outlet state")
    p_get.add_argument("outlet", type=int, help="Outlet number (1–24)")

    # set
    p_set = subparsers.add_parser("set", help="Set one outlet state")
    p_set.add_argument("outlet", type=int, help="Outlet number (1–24)")
    p_set.add_argument("state", choices=["on", "off", "ON", "OFF"],
                       help="Desired state")

    # safeoff
    subparsers.add_parser(
        "safeoff",
        help="Turn OFF outlets 2–24 on each PDU, leaving outlet 1 unchanged",
    )

    # allon
    subparsers.add_parser(
        "allon",
        help="Turn ON ALL outlets (1–24) on each PDU",
    )

    args = parser.parse_args()

    pdus = resolve_pdus(args.pdus, args.groups)

    # Validate outlet range for get/set
    if args.command in ("get", "set"):
        if len(pdus) != 1:
            raise SystemExit("get/set requires exactly one PDU (use --pdu or --group that resolves to one)")
        if not (1 <= args.outlet <= 24):
            raise SystemExit("Outlet must be between 1 and 24")

    with SnmpDispatcher() as dispatcher:
        cmd = args.command

        if cmd == "get":
            ip = pdus[0]
            val = await get_outlet_state(dispatcher, ip, args.outlet)
            print(f"[{ip}] Outlet {args.outlet} = {val}")

        elif cmd == "set":
            ip = pdus[0]
            val = await set_outlet_state(dispatcher, ip, args.outlet, args.state)
            print(f"[{ip}] Outlet {args.outlet} -> {val}")

        elif cmd == "safeoff":
            for ip in pdus:
                await safe_shutdown_pdu(dispatcher, ip, delay=args.delay)

        elif cmd == "allon":
            for ip in pdus:
                await all_on_pdu(dispatcher, ip, delay=args.delay)


if __name__ == "__main__":
    asyncio.run(async_main())
