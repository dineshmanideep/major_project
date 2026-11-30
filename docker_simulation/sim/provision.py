"""One-shot provisioning ("manufacturing time").

Generates a post-quantum ML-DSA-44 identity for the Key Controller and for every device in
the topology and stores them on a shared volume. Devices only need the
controller public key and their own key pair; the controller needs every
device public key. (In the simulation all components mount the same volume and
simply read only what they need.)
"""

from __future__ import annotations

from sim.common import PROVISION_DIR, load_topology, save_identity


def main() -> None:
    topology = load_topology()
    if not (PROVISION_DIR / "controller.key").exists():
        save_identity(PROVISION_DIR, "controller")
    for device_id in topology["devices"]:
        if not (PROVISION_DIR / "devices" / f"{device_id}.key").exists():
            save_identity(PROVISION_DIR / "devices", device_id)
    print(f"provisioned controller + {len(topology['devices'])} devices in {PROVISION_DIR}")


if __name__ == "__main__":
    main()
