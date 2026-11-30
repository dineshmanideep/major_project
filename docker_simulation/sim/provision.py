"""One-shot provisioning ("manufacturing time").

Every component gets its **own** key volume holding only what it needs:

| volume | contents |
|---|---|
| controller | controller secret key, device public keys, operator public key, API token |
| each device container | its own secret key(s), controller and operator public keys, its event key |
| devicehost | controller and operator public keys, API token, a master for added devices' event keys |
| dashboard | operator secret key, all API tokens, event masters |
| attacker | its own API token and event key |

Only this one-shot container sees all volumes; everything else mounts one, read-only.
"""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Any, Callable

from sim.common import derive_event_key, load_topology, save_identity

VOLUMES = Path("/vol")


def _keep(path: Path, make: Callable[[], bytes]) -> bytes:
    """Create a secret once; later runs reuse it."""
    if not path.exists():
        _write(path, make())
    return path.read_bytes()


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _identity(directory: Path, name: str) -> bytes:
    if not (directory / f"{name}.key").exists():
        save_identity(directory, name)
    return (directory / f"{name}.pub").read_bytes()


def provision(topology: dict[str, Any], volume: Callable[[str], Path]) -> None:
    controller, dashboard = volume("controller"), volume("dashboard")
    host, attacker = volume("devicehost"), volume("attacker")
    master = _keep(dashboard / "events" / "master.key", lambda: secrets.token_bytes(32))
    host_master = _keep(dashboard / "events" / "host.key", lambda: secrets.token_bytes(32))
    _write(host / "events" / "host.key", host_master)

    tokens = {name: _keep(dashboard / "tokens" / f"{name}.token", lambda: secrets.token_hex(24).encode())
              for name in ("operator", "control", "attacker")}
    for directory, name in ((controller, "control"), (host, "control"), (attacker, "attacker")):
        _write(directory / "tokens" / f"{name}.token", tokens[name])

    operator_public = _identity(dashboard, "operator")
    controller_public = _identity(controller, "controller")
    containers = topology.get("containers") or {f"dev-{d}": [d] for d in topology["devices"]}
    for directory in [controller, host] + [volume(name) for name in containers]:
        _write(directory / "operator.pub", operator_public)
    for directory in [controller, host] + [volume(name) for name in containers]:
        _write(directory / "controller.pub", controller_public)
    for name, device_ids in containers.items():
        for device_id in device_ids:
            public = _identity(volume(name) / "devices", device_id)
            _write(controller / "devices" / f"{device_id}.pub", public)
            _write(volume(name) / "events" / f"{device_id}.key", derive_event_key(master, device_id))
    _write(controller / "events" / "controller.key", derive_event_key(master, "controller"))
    _write(attacker / "events" / "attacker.key", derive_event_key(master, "attacker"))


def main() -> None:
    topology = load_topology()
    provision(topology, lambda name: VOLUMES / name)
    print(f"provisioned controller + {len(topology['devices'])} devices, one key volume per component")


if __name__ == "__main__":
    main()
