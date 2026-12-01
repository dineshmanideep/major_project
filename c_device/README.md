# MP-1 device in C

A C implementation of the **device** side (`docker_simulation/sim/device.py`): same topics, messages,
post-quantum algorithms and checks. The controller, broker, attacker and dashboard stay in Python.

```
core/        protocol and crypto, portable C (used by both builds)
  mp1_device.c   onboarding, key install, LKH rekey, resync, publish/subscribe, checks
  mp1_crypto.c   ML-KEM-512, ML-DSA-44 (PQClean), AES-GCM, HKDF, HMAC (mbedTLS), topic keys
  mp1_canon.c    canonical JSON, byte-identical to Python, for signatures
host/        Linux program using libmosquitto
tests/       test harness + interoperability tests against the real Python code
esp32/       ESP-IDF firmware for QEMU, Wokwi or a real board
wokwi/       Wokwi diagram (LEDs, button, 20x4 display)
third_party/ PQClean and cJSON, unmodified (see VERSIONS.md)
```

## 1. C devices inside the Docker simulation
Nothing to install besides Docker.
```bash
cd c_device
./run_sim.sh                      # motor-01 and vendor in C, the rest in Python
./run_sim.sh --all                # every device in C
./run_sim.sh gateway oven-01      # your choice
./run_sim.sh stop
```
Dashboard login link: `docker compose exec dashboard python -m sim.token` (from `docker_simulation/`).
All buttons work for C devices (revoke, add, refresh, offline, restart,
insider attacks, "send too often", delay/loss). Devices added from the web page still run in Python.
For a larger topology, generate it with `--swarm-size 1`, then `./run_sim.sh --all`.

Measure: `python3 measure.py` (while the simulation runs).

## 2. Tests
```bash
cd ..   # repository root
docker build -f c_device/Dockerfile --target test -t mp1-ctest .
docker run --rm mp1-ctest                                # C device against the Python controller/devices
docker run --rm -e HARNESS=mp1-harness-asan mp1-ctest    # same, with memory-error and leak checking
```
They cover canonical JSON and topic keys against Python, onboarding, publish/subscribe in both
directions, revoke/join/refresh and long random sequences of changes, offline recovery, every rejection
path, the insider attacks, and thousands of malformed messages.

## 3. ESP32 in QEMU
<!-- ESP-RESULTS -->
```bash
cd c_device/esp32
./run_qemu.sh vendor 1       # build, replace the Python "vendor" with the emulated chip, run in background
docker logs -f mp1-qemu-vendor
docker rm -f mp1-qemu-vendor && (cd ../../docker_simulation && docker compose down -v)
```
`./run_qemu.sh vendor` (no number) runs it in the foreground (quit: Ctrl-A, then X).
The first run builds an image with ESP-IDF 5.5 and QEMU (several GB).
QEMU has no Wi-Fi (the firmware uses emulated Ethernet) and **its timings mean nothing** for a real chip.
Randomness in an emulator is not secure.

## 4. Wokwi (not tested)
The diagram is in `wokwi/`; I could not run it, since it needs your Wokwi account.
1. Create the provisioning header for one device (the simulation must have been started once):
   ```bash
   cd docker_simulation
   docker compose run --rm --no-deps -T -v "$PWD/../c_device/esp32:/esp" provision \
     python /esp/provision_esp.py --id vendor --provision /vol/dev-vendor \
     --topology /config/topology.json --out /esp/main/mp1_provision.h
   ```
2. Build with the default (Wi-Fi) settings:
   ```bash
   cd ../c_device
   docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$PWD:/work" -w /work/esp32 mp1-esp sh -c \
     'idf.py -B build-wokwi -D SDKCONFIG=build-wokwi/sdkconfig build && cd build-wokwi &&
      esptool.py --chip esp32 merge_bin --fill-flash-size 4MB -o flash.bin @flash_args'
   ```
3. Open `wokwi/` with the Wokwi VS Code extension. The default broker address,
   `host.wokwi.internal`, needs Wokwi's private gateway (paid) and the broker port published
   (`-f ../c_device/esp32/compose.esp.yml`). Start the stack with `--scale dev-vendor=0`.
4. Display: device and state, key version and fingerprint, last event. Green LED: message accepted;
   red: rejected; yellow: key activity. Button: go offline / online.

A public broker would not work without further changes: topic names are fixed and the dashboard subscribes
to everything.

## 5. Real board
Same build as step 2 with `idf.py menuconfig` → *MP-1 device*: your Wi-Fi name, password and
`mqtt://<your-PC-address>:1883`. Publish the broker port on that address, only on a network you trust
(the simulation's broker has no authentication). Then `idf.py -p /dev/ttyUSB0 flash monitor`.

## Limits
- ESP32 build: at most 8 publisher keys per branch, 4 branches, messages up to 32 KB.
- Keys are held in RAM and compiled into the firmware; no secure element or flash encryption.
  The generated `mp1_provision.h` contains a secret key (git-ignored).
- Replay state is in memory, as in the Python version.
- PQClean "clean" code is portable reference code, not optimised for Xtensa, and has had no side-channel
  review on this chip.
