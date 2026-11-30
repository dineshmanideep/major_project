#!/bin/sh
# Build the firmware for one device, replace that device in the running simulation
# and boot it in QEMU.        usage: ./run_qemu.sh [device-id] [seconds]
set -e
here=$(cd "$(dirname "$0")" && pwd)
sim=$(cd "$here/../../docker_simulation" && pwd)
device=${1:-vendor}
seconds=${2:-0}

docker image inspect mp1-esp >/dev/null 2>&1 || docker build -t mp1-esp - < "$here/Dockerfile"
cd "$sim"
docker compose -f docker-compose.yml -f "$here/compose.esp.yml" up -d --build --scale "dev-$device=0"

# factory provisioning: copy this device's keys into a header
docker compose -f docker-compose.yml run --rm --no-deps -T \
    -v "$here:/esp" provision python /esp/provision_esp.py --id "$device" \
    --provision "/vol/dev-$device" --topology /config/topology.json --out /esp/main/mp1_provision.h

docker run --rm -u "$(id -u):$(id -g)" -e HOME=/tmp -v "$here/..:/work" -w /work/esp32 mp1-esp sh -c '
  idf.py -B build-qemu -D SDKCONFIG=build-qemu/sdkconfig \
         -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.qemu" build &&
  cd build-qemu && esptool.py --chip esp32 merge_bin --fill-flash-size 4MB -o flash.bin @flash_args'

name=mp1-qemu-$device
docker rm -f "$name" >/dev/null 2>&1 || true
run="export PATH=\$(dirname \$(find /opt/esp/tools/qemu-xtensa -name qemu-system-xtensa | head -1)):\$PATH &&
     exec qemu-system-xtensa -nographic -machine esp32 -drive file=flash.bin,if=mtd,format=raw
          -nic user,model=open_eth"
run=$(echo "$run" | tr '\n' ' ')
if [ "$seconds" -gt 0 ]; then
    docker run -d --name "$name" --network host -v "$here:/esp" -w /esp/build-qemu mp1-esp sh -c "$run" >/dev/null
    echo "running in the background: docker logs -f $name   (stop: docker rm -f $name)"
else
    exec docker run --rm -it --name "$name" --network host -v "$here:/esp" -w /esp/build-qemu mp1-esp sh -c "$run"
fi
