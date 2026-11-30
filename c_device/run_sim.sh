#!/bin/sh
# Start the simulation with the given devices written in C (default: motor-01 and vendor).
#   ./run_sim.sh            ./run_sim.sh --all        ./run_sim.sh stop
set -e
here=$(cd "$(dirname "$0")" && pwd)
if [ "$1" = "stop" ]; then
    cd "$here/../docker_simulation" && exec docker compose down -v
fi
[ $# -gt 0 ] || set -- motor-01 vendor
python3 "$here/use_c.py" "$@"
docker build -f "$here/Dockerfile" --target device -t mp1-cdevice "$here/.."
cd "$here/../docker_simulation"
docker compose -f docker-compose.yml -f "$here/compose.c.yml" up -d --build
echo "Login link:"; docker compose -f docker-compose.yml -f "$here/compose.c.yml" exec -T dashboard python -m sim.token
