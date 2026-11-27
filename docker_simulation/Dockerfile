# One image for every simulated component (controller, devices, attacker,
# dashboard, provisioner). The build context is the repository root so that the
# shared crypto library in ../src is reused unchanged.
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /app

# iproute2 provides `tc` for the network delay/loss controls
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 && rm -rf /var/lib/apt/lists/*

COPY docker_simulation/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY src /app/src
COPY docker_simulation/sim /app/sim
COPY docker_simulation/dashboard /app/dashboard
