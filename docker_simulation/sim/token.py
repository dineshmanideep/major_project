"""Print the dashboard login link:  docker compose exec dashboard python -m sim.token"""
import sys

from sim.common import load_token

if __name__ == "__main__":
    token = load_token("operator")
    print(token if "--raw" in sys.argv else f"http://localhost:8000/?token={token}")
