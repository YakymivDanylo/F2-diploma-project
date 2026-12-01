"""Demo: register many fake peers with one node and print how the node answers.

Run INSIDE the compose network (a flood from the host shares one source IP and would simply
exhaust the 100-per-60-seconds rate limit):

    docker compose --profile flood run --rm flood

Every fake peer holds its own key and sends a correctly signed registration (proof of
possession), so what limits them is the node's own policy: registry cap, non-validator TTL and
eviction, and the rate limit - never a missing signature. The node's `n`, `f` and ValidatorSet
are static and cannot change (read `GET /node/info` before and after).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from collections import Counter

from blockchain_core import generate_node_keypair, public_key_to_pem
from node.peers.attestation import sign_registration


def _request(url: str, body: dict | None = None) -> tuple[int, dict]:
  request = urllib.request.Request(
    url,
    data=None if body is None else json.dumps(body).encode(),
    headers={"content-type": "application/json"},
  )
  try:
    with urllib.request.urlopen(request, timeout=10) as response:
      return response.status, json.load(response)
  except urllib.error.HTTPError as exc:
    return exc.code, json.loads(exc.read() or b"{}")


def _shape(info: dict) -> dict:
  return {key: info[key] for key in ("node_id", "n", "f", "chain_valid", "tip_index")}


def main(argv: list[str] | None = None) -> int:
  parser = argparse.ArgumentParser(prog="flood", description=__doc__)
  parser.add_argument("--target", default="node1:8000", help="host:port of the node to flood")
  parser.add_argument("--count", type=int, default=100)
  args = parser.parse_args(argv)
  base = f"http://{args.target}"

  _, before = _request(f"{base}/node/info")
  print("before:", _shape(before))
  codes: Counter[str] = Counter()
  for index in range(args.count):
    pair = generate_node_keypair()
    pem = public_key_to_pem(pair.public_key).decode("ascii")
    node_id, host, port = f"fake{index}", f"198.51.100.{index % 250 + 1}", 9000 + index
    issued_at = int(time.time() * 1000)
    status, body = _request(
      f"{base}/peers/register",
      {
        "node_id": node_id,
        "host": host,
        "port": port,
        "public_key": pem,
        "issued_at": issued_at,
        "signature": sign_registration(pair.private_key, node_id, host, port, pem, issued_at),
      },
    )
    codes[f"{status} {body.get('error', {}).get('code', 'ok')}"] += 1
  print(f"sent {args.count} signed registrations:")
  for label, count in sorted(codes.items()):
    print(f"  {count:4d} x {label}")

  _, after = _request(f"{base}/node/info")
  print("after: ", _shape(after))
  unchanged = _shape(before) | {"tip_index": 0} == _shape(after) | {"tip_index": 0}
  print("n, f and the ValidatorSet are unchanged" if unchanged else "UNEXPECTED CHANGE")
  return 0 if unchanged else 1


if __name__ == "__main__":
  sys.exit(main())
