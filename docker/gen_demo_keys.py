"""Generate the demo identities: key files per node plus the network-wide registries.

For every node id (default node1..node4) this writes, under `--out/<node_id>/`, the node's own
`NodeKeyPair` (`node.pem`) and its institution's `IssuerKeyPair` (`issuer.pem`); the matching
PUBLIC keys go into the two registry files every node mounts read-only (`--validators`,
`--issuers`). One validator per institution: `nodeN` <-> `issuerN`. The issuer key is always
fresh material, never the node key (the node refuses to boot otherwise).

The Slice 27 trust anchor (public issuer keys only, no private material) is written to
`--trust-anchor`, deliberately OUTSIDE `--out`: no node service mounts it.

Nothing existing is overwritten without `--force`. Generated files are git-ignored.

    python docker/gen_demo_keys.py                      # node1..node4, n = 4, f = 1
    python docker/gen_demo_keys.py --ids node1,...,node7  # n = 7, f = 2
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from collections.abc import Sequence
from pathlib import Path

from blockchain_core import (
  generate_issuer_keypair,
  generate_node_keypair,
  public_key_to_pem,
  save_key_pair,
)

DEFAULT_IDS = "node1,node2,node3,node4"
MIN_NODES = 4  # n >= 3f + 1 with f >= 1
ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")  # becomes a directory and a file name


def issuer_id_for(node_id: str) -> str:
  """`node3` -> `issuer3`; any other id (e.g. `attacker1`) -> `issuer-attacker1`."""
  if node_id.startswith("node") and node_id[4:]:
    return "issuer" + node_id[4:]
  return f"issuer-{node_id}"


def institution_name(index: int) -> str:
  letter = chr(ord("A") + index) if index < 26 else str(index + 1)
  return f"Institution {letter}"


def _write_json(path: Path, data: object) -> None:
  path.parent.mkdir(parents=True, exist_ok=True)
  temp = path.with_name(path.name + ".tmp")
  temp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
  os.replace(temp, path)


def main(argv: Sequence[str] | None = None) -> int:
  parser = argparse.ArgumentParser(prog="gen_demo_keys", description=__doc__)
  parser.add_argument("--ids", default=DEFAULT_IDS, help="comma-separated node ids")
  parser.add_argument("--out", type=Path, default=Path("data/keys"))
  parser.add_argument("--validators", type=Path, default=Path("config/validators.json"))
  parser.add_argument("--issuers", type=Path, default=Path("config/issuers.json"))
  parser.add_argument("--trust-anchor", type=Path, default=Path("data/trust-anchor"))
  parser.add_argument("--force", action="store_true", help="overwrite existing files")
  args = parser.parse_args(argv)

  ids = [part.strip() for part in args.ids.split(",") if part.strip()]
  bad = [node_id for node_id in ids if not ID_RE.fullmatch(node_id)]
  if bad:
    print(f"invalid node ids (use letters, digits, '_' and '-'): {bad}", file=sys.stderr)
    return 1
  if len(set(ids)) != len(ids):
    print("node ids must be distinct", file=sys.stderr)
    return 1
  if len(ids) < MIN_NODES:
    print(f"need at least {MIN_NODES} nodes for PBFT (n >= 3f + 1, f >= 1)", file=sys.stderr)
    return 1
  n = len(ids)
  f = (n - 1) // 3

  targets = [
    args.validators,
    args.issuers,
    args.trust_anchor,
    *(args.out / node_id for node_id in ids),
  ]
  existing = [str(path) for path in targets if path.exists()]
  if existing and not args.force:
    print("refusing to overwrite (pass --force): " + ", ".join(existing), file=sys.stderr)
    return 1

  validators: list[dict[str, object]] = []
  issuers: list[dict[str, object]] = []
  anchor: dict[str, bytes] = {}
  for index, node_id in enumerate(ids):
    issuer_id = issuer_id_for(node_id)
    node_pair = generate_node_keypair()
    issuer_pair = generate_issuer_keypair()
    save_key_pair(node_pair, args.out / node_id / "node.pem", force=args.force)
    save_key_pair(issuer_pair, args.out / node_id / "issuer.pem", force=args.force)
    node_pem = public_key_to_pem(node_pair.public_key)
    issuer_pem = public_key_to_pem(issuer_pair.public_key)
    validators.append(
      {"node_id": node_id, "public_key": node_pem.decode("ascii"), "retired_at": None}
    )
    issuers.append(
      {
        "issuer_id": issuer_id,
        "name": institution_name(index),
        "public_key": issuer_pem.decode("ascii"),
        "retired_at": None,
      }
    )
    anchor[f"{issuer_id}.pub.pem"] = issuer_pem

  _write_json(args.validators, {"n": n, "f": f, "validators": validators})
  _write_json(args.issuers, {"issuers": issuers})
  args.trust_anchor.mkdir(parents=True, exist_ok=True)
  for stale in args.trust_anchor.glob("*.pub.pem"):  # a key of an earlier, different set
    if stale.name not in anchor:
      stale.unlink()
  for name, pem in anchor.items():
    (args.trust_anchor / name).write_bytes(pem)
  print(f"wrote {n} nodes (n={n}, f={f}): keys in {args.out}, registries in "
        f"{args.validators} and {args.issuers}, trust anchor in {args.trust_anchor}")  # fmt: skip
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
