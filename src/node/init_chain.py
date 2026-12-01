"""Explicit first-start step: write the shared genesis block to a new node's chain file.

`restore_chain(allow_fresh=True)` only *yields* a fresh in-memory chain, it never writes one,
so a node started with INIT_CHAIN=1 would leave no chain file behind and every normal start
would then fail closed. This one-shot CLI is what the compose `init` service runs, once per
node volume: `python -m node.init_chain --chain-path /data/chain.json`.

It refuses to touch an existing chain (never overwrites history) and depends on
`blockchain_core` only.
"""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from blockchain_core import ChainStoreError, JsonChainStore, build_genesis_block


def main(argv: Sequence[str] | None = None) -> int:
  parser = argparse.ArgumentParser(prog="node.init_chain", description=__doc__)
  parser.add_argument("--chain-path", required=True, type=Path, help="chain file to create")
  args = parser.parse_args(argv)
  state_file = args.chain_path.with_name(args.chain_path.name + ".pbft-state.json")
  if state_file.exists():  # votes/view of an earlier chain must not outlive a new genesis
    print(f"{state_file} exists; refusing to start a new chain over it", file=sys.stderr)
    return 1
  try:
    with JsonChainStore(args.chain_path) as store:
      if store.load() is not None:
        print(f"chain already exists at {args.chain_path}; refusing to overwrite", file=sys.stderr)
        return 1
      store.save([build_genesis_block()])
  except ChainStoreError as exc:
    print(f"cannot initialise {args.chain_path}: {exc}", file=sys.stderr)
    return 1
  print(f"genesis written to {args.chain_path}")
  return 0


if __name__ == "__main__":
  raise SystemExit(main())
