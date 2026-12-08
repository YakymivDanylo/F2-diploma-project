"""Epic 3b issuer and operator accounts: domain model, local store, sessions and audit log.

This package holds no web-framework code. It never imports `fastapi`, `starlette`,
`node.api`, `node.main`, `node.context`, `node.consensus` or `node.network`, so the
bootstrap CLI (`python -m node.accounts`) works offline. The dependency direction is
`node.api.* -> node.accounts -> {stdlib, argon2, blockchain_core.canonicalize}`; an AST
test (`tests/node/test_accounts_layering.py`) enforces it.
"""
