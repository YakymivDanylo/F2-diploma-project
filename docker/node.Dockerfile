# One honest-node image (no attacker flags, hooks or env conditionals: Epic 5 uses its own image).
FROM python:3.13-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

# pip resolves the dependency ranges in pyproject.toml at build time (not pinned: a demo image).
COPY pyproject.toml ./
COPY src ./src
RUN pip install .

# The node runs as uid 10001. /data holds the chain file and its .pbft-state.json (one named
# volume per node; a new volume inherits this ownership). The entrypoint starts as root only to
# copy the keys into a tmpfs with mode 0600 and then drops privileges.
RUN mkdir -p /data /run/keys-src /run/node-keys \
    && chown 10001:10001 /data
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod 0755 /usr/local/bin/entrypoint.sh

EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
