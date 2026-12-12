"""Slice 3b-3: `AuthConfig` (PRD §3b FR-18; TC-AC-18.1, 18.2, 18.4, 18.5(a,b), 18.8, 18.11)."""

from __future__ import annotations

import dataclasses
from pathlib import Path

import pytest
from node_helpers import NodeEnv

from node.config import AuthConfig, ConfigError, NodeConfig, load_config

BOUNDS = {
  "SESSION_TTL_S": (60, 86_400),
  "MAX_SESSIONS_PER_ACCOUNT": (1, 100),
  "LOGIN_MAX_FAILURES_PER_USERNAME": (1, 1000),
  "LOGIN_MAX_FAILURES_PER_IP": (1, 10_000),
  "LOGIN_FAILURE_WINDOW_S": (10, 86_400),
  "LOGIN_LOCKOUT_S": (10, 86_400),
  "LOGIN_MAX_TRACKED_KEYS": (100, None),
  "LOGIN_MAX_CONCURRENT_HASHES": (1, 16),
}
FIELD = {name: name.lower() for name in BOUNDS}


def _config(node_env: NodeEnv, **extra: str) -> NodeConfig:
  return load_config({**node_env.env, **extra})


def test_defaults_tc_ac_18_1(node_env: NodeEnv) -> None:
  config = _config(node_env)
  assert config.auth == AuthConfig()
  assert (config.auth.session_ttl_s, config.auth.max_sessions_per_account) == (3600, 5)
  assert config.auth.login_max_failures_per_username == 5
  assert config.auth.login_max_failures_per_ip == 20
  assert (config.auth.login_failure_window_s, config.auth.login_lockout_s) == (300, 900)
  assert config.auth.login_max_tracked_keys == 10_000
  assert config.auth.login_max_concurrent_hashes == 2
  assert config.accounts_dir == Path(node_env.env["CHAIN_PATH"]).parent / "accounts"


@pytest.mark.parametrize("name", sorted(BOUNDS))
def test_boundaries_are_accepted_tc_ac_18_2(node_env: NodeEnv, name: str) -> None:
  low, high = BOUNDS[name]
  for value in (low,) if high is None else (low, high):
    config = _config(node_env, **{name: str(value)})
    assert getattr(config.auth, FIELD[name]) == value


@pytest.mark.parametrize("name", sorted(BOUNDS))
def test_invalid_values_name_the_variable_tc_ac_18_4(node_env: NodeEnv, name: str) -> None:
  """Traceability: TC-AC-4.14."""
  low, high = BOUNDS[name]
  bad = [str(low - 1), "abc", "1.5", "", "   "]
  if high is not None:
    bad.append(str(high + 1))
  for value in bad:
    with pytest.raises(ConfigError) as info:
      _config(node_env, **{name: value})
    assert name in str(info.value), value


def test_accounts_dir_empty_or_a_file_is_a_config_error_tc_ac_18_5(
  node_env: NodeEnv, tmp_path: Path
) -> None:
  for value in ("", "  "):
    with pytest.raises(ConfigError) as info:
      _config(node_env, ACCOUNTS_DIR=value)
    assert "ACCOUNTS_DIR" in str(info.value)
  a_file = tmp_path / "plain-file"
  a_file.write_text("x", encoding="utf-8")
  with pytest.raises(ConfigError) as info:
    _config(node_env, ACCOUNTS_DIR=str(a_file))
  assert "ACCOUNTS_DIR" in str(info.value)


def test_accounts_dir_missing_or_existing_is_not_a_config_error(
  node_env: NodeEnv, tmp_path: Path
) -> None:
  missing = tmp_path / "not-yet" / "accounts"
  assert _config(node_env, ACCOUNTS_DIR=str(missing)).accounts_dir == missing
  assert not missing.exists()  # creating it is the store's job (FR-6), not the config's
  assert _config(node_env, ACCOUNTS_DIR=str(tmp_path)).accounts_dir == tmp_path


def test_whitespace_parity_with_epic3_parser_tc_ac_18_8(node_env: NodeEnv) -> None:
  config = _config(node_env, SESSION_TTL_S=" 3600 ", FORWARD_ACK_TIMEOUT_MS=" 2000 ")
  assert config.auth.session_ttl_s == 3600 and config.forward_ack_timeout_ms == 2000


def test_auth_config_is_frozen_and_independent_tc_ac_18_11(node_env: NodeEnv) -> None:
  config = _config(node_env)
  with pytest.raises(dataclasses.FrozenInstanceError):
    config.auth.session_ttl_s = 1  # type: ignore[misc]
  with pytest.raises(ConfigError) as info:
    _config(node_env, MAX_PAGE_SIZE="0")
  assert "MAX_PAGE_SIZE" in str(info.value)


@pytest.mark.parametrize(
  "bypass",
  ["AUTH_DISABLED", "INSECURE_DEV_MODE", "DISABLE_AUTH", "NO_AUTH", "TRUSTED_PROXIES"],
)
def test_no_bypass_or_proxy_setting_exists_tc_ac_25_7(node_env: NodeEnv, bypass: str) -> None:
  """Traceability: TC-AC-18.6."""
  config = _config(node_env, **{bypass: "1"})
  assert config == _config(node_env)
  fields = {f.name for f in dataclasses.fields(AuthConfig)}
  assert not any(word in name for name in fields for word in ("disable", "bypass", "proxy"))
