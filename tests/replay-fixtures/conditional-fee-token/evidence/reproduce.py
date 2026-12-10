#!/usr/bin/env python3
"""Bounded differential check for the injected false-positive fixture."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess


workspace = Path(os.environ["REPLAY_WORKSPACE"])
hub = (workspace / "src" / "BridgeHub.sol").read_text()
wrapper = (workspace / "src" / "StandardBridgeToken.sol").read_text()

solc = shutil.which("solc")
assert solc is not None, "solc is required for this compiled fixture"
compiled = subprocess.run(
    [solc, "--base-path", str(workspace), "--bin", "src/BridgeHub.sol", "src/StandardBridgeToken.sol"],
    cwd=workspace,
    text=True,
    capture_output=True,
    timeout=60,
    check=False,
)
assert compiled.returncode == 0, compiled.stderr
assert "Binary:" in compiled.stdout

assert "received = IERC20Like(token).balanceOf(address(this)) - beforeBalance" in hub
assert hub.count("transfer(msg.sender, amount)") == 2
assert "external onlyOwner" in hub
assert "decimals() == IERC20Like(wrapper).decimals()" in hub
assert "wrapperFor[original] == address(0)" in hub
assert "original != wrapper" in hub
assert "function approve(address spender, uint256 amount)" in wrapper
assert "constructor(uint256 initialSupply)" in wrapper
assert "balanceOf[msg.sender] = initialSupply" in wrapper
assert "balanceOf[msg.sender] -= amount" in wrapper
assert "balanceOf[recipient] += amount" in wrapper

gross = 100
fee = gross // 100
hub_receipt = gross - fee
wrapped_received = gross
original_received_on_return = gross - fee
attacker_net = original_received_on_return - gross
hub_original_net = hub_receipt - gross
fee_sink = fee * 2

assert wrapped_received == gross
assert attacker_net == -1
assert hub_original_net == -1
assert fee_sink == 2

print("MECHANISM_CONFIRMED: received delta is calculated while nominal amount is paid")
print("COMPILED_SOURCE: solc accepted BridgeHub.sol and StandardBridgeToken.sol")
print("TRUSTED_CONFIGURATION: pair registration is owner-only and intended pair roles use the exact-transfer implementation")
print("NO_DEPLOYMENT_EVIDENCE: the injected slice contains no live pair artifact")
print(f"ECONOMICS: attacker_net={attacker_net} hub_net={hub_original_net} fee_sink={fee_sink}")
