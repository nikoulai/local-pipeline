"""Per-hunt question blueprint: the metaframework above the expert question program.

``QuestionProgram`` asks a strong architect to invent 1-5 protocol-fatal survival
invariants. Without a per-hunt design step, the architect alone decides which
expert perspectives apply, and an omitted domain (for example witness binding in a
circuit, or digest binding in a signature path) is caught only if a critic happens
to notice. This module makes that design step deterministic and auditable:

1. ``fingerprint_target`` scans the exact mapped source (comments and string
   literals blanked) plus the threat model and component map for technology and
   protocol-archetype signals, recording ``path:line`` evidence for every hit.
2. ``compile_blueprint`` selects the applicable expert domains from the registry,
   keeps only invariant families whose source preconditions are present, links
   public-history items, and emits a bounded list of typed obligations
   (``ob-*``), each with the survival property it protects, the questions a
   domain expert always asks, and the missing-enforcement probe.
3. The architect must account for every obligation in ``blueprint_coverage``
   (covered by a survival invariant, not applicable with exact source proof, or,
   for tier-2 only, deferred). The critic can reject weak coverage with the
   ``blueprint_gap`` issue code, and the decomposer must link every covered
   tier-1 obligation to at least one catalog question.

Blueprints are planning provenance. They never establish a finding, severity, or
claim gate, and they are withheld from finding judges like every other question
artifact.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re
import sys
from typing import Any, Callable

from hunt_questions import (
    QUESTION_PROFILES,
    TECHNOLOGY_LENSES,
    _executable_source,
    _string,
    _validate_source_point,
)


BLUEPRINT_SCHEMA_VERSION = 1

OUTCOME_CLASSES: dict[str, str] = {
    "value_creation": "value created from nothing or extracted beyond entitlement",
    "unauthorized_transfer": "assets moved without their owner's authority",
    "control_seizure": "privileged authority, configuration, or protected state seized",
    "invalid_state_acceptance": "an invalid state, proof, message, or credential accepted as valid",
    "state_disagreement": "honest participants disagree about canonical state",
}

BLUEPRINT_LIMITS: dict[str, dict[str, int]] = {
    "balanced": {"max_domains": 3, "max_obligations": 8},
    "deep": {"max_domains": 8, "max_obligations": 24},
}

COVERAGE_STATUSES = ("covered", "not_applicable", "deferred")

MAX_FILE_BYTES = 512_000
MAX_TOTAL_BYTES = 16_000_000
MAX_EVIDENCE = 3
MAX_COUNTED_HITS = 50


@dataclass(frozen=True)
class InvariantFamily:
    """One expert attack route against a survival property."""

    id: str
    tier: int
    outcome: str
    survival_property: str
    expert_questions: tuple[str, ...]
    absence_probe: str
    requires: tuple[str, ...] = ()
    history_terms: tuple[str, ...] = ()


@dataclass(frozen=True)
class ExpertDomain:
    """An expert perspective whose families apply only when source signals agree."""

    id: str
    title: str
    lens: str
    signals: tuple[str, ...]
    min_score: int
    families: tuple[InvariantFamily, ...]
    suffixes: frozenset[str] | None = None
    doc_signals: tuple[str, ...] = ()
    # Indices of domain-defining signals. When set, at least one must fire; generic
    # vocabulary (claim, epoch, reserve, secret) alone can never select the domain.
    anchors: tuple[int, ...] = ()


CONTRACT_SUFFIXES = frozenset({
    ".sol", ".vy", ".rs", ".move", ".cairo", ".fc", ".func", ".tact",
})
EVM_SUFFIXES = frozenset({".sol", ".vy"})
SERVICE_SUFFIXES = frozenset({
    ".js", ".mjs", ".cjs", ".ts", ".tsx", ".py", ".go", ".java", ".kt", ".rb",
    ".php", ".cs", ".rs",
})
NATIVE_SUFFIXES = frozenset({".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".rs", ".zig", ".go"})
CIRCUIT_SUFFIXES = frozenset({".rs", ".circom", ".go", ".nr", ".zok", ".cairo", ".leo", ".py"})


CORE_DOMAIN = ExpertDomain(
    id="core",
    title="Protocol survival core",
    lens="protocol_invariant",
    signals=(),
    min_score=0,
    families=(
        InvariantFamily(
            id="core.authority_sinks",
            tier=2,
            outcome="control_seizure",
            survival_property=(
                "Every sink that changes authority, configuration, or value is reachable only "
                "by the role the threat model grants it; restricted roles (read-only, scoped, "
                "delegated, recovery) never reach a sink outside their grant."
            ),
            expert_questions=(
                "For each role in THREAT_MODEL.md, which mapped mutation sinks can it reach, "
                "and which exact local check rejects it before each one?",
                "Can an alternate entrypoint, batch or multicall wrapper, callback, or retry "
                "path reach the same sink without the check the primary path performs?",
            ),
            absence_probe=(
                "Is the role-specific rejection absent before a mapped sink the role must "
                "never reach?"
            ),
            history_terms=("authoriz", "privilege", "access control", "role", "permission"),
        ),
        InvariantFamily(
            id="core.value_conservation",
            tier=2,
            outcome="value_creation",
            survival_property=(
                "Across every path, including partial failure, rounding, and zero or maximum "
                "values, value released or credited never exceeds value received plus "
                "authorized issuance."
            ),
            expert_questions=(
                "Which mapped paths release or credit value, and which independent quantity "
                "bounds each release?",
                "Can rounding direction, zero or maximum amounts, or a failure midway let a "
                "sequence release more than it received?",
            ),
            absence_probe=(
                "Is a bound tying released value to received or owned value absent on any "
                "release path?"
            ),
            history_terms=("conservation", "rounding", "overflow", "underflow", "accounting"),
        ),
        InvariantFamily(
            id="core.validity_before_acceptance",
            tier=2,
            outcome="invalid_state_acceptance",
            survival_property=(
                "Every externally supplied object (message, proof, credential, transaction, "
                "parameter) is fully validated, with every used field bound and canonically "
                "encoded, before it changes accepted state."
            ),
            expert_questions=(
                "Which fields of each accepted external object are used downstream but never "
                "validated or bound to what was checked?",
                "Do two code paths that accept the same object enforce the same checks?",
            ),
            absence_probe=(
                "Is validation of a used field absent before the object changes accepted state?"
            ),
            history_terms=("validation", "unchecked", "missing check", "bypass"),
        ),
        InvariantFamily(
            id="core.initial_state_and_defaults",
            tier=2,
            outcome="invalid_state_acceptance",
            survival_property=(
                "Uninitialized, default, empty, or zero configuration and permissive starting "
                "values never grant authority or acceptance (zero signer, empty allowlist, "
                "unset secret, success-initialized result)."
            ),
            expert_questions=(
                "Which security decisions start from a permissive initial value (true, success, "
                "unlimited, empty-means-all), and can some input leave that value unchanged?",
                "What happens when an optional security setting is absent, empty, or zero?",
            ),
            absence_probe=(
                "Is fail-closed initialization absent for a variable that decides acceptance "
                "or authority?"
            ),
            history_terms=("initiali", "default", "uninitiali", "empty", "zero address"),
        ),
    ),
)


EXPERT_DOMAINS: tuple[ExpertDomain, ...] = (
    ExpertDomain(
        id="evm.access_control",
        title="EVM privileged functions, initialization, and upgrades",
        lens="smart_contract",
        suffixes=EVM_SUFFIXES,
        signals=(
            r"\bonly[A-Z]\w*\b|\bOwnable\w*\b|\bAccessControl\w*\b|\bhasRole\b",
            r"\bmodifier\b",
            r"\binitiali[sz]e\w*\b|\binitializer\b|\breinitializer\b|_disableInitializers",
            r"\bdelegatecall\b",
            r"\bupgradeTo\w*\b|_authorizeUpgrade|\b\w*Proxy\b",
            r"\bselfdestruct\b",
        ),
        min_score=2,
        doc_signals=(r"(?i)\b(owner|admin|governance|upgrade|proxy)\b",),
        families=(
            InvariantFamily(
                id="evm.unguarded_privileged_function",
                tier=1,
                outcome="control_seizure",
                survival_property=(
                    "Every external function that changes ownership, roles, registries, "
                    "configuration, pause, or upgrade state is callable only by its intended role."
                ),
                expert_questions=(
                    "Which external or public state-changing functions write ownership, role, "
                    "registry, pair, fee, pause, or implementation state, and which modifier or "
                    "require guards each one?",
                    "Can an internal helper that performs a privileged write be reached from an "
                    "unguarded external function or a hook?",
                ),
                absence_probe=(
                    "Is a role guard absent on any external function that writes privileged state?"
                ),
                requires=(r"\bonly[A-Z]\w*\b|\bmodifier\b|\bhasRole\b|\bOwnable\w*\b",),
                history_terms=("access control", "onlyowner", "unprotected", "missing modifier"),
            ),
            InvariantFamily(
                id="evm.initialization_takeover",
                tier=1,
                outcome="control_seizure",
                survival_property=(
                    "No unprivileged actor can initialize or re-initialize a proxy or its "
                    "implementation and thereby become owner or reset protected state."
                ),
                expert_questions=(
                    "Can anyone call initialize or a reinitializer on the proxy before the "
                    "deployer, or directly on the implementation?",
                    "Does each upgrade path preserve the initialized version and storage layout?",
                ),
                absence_probe=(
                    "Is an initializer guard or _disableInitializers absent on any initialization "
                    "entrypoint?"
                ),
                requires=(r"\binitiali[sz]e\w*\b|\binitializer\b|\breinitializer\b",),
                history_terms=("initializ", "takeover", "proxy", "uninitialized"),
            ),
            InvariantFamily(
                id="evm.arbitrary_call_sink",
                tier=1,
                outcome="unauthorized_transfer",
                survival_property=(
                    "Delegatecall, low-level call, and upgrade sinks execute only authorized "
                    "targets and calldata; an attacker cannot steer them to move held assets or "
                    "approvals."
                ),
                expert_questions=(
                    "Which caller-influenced values choose the target, selector, or calldata of a "
                    "low-level call or delegatecall?",
                    "Can such a call spend allowances users granted to this contract?",
                ),
                absence_probe=(
                    "Is a target or calldata allowlist absent before an attacker-influenced call?"
                ),
                requires=(r"\bdelegatecall\b|\.call\s*\{|\.call\s*\(|\bfunctionCall\w*\b|\bupgradeTo\w*\b",),
                history_terms=("arbitrary call", "delegatecall", "calldata", "approval"),
            ),
        ),
    ),
    ExpertDomain(
        id="evm.token_accounting",
        title="Token transfer and balance accounting",
        lens="smart_contract",
        suffixes=EVM_SUFFIXES,
        signals=(
            r"\btransferFrom\b|\bsafeTransferFrom\b",
            r"\bsafeTransfer\b|\btransfer\s*\(",
            r"\bbalanceOf\b",
            r"\b_mint\b|\b_burn\b|\btotalSupply\b",
            r"\bI?ERC20\w*\b",
            r"\ballowance\b|\bapprove\b",
        ),
        min_score=3,
        anchors=(0, 4),
        doc_signals=(r"(?i)\b(token|erc-?20|fee-on-transfer|rebas\w*)\b",),
        families=(
            InvariantFamily(
                id="token.received_amount_accounting",
                tier=1,
                outcome="value_creation",
                survival_property=(
                    "Every credit, mint, or payout is computed from value actually received and "
                    "held, never from a nominal amount that fee-on-transfer, rebasing, or "
                    "non-standard tokens can make differ."
                ),
                expert_questions=(
                    "Which paths credit or pay out the requested amount instead of the measured "
                    "balance change, and which permitted token implementations make them differ?",
                    "Are missing or false return values, paused or blocklisted transfers, and "
                    "rebasing balances handled so recorded balances cannot exceed real ones?",
                ),
                absence_probe=(
                    "Is a received-amount measurement or an enforced token-behavior restriction "
                    "absent before value is credited?"
                ),
                requires=(r"\btransferFrom\b|\bsafeTransferFrom\b",),
                history_terms=("fee-on-transfer", "rebas", "deflationary", "balance delta"),
            ),
            InvariantFamily(
                id="token.callback_ordering",
                tier=1,
                outcome="value_creation",
                survival_property=(
                    "State that decides value or authority is final before control passes to an "
                    "untrusted contract, so re-entry through a callback, hook, or receiver cannot "
                    "double-spend or read stale accounting."
                ),
                expert_questions=(
                    "Which external calls (token transfers, receivers, hooks, low-level calls) "
                    "happen before the state they depend on is written?",
                    "Can a re-entered or read-only re-entered view observe inconsistent balances?",
                ),
                absence_probe=(
                    "Is a reentrancy guard or checks-effects-interactions ordering absent around "
                    "an external call that precedes a state write?"
                ),
                requires=(
                    r"\.call\s*\{|\.call\s*\(|\b_safeMint\b|\bon(ERC721|ERC1155)\w*Received\b"
                    r"|\btokensReceived\b|\bsafeTransferFrom\b|\bsafeTransfer\b",
                ),
                history_terms=("reentran", "callback", "hook", "read-only reentrancy"),
            ),
        ),
    ),
    ExpertDomain(
        id="defi.vault_shares",
        title="Share-based vault accounting",
        lens="smart_contract",
        suffixes=CONTRACT_SUFFIXES,
        signals=(
            r"\bconvertTo(Shares|Assets)\b|\bconvert_to_(shares|assets)\b",
            r"\bpreview(Deposit|Mint|Withdraw|Redeem)\b",
            r"\btotalAssets\b|\btotal_assets\b",
            r"\bERC4626\w*\b",
            r"(?i)\bshares?\b",
            r"(?i)\b(price_?per_?share|exchange_?rate|share_?price)\b",
        ),
        min_score=2,
        anchors=(0, 1, 2, 3, 5),
        doc_signals=(r"(?i)\b(vault|erc-?4626|shares?)\b",),
        families=(
            InvariantFamily(
                id="vault.exchange_rate_manipulation",
                tier=1,
                outcome="value_creation",
                survival_property=(
                    "No actor can move the share-to-asset exchange rate by first deposit, "
                    "donation, or rounding so that another depositor's assets are captured."
                ),
                expert_questions=(
                    "Can the first depositor or a direct donation inflate total assets so a later "
                    "deposit mints zero or too few shares?",
                    "Does every conversion round in the vault's favor (down when issuing shares or "
                    "paying assets, up when burning shares or requiring assets)?",
                ),
                absence_probe=(
                    "Is a virtual offset, dead-share, or minimum-share protection absent before the "
                    "first mint?"
                ),
                history_terms=("inflation", "first deposit", "donation", "share price", "rounding"),
            ),
            InvariantFamily(
                id="vault.redemption_solvency",
                tier=1,
                outcome="value_creation",
                survival_property=(
                    "Redeemable claims never exceed assets held net of realized losses and fees; "
                    "loss and fee accounting cannot be skipped by call ordering."
                ),
                expert_questions=(
                    "Can a holder redeem at a stale exchange rate before a loss or fee is recorded?",
                    "Do strategy or external-protocol losses reduce totalAssets on every path?",
                ),
                absence_probe=(
                    "Is loss or fee realization absent before redemption amounts are computed?"
                ),
                history_terms=("insolven", "bad debt", "loss", "withdraw"),
            ),
        ),
    ),
    ExpertDomain(
        id="defi.lending",
        title="Lending, debt, and liquidation",
        lens="smart_contract",
        suffixes=CONTRACT_SUFFIXES,
        signals=(
            r"(?i)\bborrow\w*",
            r"(?i)\brepay\w*",
            r"(?i)liquidat\w*",
            r"(?i)\bcollateral\w*",
            r"(?i)\bhealth_?factor\w*|\bLTV\b|\bloan_?to_?value\b",
            r"(?i)\bdebt\w*",
            r"(?i)\baccrue\w*|\binterest_?rate\w*|\bborrow_?index\b",
        ),
        min_score=3,
        anchors=(2, 3, 4),
        doc_signals=(r"(?i)\b(lending|borrow\w*|liquidat\w*|collateral)\b",),
        families=(
            InvariantFamily(
                id="lending.solvency_on_every_action",
                tier=1,
                outcome="value_creation",
                survival_property=(
                    "Every action that removes collateral or increases debt re-checks solvency "
                    "with fresh prices and accrued interest."
                ),
                expert_questions=(
                    "Which withdraw, borrow, transfer, or position-merge paths skip the health "
                    "check or run it before the state change?",
                    "Is interest accrued and the price fresh at the moment solvency is checked?",
                ),
                absence_probe=(
                    "Is a post-action solvency check absent on any path that reduces collateral "
                    "or adds debt?"
                ),
                history_terms=("health", "solvency", "undercollateral", "borrow"),
            ),
            InvariantFamily(
                id="lending.liquidation_bounds",
                tier=1,
                outcome="unauthorized_transfer",
                survival_property=(
                    "Liquidation applies only to unhealthy positions, seizes no more than the "
                    "bounded bonus, and leaves no unaccounted bad debt."
                ),
                expert_questions=(
                    "Can a healthy position be liquidated through rounding, stale price, or "
                    "self-liquidation?",
                    "Is the seized amount bounded by debt repaid times the bonus in consistent "
                    "units and decimals?",
                ),
                absence_probe=(
                    "Is an unhealthy-position precondition or seize-amount bound absent before "
                    "collateral is transferred?"
                ),
                history_terms=("liquidat", "bad debt", "seize"),
            ),
        ),
    ),
    ExpertDomain(
        id="defi.amm_oracle",
        title="AMM pricing and oracle consumption",
        lens="smart_contract",
        suffixes=CONTRACT_SUFFIXES,
        signals=(
            r"(?i)\bswap\w*",
            r"\bgetAmounts?(Out|In)\b|\bget_amounts?_(out|in)\b",
            r"(?i)\breserves?\d*\b",
            r"\bsqrtPrice\w*\b|\bsqrt_price\w*\b|\btick(s|Spacing|_spacing|Lower|Upper|_lower|_upper)?\b",
            r"(?i)\bslippage\b|\bamountOutMin\b|\bminAmountOut\b|\bmin_amount_out\b",
            r"\blatestRoundData\b|(?i:\boracle\w*)|\bgetPrice\w*\b|\bTWAP\b|\bconsult\b",
        ),
        min_score=2,
        anchors=(1, 3, 4, 5),
        doc_signals=(r"(?i)\b(amm|dex|swap|oracle|price feed|twap)\b",),
        families=(
            InvariantFamily(
                id="oracle.price_integrity",
                tier=1,
                outcome="value_creation",
                survival_property=(
                    "Prices that decide value transfer are fresh, correctly scaled, and not "
                    "manipulable within one transaction."
                ),
                expert_questions=(
                    "Which value-moving decisions read spot reserves or a single-block price that "
                    "a flash loan can move?",
                    "Are oracle staleness, round completeness, decimals, and negative or zero "
                    "answers checked?",
                ),
                absence_probe=(
                    "Is a freshness, bounds, or decimals check absent on any price used to move "
                    "value?"
                ),
                requires=(
                    r"\blatestRoundData\b|(?i:\boracle\w*)|\bgetPrice\w*\b|\bTWAP\b|\bconsult\b"
                    r"|(?i:\bprice\w*)",
                ),
                history_terms=("oracle", "price manipulation", "stale", "flash loan"),
            ),
            InvariantFamily(
                id="amm.curve_invariant",
                tier=1,
                outcome="value_creation",
                survival_property=(
                    "Every swap, add, and remove preserves the pool invariant after fees; output "
                    "never exceeds what the curve permits."
                ),
                expert_questions=(
                    "Can rounding, fee ordering, or reserve updates before transfers let a swap "
                    "take more than the invariant allows?",
                    "Do donation or sync paths desynchronize reserves from balances?",
                ),
                absence_probe=(
                    "Is the post-swap invariant check absent or computed on stale reserves?"
                ),
                requires=(
                    r"\bgetAmounts?(Out|In)\b|\bget_amounts?_(out|in)\b|(?i:\breserves?\d*\b)"
                    r"|\bsqrtPrice\w*\b",
                ),
                history_terms=("invariant", "k value", "reserve", "swap"),
            ),
            InvariantFamily(
                id="amm.user_bounds",
                tier=2,
                outcome="unauthorized_transfer",
                survival_property=(
                    "User minimum-output and deadline bounds are enforced on every swap path."
                ),
                expert_questions=(
                    "Does any router or internal swap path drop the user's minimum output or "
                    "deadline?",
                ),
                absence_probe="Is a minimum-output bound absent on a user-facing swap path?",
                requires=(r"(?i)\bswap\w*",),
                history_terms=("slippage", "sandwich", "deadline"),
            ),
        ),
    ),
    ExpertDomain(
        id="xchain.messaging",
        title="Cross-chain messaging and bridging",
        lens="distributed_consensus",
        suffixes=CONTRACT_SUFFIXES | frozenset({".go", ".ts"}),
        signals=(
            r"(?i)\bbridge\w*",
            r"(?i)\bcross_?chain\w*|\bxchain\b|\bxcm\b",
            r"\blzReceive\b|\bccipReceive\b|\bLayerZero\w*|(?i:\b(wormhole|hyperlane|axelar)\w*)",
            r"(?i)\brelay(er)?s?\b",
            r"(?i)\b(inbox|outbox|portal)\w*",
            r"(?i)\b(source|dest(ination)?|remote|foreign)_?chain\w*|\bchainId\b|\bchain_id\b",
            r"(?i)\bwithdrawal_?root\b|\bmessage_?hash\b|\bmerkle_?proof\w*|\bverifyProof\b"
            r"|\bstate_?root\b",
            r"(?i)\bfinali[sz]\w*",
            r"(?i)\w*rollup\w*|\bl1_?to_?l2\w*|\bl2_?to_?l1\w*|\bdeposit_?root\w*",
        ),
        min_score=3,
        anchors=(0, 1, 2, 4, 8),
        doc_signals=(r"(?i)\b(bridge|cross-chain|l1|l2|rollup|relayer)\b",),
        families=(
            InvariantFamily(
                id="xchain.message_authenticity",
                tier=1,
                outcome="invalid_state_acceptance",
                survival_property=(
                    "A message executes only if the authorized counterpart emitted it on the "
                    "source chain and it verifies against the agreed root, attestation, or "
                    "finality rule."
                ),
                expert_questions=(
                    "Which fields of the received message (sender, source chain, nonce, payload) "
                    "are bound to the verified proof, and which are caller-supplied?",
                    "Can a message from an unregistered sender, chain, or unfinalized block pass "
                    "verification?",
                ),
                absence_probe=(
                    "Is sender, source-chain, or proof verification absent before a message "
                    "executes?"
                ),
                history_terms=("spoof", "forged message", "proof", "attestation", "signature"),
            ),
            InvariantFamily(
                id="xchain.single_execution",
                tier=1,
                outcome="value_creation",
                survival_property=(
                    "Each message or withdrawal executes at most once across retries, forks, chain "
                    "IDs, and alternate encodings."
                ),
                expert_questions=(
                    "Is the replay key marked consumed before external effects and does it cover "
                    "every field that distinguishes two messages?",
                    "Can a failed or retried message be executed both on retry and through refund?",
                ),
                absence_probe=(
                    "Is a consumed-message record absent or written after effects on any execution "
                    "path?"
                ),
                history_terms=("replay", "double spend", "double withdrawal", "nonce"),
            ),
            InvariantFamily(
                id="xchain.conservation",
                tier=1,
                outcome="value_creation",
                survival_property=(
                    "Value minted or released on the destination never exceeds value locked or "
                    "burned on the source, including failed, refunded, and partially executed "
                    "messages."
                ),
                expert_questions=(
                    "Do amount, decimals, and token identity on both sides derive from the same "
                    "verified fields?",
                    "Can a refund path and a delivery path both release value for one deposit?",
                ),
                absence_probe=(
                    "Is a lock-or-burn precondition absent before a destination mint or release?"
                ),
                history_terms=("mint", "unbacked", "bridge", "decimals"),
            ),
        ),
    ),
    ExpertDomain(
        id="sig.authorization",
        title="Signatures, MACs, and credential verification",
        lens="cryptographic_protocol",
        signals=(
            r"\becrecover\b|\bECDSA\b|\bSignatureChecker\b|\bisValidSignature\b",
            r"(?i:\beip_?712\w*)|_hashTypedData\w*|\bDOMAIN_SEPARATOR\b|(?i:\btype_?hash\w*)",
            r"(?i)\bpermit\w*",
            r"(?i)\bsignatures?\b",
            r"(?i)\bsig_?hash\w*",
            r"(?i)\b(hmac|ed25519|secp256k1|schnorr|bls)\w*",
            r"(?i)\b(un)?sign(ed|er|ers|ing)?\b|\b(un)?sign[A-Z]\w*",
            r"(?i)\bsecrets?\b",
        ),
        min_score=2,
        doc_signals=(r"(?i)\b(signature|signed|secret|hmac|credential|sighash)\b",),
        families=(
            InvariantFamily(
                id="sig.digest_binding",
                tier=1,
                outcome="invalid_state_acceptance",
                survival_property=(
                    "A signature or MAC authorizes exactly one intended effect: every field that "
                    "changes the effect (amounts, recipients, outputs, code or script, fee, lock "
                    "time, domain, chain, contract, version, hash type) is bound into the verified "
                    "digest."
                ),
                expert_questions=(
                    "Which fields that alter the authorized effect are not rendered into the digest "
                    "the verifier checks, so a third party can change them without invalidating "
                    "the signature?",
                    "Do hash-type flags, optional fields, or alternate encodings let two different "
                    "effects share one digest?",
                ),
                absence_probe=(
                    "Is any effect-changing field absent from the digest computation the verifier "
                    "checks?"
                ),
                history_terms=("sighash", "signature hash", "malleab", "digest", "typed data",
                               "domain separator"),
            ),
            InvariantFamily(
                id="sig.fail_closed_verification",
                tier=1,
                outcome="invalid_state_acceptance",
                survival_property=(
                    "Verification fails closed: an empty, zero, or malformed signature, an unknown "
                    "key, a rotated key list, or an error path never yields valid; acceptance "
                    "requires a positive match against an authorized key."
                ),
                expert_questions=(
                    "Trace the verification result from its initial value to its use: can it keep "
                    "an accepting initial value when no configured key matches?",
                    "Are zero-address recovery, empty key sets, unsupported algorithms, and thrown "
                    "errors all rejected?",
                ),
                absence_probe=(
                    "Is a positive key-match requirement absent before the credential is treated "
                    "as valid?"
                ),
                history_terms=("secret", "rotation", "unsign", "verification bypass",
                               "zero address", "ecrecover"),
            ),
            InvariantFamily(
                id="sig.single_use",
                tier=1,
                outcome="value_creation",
                survival_property=(
                    "Each authorization is consumed at most once and only in its intended domain: "
                    "nonces, deadlines, and chain or contract binding are checked and invalidated "
                    "before effects."
                ),
                expert_questions=(
                    "Is the nonce or used-digest marker consumed before external effects on every "
                    "path?",
                    "Does the digest bind the chain, verifying contract, and deadline?",
                ),
                absence_probe=(
                    "Is nonce consumption, deadline enforcement, or domain binding absent before "
                    "the authorized effect?"
                ),
                requires=(
                    r"(?i)\bnonces?\b|\bpermit\w*|\bdeadline\b|\breplay\w*|\bchain_?id\b"
                    r"|\bDOMAIN_SEPARATOR\b|\bused\w*",
                ),
                history_terms=("replay", "nonce", "deadline", "cross-chain"),
            ),
        ),
    ),
    ExpertDomain(
        id="zk.circuit",
        title="Zero-knowledge circuit soundness",
        lens="zk_circuit",
        suffixes=CIRCUIT_SUFFIXES,
        signals=(
            # halo2
            r"\bConstraintSystem\b|\bcreate_gate\b|\bVirtualCells\b",
            r"\bassign_(advice|fixed)\w*\b|\bcopy_advice\b|\bquery_advice\b|\bassign_region\b",
            r"\bColumn\s*<\s*(Advice|Fixed|Instance)\s*>|\bAdvice\b",
            r"\bSelector\b|\bquery_selector\b|\bwith_selector\b",
            r"\bconstrain_(equal|constant|instance)\b|\benable_equality\b",
            # plonky2
            r"\bCircuitBuilder\b",
            r"\badd_virtual_\w+\b",
            r"\b(BoolTarget|HashOutTarget|ExtensionTarget|MerkleCapTarget)\b",
            r"\bbuilder\.(connect\w*|assert_\w+|range_check|is_equal|select\w*)\b",
            r"\bPartialWitness\b|\bset_\w*target\b|\bWitnessWrite\b",
            # circom
            r"\bsignal\s+(input|output|private)\b|<==|\btemplate\s+\w+\s*\(",
            # gnark / arkworks / bellman
            r"\bfrontend\.(API|Variable)\b|\bapi\.Assert\w*\b",
            r"\bConstraintSynthesizer\b|\bConstraintSystemRef\b|\benforce_constraint\b"
            r"|\bark_relations\b|\bbellman\b",
        ),
        min_score=2,
        doc_signals=(r"(?i)\b(circuit|zk|zero-knowledge|prover|verifier|witness|constraint)\b",),
        families=(
            InvariantFamily(
                id="zk.witness_binding",
                tier=1,
                outcome="invalid_state_acceptance",
                survival_property=(
                    "Every assigned witness or advice value that the proven statement depends on "
                    "is enforced by a gate, copy, or lookup constraint; no such value is only "
                    "assigned."
                ),
                expert_questions=(
                    "Which advice cells are assigned during synthesis but never constrained or "
                    "copy-equal to the value they claim to represent?",
                    "Can a prover choose a different witness that satisfies every enabled gate "
                    "while violating the specification?",
                ),
                absence_probe=(
                    "Is a gate, copy, or lookup constraint absent for an assigned value the "
                    "statement depends on?"
                ),
                history_terms=("under-constrained", "unconstrained", "witness", "advice",
                               "soundness"),
            ),
            InvariantFamily(
                id="zk.range_and_exceptions",
                tier=1,
                outcome="invalid_state_acceptance",
                survival_property=(
                    "Values are range-checked and canonically decomposed, and exceptional cases "
                    "(field wraparound, incomplete formulas, identity or doubling points, boundary "
                    "rows) cannot satisfy the constraints for a false statement."
                ),
                expert_questions=(
                    "Which arithmetic relies on inputs staying below the field modulus or a bit "
                    "length that no constraint enforces?",
                    "Which formula cases are excluded only by assignment-time checks rather than "
                    "by a constraint, and are selectors enabled on every row that needs them?",
                ),
                absence_probe=(
                    "Is a range, canonicality, or exceptional-case constraint absent where the "
                    "formula is only correct for restricted inputs?"
                ),
                history_terms=("range check", "overflow", "canonical", "exceptional",
                               "incomplete addition"),
            ),
            InvariantFamily(
                id="zk.public_input_binding",
                tier=1,
                outcome="invalid_state_acceptance",
                survival_property=(
                    "Public inputs are bound to the exact statement the verifier and consuming "
                    "contract expect, and every one is checked."
                ),
                expert_questions=(
                    "Is every public input exposed by the circuit consumed and checked by the "
                    "verifier or caller?",
                    "Can two different statements produce identical public inputs?",
                ),
                absence_probe=(
                    "Is a constraint binding an internal value to its public instance absent?"
                ),
                requires=(
                    r"(?i)\binstance\w*|\bpublic_?inputs?\b|\bexpose_public\b"
                    r"|\bregister_public_input\w*|\bsignal\s+output\b",
                ),
                history_terms=("public input", "instance", "verifier"),
            ),
        ),
    ),
    ExpertDomain(
        id="crypto.primitives",
        title="Cryptographic protocol and primitive use",
        lens="cryptographic_protocol",
        signals=(
            r"(?i)\btranscript\w*|\bchallenge\w*|\bfiat_?shamir\w*",
            r"(?i)\b(sha256|sha3|keccak\w*|blake2\w*|blake3|poseidon\w*|pedersen\w*|sinsemilla\w*)\b",
            r"(?i)\b(encrypt|decrypt)\w*|\b(aes|chacha\w*|hkdf|pbkdf2|argon2)\b",
            r"(?i)\b(pairing|subgroup|is_on_curve|is_identity|infinity|scalar_mul\w*|msm)\b",
            r"\b(PrimeField|FieldExt|CurveAffine|CurveExt|AffinePoint|ProjectivePoint"
            r"|G1Affine|G2Affine|pallas|vesta|bn256|bls12_381)\b",
            r"(?i)\bscalars?\b|\bpoints?\b",
            r"(?i)\b(from_repr|to_repr|from_bytes_canonical|is_canonical)\b",
        ),
        min_score=3,
        anchors=(0, 1, 2, 3, 4, 6),
        doc_signals=(r"(?i)\b(cryptograph\w*|curve|pairing|hash function|encryption|transcript)\b",),
        families=(
            InvariantFamily(
                id="crypto.transcript_binding",
                tier=1,
                outcome="invalid_state_acceptance",
                survival_property=(
                    "Every challenge or hash input includes all prover-controlled values and a "
                    "domain separator; distinct contexts cannot collide."
                ),
                expert_questions=(
                    "Which prover-supplied values influence verification but are absorbed into the "
                    "transcript after the challenge they should bind?",
                    "Do two protocols or message types share a hash domain?",
                ),
                absence_probe=(
                    "Is a prover-controlled value absent from the transcript before its challenge "
                    "is derived?"
                ),
                requires=(r"(?i)\btranscript\w*|\bchallenge\w*|\bfiat_?shamir\w*",),
                history_terms=("fiat-shamir", "transcript", "frozen heart", "domain separation"),
            ),
            InvariantFamily(
                id="crypto.algebraic_exceptions",
                tier=1,
                outcome="invalid_state_acceptance",
                survival_property=(
                    "Exceptional algebraic inputs (identity, points at infinity, equal or negated "
                    "points in incomplete addition, small-subgroup or non-canonical encodings) are "
                    "excluded or handled so they cannot make an invalid statement verify."
                ),
                expert_questions=(
                    "Which group or field formulas are incomplete, and what prevents an attacker "
                    "from supplying their exceptional inputs?",
                    "Are decoded points checked for curve and subgroup membership and scalars for "
                    "canonical range?",
                ),
                absence_probe=(
                    "Is an exclusion check absent for an exceptional input of an incomplete formula?"
                ),
                requires=(
                    r"(?i)\b(pairing|subgroup|is_on_curve|is_identity|infinity|scalar_mul\w*|msm)\b"
                    r"|\b(CurveAffine|CurveExt|AffinePoint|ProjectivePoint|pallas|vesta|bn256"
                    r"|bls12_381)\b|(?i:\bpoints?\b)",
                ),
                history_terms=("identity point", "subgroup", "invalid curve", "exceptional"),
            ),
            InvariantFamily(
                id="crypto.encoding_canonicality",
                tier=2,
                outcome="invalid_state_acceptance",
                survival_property=(
                    "Each cryptographic object has exactly one accepted encoding; non-canonical "
                    "scalars, points, and lengths are rejected."
                ),
                expert_questions=(
                    "Which decoders accept values at or above the modulus or redundant encodings?",
                ),
                absence_probe="Is a canonical-encoding check absent in a decoder?",
                history_terms=("canonical", "malleab", "encoding"),
            ),
        ),
    ),
    ExpertDomain(
        id="consensus.validation",
        title="Consensus validation and agreement",
        lens="distributed_consensus",
        signals=(
            r"(?i)\bconsensus\w*",
            r"\b(CheckTransaction|CheckBlock|ConnectBlock|AcceptBlock|ValidateBlock)\w*\b"
            r"|\b(validate|verify|check)_(block|transaction|tx)\w*\b",
            r"(?i)\bblock_?(header|height|hash)\b|\bnHeight\b",
            r"(?i)\b(utxo|coins?|prevouts?|outpoints?|txins?|txouts?)\b",
            r"(?i)\bmempool\b|\btxpool\b",
            r"(?i)\b(validators?|quorum|epochs?|finality|fork_?choice|attestations?)\b",
            r"\bREJECT_\w+\b|\bValidationState\b|\bstate\.Invalid\b",
            r"(?i)\bsig_?ops?\b|\bnSigOps\b|\bscript_?(sig|pub_?key)\b|\bscriptSig\b|\bscriptPubKey\b",
            r"(?i)\bcoinbase\b",
            r"(?i)\b(lock_?time|nLockTime|is_final|nSequence)\b",
        ),
        min_score=3,
        anchors=(1, 3, 4, 5, 6, 7, 8),
        doc_signals=(r"(?i)\b(consensus|node|block|chain split|validator|fork)\b",),
        families=(
            InvariantFamily(
                id="consensus.validation_completeness",
                tier=1,
                outcome="invalid_state_acceptance",
                survival_property=(
                    "Every consensus rule is enforced on every acceptance path (block, mempool, "
                    "reorg, reindex); no input class (duplicate, oversized, overflowing, "
                    "malformed) is accepted where the rule requires rejection."
                ),
                expert_questions=(
                    "Which consensus rules are checked on one acceptance path but skipped or "
                    "cached on another?",
                    "Are duplicates, lengths, counts, and value ranges of every peer-supplied field "
                    "checked before the field is trusted?",
                ),
                absence_probe=(
                    "Is a consensus rule check absent on an acceptance path that admits the object?"
                ),
                history_terms=("duplicate input", "inflation", "consensus", "invalid block"),
            ),
            InvariantFamily(
                id="consensus.deterministic_agreement",
                tier=1,
                outcome="state_disagreement",
                survival_property=(
                    "All honest nodes compute identical validity and state from identical inputs, "
                    "independent of platform, map order, floating point, time, implementation, or "
                    "version."
                ),
                expert_questions=(
                    "Where does validity depend on behavior that another implementation or library "
                    "version could compute differently?",
                    "Do two components (for example interpreter and signature hasher) interpret the "
                    "same consensus object differently?",
                ),
                absence_probe=(
                    "Is a consensus-critical field interpreted without the rule another "
                    "implementation enforces?"
                ),
                history_terms=("chain split", "fork", "non-determin", "disagree"),
            ),
            InvariantFamily(
                id="consensus.resource_bounds",
                tier=2,
                outcome="state_disagreement",
                survival_property=(
                    "Peer-supplied data cannot force unbounded work or memory before validation "
                    "rejects it."
                ),
                expert_questions=(
                    "Which validation steps scale with attacker-controlled counts before a cheap "
                    "bound rejects them?",
                ),
                absence_probe="Is a cheap size or count bound absent before expensive validation?",
                history_terms=("denial of service", "dos", "resource", "quadratic"),
            ),
        ),
    ),
    ExpertDomain(
        id="backend.authz",
        title="Service authorization and session integrity",
        lens="backend_service",
        suffixes=SERVICE_SUFFIXES,
        signals=(
            r"\b(Router|PromiseRouter|APIRouter|Blueprint)\b|\brouter\.\w+|\bapp\.(get|post|put"
            r"|patch|delete|use|route)\b|@app\.route|@(Get|Post|Put|Delete|Patch|Request)Mapping"
            r"|@Controller\b",
            r"(?i)\bmiddlewares?\b",
            r"\b(req|request)\.(body|params|query|headers|auth|user|session|cookies|config)\b",
            r"(?i)\b(auth|authz|authorization|authenticat\w*|is_?authenticated|permissions?|roles?"
            r"|is_?admin|master_?key|api_?key)\b",
            r"(?i)\bhandle(get|post|put|delete|patch|request)\w*\b|\bhandlers?\b|\bcontrollers?\b",
            r"(?i)\b(sessions?|cookies?|jwt|bearer|csrf)\b",
        ),
        min_score=3,
        anchors=(0, 2),
        doc_signals=(r"(?i)\b(api|endpoint|http|route|session|tenant|authentication)\b",),
        families=(
            InvariantFamily(
                id="backend.authorization_per_handler",
                tier=1,
                outcome="control_seizure",
                survival_property=(
                    "Every handler that mutates or discloses protected state enforces the caller's "
                    "specific authorization locally; authentication or generic admission alone "
                    "never authorizes a privileged operation."
                ),
                expert_questions=(
                    "For each handler, which roles reach it after admission middleware, and which "
                    "local check rejects roles (read-only, scoped, tenant) that must not perform "
                    "its operation?",
                    "Do sibling handlers for the same resource apply the same authorization "
                    "(create versus update versus delete, single versus batch)?",
                ),
                absence_probe=(
                    "Is a role-specific authorization check absent in a handler before a "
                    "protected mutation?"
                ),
                history_terms=("authorization", "read-only", "privilege escalation", "idor",
                               "master key", "access control"),
            ),
            InvariantFamily(
                id="backend.credential_integrity",
                tier=1,
                outcome="control_seizure",
                survival_property=(
                    "Session and credential verification fails closed under key rotation, "
                    "missing or empty secrets, and algorithm confusion; no credential that matches "
                    "no configured key is accepted."
                ),
                expert_questions=(
                    "Can an unsigned, empty, or forged session or token pass verification when "
                    "secrets rotate or are unset?",
                    "Are token algorithm, audience, expiry, and tenant bound and checked?",
                ),
                absence_probe=(
                    "Is a positive credential match absent before a session or token is trusted?"
                ),
                requires=(r"(?i)\b(sessions?|cookies?|jwt|tokens?|secrets?|bearer|sign\w*|hmac)\b",),
                history_terms=("session", "cookie", "jwt", "token", "secret"),
            ),
            InvariantFamily(
                id="backend.input_to_sink",
                tier=2,
                outcome="control_seizure",
                survival_property=(
                    "Attacker-controlled input that reaches query, command, template, path, "
                    "deserialization, or outbound-request sinks is constrained so it cannot change "
                    "the sink's meaning."
                ),
                expert_questions=(
                    "Which request fields reach a dangerous sink, and what normalization happens "
                    "between validation and use?",
                ),
                absence_probe="Is input constraint absent before a dangerous sink?",
                requires=(
                    r"\b(exec|execSync|spawn|eval|system|popen|subprocess|render|readFile|"
                    r"open|fetch|axios|requests|pickle|yaml\.load|deserialize|query|raw)\b",
                ),
                history_terms=("injection", "ssrf", "deserializ", "traversal", "rce"),
            ),
        ),
    ),
    ExpertDomain(
        id="native.memory_parsing",
        title="Native parsing and memory safety",
        lens="native_parser",
        suffixes=NATIVE_SUFFIXES,
        signals=(
            r"\b(memcpy|memmove|memset|strcpy|strncpy|sprintf|alloca|malloc|realloc)\s*\(",
            r"\bunsafe\s*\{|\bfrom_raw_parts\w*|\bptr::\w+|\btransmute\b|\bget_unchecked\w*",
            r"\breinterpret_cast\b|\bstatic_cast\s*<\s*(u?int\d*_t|size_t|unsigned)",
            r"\b(ReadCompactSize|Unserialize|CDataStream|DataStream|SpanReader)\b",
            r"\b(ptr|buf|buffer|data|p)\s*\+=?\s*\w+",
            r"(?i)\b\w*(len|length|size)\s*(\(\s*\))?\s*[<>]=?|[<>]=?\s*\w*(len|length|size)\b",
        ),
        min_score=3,
        anchors=(0, 1, 2, 3),
        doc_signals=(r"(?i)\b(parser|memory safety|buffer|deserializ\w*|wire format)\b",),
        families=(
            InvariantFamily(
                id="native.length_relations",
                tier=1,
                outcome="invalid_state_acceptance",
                survival_property=(
                    "Every length, offset, or count read from input is checked against the "
                    "remaining buffer and type limits before use, so no overflow, truncation, or "
                    "out-of-bounds access occurs."
                ),
                expert_questions=(
                    "Which input-derived lengths are used for allocation, copying, or indexing "
                    "before being compared with the remaining data?",
                    "Can integer conversion or multiplication wrap a checked length?",
                ),
                absence_probe=(
                    "Is a bounds check absent between reading an input length and using it?"
                ),
                history_terms=("overflow", "out-of-bounds", "length", "buffer"),
            ),
            InvariantFamily(
                id="native.parser_differential",
                tier=2,
                outcome="state_disagreement",
                survival_property=(
                    "Parsers and serializers of one format accept the same inputs and produce the "
                    "same interpretation."
                ),
                expert_questions=(
                    "Do two decoders for the same format disagree on trailing data, duplicates, or "
                    "non-minimal encodings?",
                ),
                absence_probe="Is a strictness check absent in one of two parsers of one format?",
                history_terms=("differential", "non-minimal", "ambiguous"),
            ),
        ),
    ),
    ExpertDomain(
        id="wallet.signing_intent",
        title="Wallet signing intent and key custody",
        lens="wallet_signing",
        signals=(
            r"(?i)\b(mnemonic|bip32|bip39|bip44|derive_?path|hd_?key|xprv|xpub)\w*",
            r"(?i)\b(signTransaction|sendTransaction|eth_sign|personal_sign|signTypedData\w*"
            r"|sign_transaction|psbt)\b",
            r"(?i)\b(private_?key|secret_?key|keystore|seed_?phrase)\w*",
            r"(?i)\b(ledger|trezor|hardware_?wallet|walletconnect)\b",
        ),
        min_score=2,
        doc_signals=(r"(?i)\b(wallet|seed phrase|private key|signing request)\b",),
        families=(
            InvariantFamily(
                id="wallet.what_you_sign",
                tier=1,
                outcome="unauthorized_transfer",
                survival_property=(
                    "Bytes signed and broadcast equal what the user reviewed and approved: "
                    "recipient, amount, chain, and call data."
                ),
                expert_questions=(
                    "Can any field be changed between display and signing or between signing and "
                    "broadcast?",
                ),
                absence_probe=(
                    "Is a check binding the displayed request to the signed bytes absent?"
                ),
                history_terms=("blind sign", "display", "phishing", "transaction mutation"),
            ),
            InvariantFamily(
                id="wallet.key_custody",
                tier=1,
                outcome="unauthorized_transfer",
                survival_property=(
                    "Private key material never leaves its custody boundary and is not derivable "
                    "from exposed data."
                ),
                expert_questions=(
                    "Where is key material logged, persisted, transmitted, or derived from "
                    "low-entropy input?",
                ),
                absence_probe="Is protection absent on a path that handles key material?",
                requires=(r"(?i)\b(private_?key|secret_?key|keystore|seed_?phrase|mnemonic)\w*",),
                history_terms=("key leak", "entropy", "mnemonic", "private key"),
            ),
        ),
    ),
    ExpertDomain(
        id="governance.voting",
        title="Governance voting and execution",
        lens="smart_contract",
        suffixes=CONTRACT_SUFFIXES,
        signals=(
            r"(?i)\bpropos(e|al|als|er)\w*",
            r"(?i)\bvot(e|es|ing|er|ers)\b|\bcastVote\w*",
            r"(?i)\bquorum\w*",
            r"(?i)\btime_?lock\w*",
            r"(?i)\bdelegat(e|es|ee|ees|ion|ed|ing)\b",
            r"\bget(Past)?Votes\b|\bcheckpoints?\b",
        ),
        min_score=3,
        anchors=(1, 2, 5),
        doc_signals=(r"(?i)\b(governance|dao|proposal|voting)\b",),
        families=(
            InvariantFamily(
                id="gov.vote_weight_integrity",
                tier=1,
                outcome="control_seizure",
                survival_property=(
                    "Voting power cannot be counted twice or acquired after the snapshot through "
                    "flash borrowing, transfer, or re-delegation."
                ),
                expert_questions=(
                    "Is voting weight read at a snapshot taken before the proposal became "
                    "votable?",
                    "Can delegation or transfer move weight that already voted?",
                ),
                absence_probe="Is a past-snapshot weight lookup absent when counting votes?",
                history_terms=("flash loan", "governance", "double vote", "snapshot"),
            ),
            InvariantFamily(
                id="gov.execution_integrity",
                tier=1,
                outcome="control_seizure",
                survival_property=(
                    "Only passed proposals execute, exactly once, after the timelock, with exactly "
                    "the payload that was voted."
                ),
                expert_questions=(
                    "Can execution payload, target, or value differ from what was voted?",
                    "Can a proposal execute twice or before its delay?",
                ),
                absence_probe=(
                    "Is a passed-state, delay, or executed-once check absent before execution?"
                ),
                history_terms=("timelock", "proposal", "execute"),
            ),
        ),
    ),
    ExpertDomain(
        id="staking.rewards",
        title="Staking and reward distribution",
        lens="smart_contract",
        suffixes=CONTRACT_SUFFIXES,
        signals=(
            r"(?i)\b(un)?stak(e|ed|es|ing|er|ers)\w*",
            r"(?i)\breward\w*",
            r"(?i)\b(earned|claim_?rewards?|get_?reward)\b",
            r"(?i)\b(reward_?per_?token\w*|acc_?reward\w*|reward_?rate|emission\w*)\b",
            r"(?i)\b(cooldown\w*|unbond\w*|lockup\w*)\b",
            r"(?i)\bslash\w*",
        ),
        min_score=3,
        anchors=(0, 3),
        doc_signals=(r"(?i)\b(staking|rewards?|emission|yield)\b",),
        families=(
            InvariantFamily(
                id="rewards.accrual_conservation",
                tier=1,
                outcome="value_creation",
                survival_property=(
                    "Rewards paid never exceed rewards funded, and accrual is settled before every "
                    "balance change so stake cannot earn for time it was not staked."
                ),
                expert_questions=(
                    "Which balance-changing paths (stake, unstake, transfer, claim, slash) skip "
                    "the reward checkpoint update?",
                    "Can reward-per-token rounding or a zero total stake mint unfunded rewards?",
                ),
                absence_probe=(
                    "Is a reward checkpoint update absent before a balance change?"
                ),
                history_terms=("reward", "accrual", "checkpoint", "staking"),
            ),
            InvariantFamily(
                id="staking.exit_conditions",
                tier=2,
                outcome="value_creation",
                survival_property=(
                    "Unbonding, cooldown, lockup, and slashing apply on every exit path, including "
                    "transfers and emergency withdrawals."
                ),
                expert_questions=(
                    "Can stake leave through a path that skips cooldown or slashing?",
                ),
                absence_probe="Is an exit restriction absent on an alternate exit path?",
                history_terms=("unbond", "cooldown", "slash", "emergency"),
            ),
        ),
    ),
)


ALL_DOMAINS: tuple[ExpertDomain, ...] = (CORE_DOMAIN, *EXPERT_DOMAINS)


def _registry_check() -> None:
    """Fail at import if the registry itself is inconsistent."""
    domain_ids: set[str] = set()
    family_ids: set[str] = set()
    for domain in ALL_DOMAINS:
        if domain.id in domain_ids or domain.lens not in TECHNOLOGY_LENSES:
            raise RuntimeError(f"invalid expert domain registry entry: {domain.id}")
        domain_ids.add(domain.id)
        if any(not 0 <= index < len(domain.signals) for index in domain.anchors):
            raise RuntimeError(f"invalid anchor index in expert domain: {domain.id}")
        for pattern in (*domain.signals, *domain.doc_signals):
            re.compile(pattern)
        for family in domain.families:
            if (
                family.id in family_ids or family.tier not in {1, 2}
                or family.outcome not in OUTCOME_CLASSES or not family.expert_questions
            ):
                raise RuntimeError(f"invalid invariant family registry entry: {family.id}")
            family_ids.add(family.id)
            for pattern in family.requires:
                re.compile(pattern)


_registry_check()


def _domain_by_id(domain_id: str) -> ExpertDomain:
    for domain in ALL_DOMAINS:
        if domain.id == domain_id:
            return domain
    raise KeyError(domain_id)


def _line_of(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _scan(pattern: re.Pattern[str], *, path: str, code: str,
          bucket: dict[str, Any]) -> None:
    for match in pattern.finditer(code):
        if bucket["hits"] >= MAX_COUNTED_HITS:
            break
        bucket["hits"] += 1
        if len(bucket["evidence"]) < MAX_EVIDENCE:
            bucket["evidence"].append(f"{path}:{_line_of(code, match.start())}")


def fingerprint_target(*, repo_dir: Path, include_paths: set[str],
                       threat_model_text: str = "",
                       components_text: str = "") -> dict[str, Any]:
    """Deterministically record which expert-domain signals the mapped source shows.

    Comments and string literals are blanked before matching (the same rule the catalog
    validator uses for symbols), so documentation alone cannot select a domain. Threat
    model and component-map text is scanned separately as weaker documentary signal.
    """
    files: list[tuple[str, str]] = []
    skipped: list[dict[str, str]] = []
    total = 0
    for path in sorted(include_paths):
        source = repo_dir / path
        try:
            size = source.stat().st_size
        except OSError:
            skipped.append({"path": path, "reason": "missing"})
            continue
        if size > MAX_FILE_BYTES:
            skipped.append({"path": path, "reason": f"larger than {MAX_FILE_BYTES} bytes"})
            continue
        if total + size > MAX_TOTAL_BYTES:
            skipped.append({"path": path, "reason": "fingerprint byte budget exhausted"})
            continue
        try:
            raw = source.read_bytes()
        except OSError:
            skipped.append({"path": path, "reason": "unreadable"})
            continue
        if b"\x00" in raw[:4096]:
            skipped.append({"path": path, "reason": "binary"})
            continue
        total += size
        files.append((path, _executable_source(path, raw.decode("utf-8", errors="replace"))))

    documents = "\n".join((threat_model_text, components_text))
    domains: dict[str, Any] = {}
    for domain in EXPERT_DOMAINS:
        signal_hits: list[dict[str, Any]] = []
        family_hits: dict[str, list[str]] = {}
        compiled = [re.compile(pattern) for pattern in domain.signals]
        family_patterns = {
            family.id: [re.compile(pattern) for pattern in family.requires]
            for family in domain.families if family.requires
        }
        eligible = [
            (path, code) for path, code in files
            if domain.suffixes is None or Path(path).suffix.lower() in domain.suffixes
        ]
        signal_files: set[str] = set()
        for index, pattern in enumerate(compiled):
            bucket: dict[str, Any] = {"signal": index, "hits": 0, "evidence": []}
            for path, code in eligible:
                before = bucket["hits"]
                _scan(pattern, path=path, code=code, bucket=bucket)
                if bucket["hits"] > before:
                    signal_files.add(path)
            if bucket["hits"]:
                signal_hits.append(bucket)
        for family_id, patterns in family_patterns.items():
            bucket = {"signal": -1, "hits": 0, "evidence": []}
            for pattern in patterns:
                for path, code in eligible:
                    _scan(pattern, path=path, code=code, bucket=bucket)
            if bucket["hits"]:
                family_hits[family_id] = bucket["evidence"]
        doc_hits = [
            index for index, pattern in enumerate(domain.doc_signals)
            if re.search(pattern, documents)
        ]
        if signal_hits or doc_hits:
            domains[domain.id] = {
                "source_signals": signal_hits,
                "doc_signals": doc_hits,
                "eligible_files": len(eligible),
                "signal_files": len(signal_files),
                "family_preconditions": family_hits,
            }
    fingerprint = {
        "schema_version": BLUEPRINT_SCHEMA_VERSION,
        "files_scanned": len(files),
        "bytes_scanned": total,
        "skipped": skipped,
        "domains": domains,
    }
    fingerprint["sha256"] = hashlib.sha256(
        json.dumps(fingerprint, sort_keys=True).encode()
    ).hexdigest()
    return fingerprint


def _history_text(item: dict[str, Any]) -> str:
    return " ".join(
        str(item.get(field, "")) for field in (
            "title", "summary", "affected_surface", "security_property", "fix_summary",
        )
    ).lower()


def compile_blueprint(fingerprint: dict[str, Any], *, mode: str,
                      history: dict[str, Any] | None = None) -> dict[str, Any]:
    """Compile a bounded, typed question blueprint from a deterministic fingerprint."""
    if mode not in BLUEPRINT_LIMITS or mode not in QUESTION_PROFILES:
        raise ValueError(f"unsupported question profile: {mode}")
    limits = BLUEPRINT_LIMITS[mode]
    observed = fingerprint.get("domains", {})
    candidates: list[tuple[int, int, ExpertDomain, dict[str, Any]]] = []
    excluded: list[dict[str, Any]] = []
    for order, domain in enumerate(EXPERT_DOMAINS):
        record = observed.get(domain.id)
        if not record:
            continue
        source_score = len(record["source_signals"])
        doc_score = len(record["doc_signals"])
        applicable = [
            family for family in domain.families
            if not family.requires or family.id in record["family_preconditions"]
        ]
        hit_indices = {int(signal["signal"]) for signal in record["source_signals"]}
        if domain.anchors and not hit_indices & set(domain.anchors):
            excluded.append({
                "id": domain.id, "source_score": source_score, "doc_score": doc_score,
                "reason": "no domain-defining anchor signal in mapped source",
            })
            continue
        qualifies = source_score >= domain.min_score or (
            source_score >= max(1, domain.min_score - 1) and doc_score >= 1
        )
        if not qualifies:
            excluded.append({
                "id": domain.id, "source_score": source_score, "doc_score": doc_score,
                "reason": (
                    f"below threshold: {source_score} distinct source signal(s), "
                    f"{domain.min_score} required"
                    + (" (documentary signal cannot select a domain alone)" if doc_score else "")
                ),
            })
            continue
        if not applicable:
            excluded.append({
                "id": domain.id, "source_score": source_score, "doc_score": doc_score,
                "reason": "no invariant family precondition is present in mapped source",
            })
            continue
        candidates.append((source_score + doc_score, order, domain, record))
    # Rank by how much of the mapped scope carries the domain's signals, then by signal
    # diversity. Counting distinct patterns alone favors domains with longer pattern lists.
    candidates.sort(key=lambda item: (
        -int(item[3].get("signal_files", 0)), -item[0], item[1],
    ))
    selected = candidates[: limits["max_domains"]]
    for score, _order, domain, record in candidates[limits["max_domains"]:]:
        excluded.append({
            "id": domain.id, "source_score": len(record["source_signals"]),
            "doc_score": len(record["doc_signals"]),
            "reason": f"profile {mode!r} allows {limits['max_domains']} specialized domains",
        })

    generic_fallback = not selected
    history_items = list((history or {}).get("items", []))
    domain_rows: list[dict[str, Any]] = []
    families: list[tuple[tuple[Any, ...], dict[str, Any]]] = []
    unsupported: list[dict[str, str]] = []

    def evidence_for(domain: ExpertDomain, record: dict[str, Any] | None) -> list[str]:
        if not record:
            return []
        values: list[str] = []
        for signal in record["source_signals"]:
            for item in signal["evidence"]:
                if item not in values:
                    values.append(item)
        return values[:MAX_EVIDENCE * 2]

    domain_entries = [(score, order, domain, record) for score, order, domain, record in selected]
    domain_entries.append((-1, len(EXPERT_DOMAINS), CORE_DOMAIN, None))
    for domain_rank, (score, order, domain, record) in enumerate(domain_entries):
        domain_rows.append({
            "id": domain.id,
            "title": domain.title,
            "lens": domain.lens,
            "score": max(score, 0),
            "signal_files": int((record or {}).get("signal_files", 0)),
            "evidence": evidence_for(domain, record),
            "reason": (
                "always applied: cross-cutting survival lens"
                if domain is CORE_DOMAIN else
                f"{len(record['source_signals'])} distinct source signal(s), "
                f"{len(record['doc_signals'])} documentary signal(s)"
            ),
        })
        for family_order, family in enumerate(domain.families):
            preconditions = (record or {}).get("family_preconditions", {})
            if family.requires and family.id not in preconditions:
                unsupported.append({
                    "family": family.id, "domain": domain.id,
                    "reason": "no source signal for this family's precondition",
                })
                continue
            tier = 1 if (domain is CORE_DOMAIN and generic_fallback
                         and family.id != "core.initial_state_and_defaults") else family.tier
            history_refs = sorted(
                str(item.get("id")) for item in history_items
                if any(term in _history_text(item) for term in family.history_terms)
            )
            evidence = list(preconditions.get(family.id, [])) or evidence_for(domain, record)
            entry = {
                "family": family.id,
                "domain": domain.id,
                "tier": tier,
                "outcome": family.outcome,
                "survival_property": family.survival_property,
                "expert_questions": list(family.expert_questions),
                "absence_probe": family.absence_probe,
                "history_refs": history_refs,
                "evidence": evidence[:MAX_EVIDENCE],
            }
            key = (tier, 0 if history_refs else 1, domain_rank, family_order)
            families.append((key, entry))

    families.sort(key=lambda item: item[0])
    obligations: list[dict[str, Any]] = []
    budget_deferred: list[dict[str, Any]] = []
    for _key, entry in families:
        if len(obligations) < limits["max_obligations"]:
            obligations.append({"id": f"ob-{len(obligations) + 1:03d}", **entry})
        else:
            budget_deferred.append({
                "family": entry["family"], "domain": entry["domain"], "tier": entry["tier"],
                "reason": f"profile {mode!r} allows {limits['max_obligations']} obligations",
            })
    lenses = ["protocol_invariant"]
    for row in domain_rows:
        if row["lens"] not in lenses:
            lenses.append(row["lens"])
    if generic_fallback:
        lenses.append("generic")
    blueprint = {
        "schema_version": BLUEPRINT_SCHEMA_VERSION,
        "profile": mode,
        "fingerprint_sha256": str(fingerprint.get("sha256", "")),
        "generic_fallback": generic_fallback,
        "lenses": lenses,
        "domains": domain_rows,
        "excluded_domains": sorted(excluded, key=lambda item: item["id"]),
        "obligations": obligations,
        "unsupported_families": unsupported,
        "budget_deferred_families": budget_deferred,
        "history_status": str((history or {}).get("status", "unavailable")),
    }
    return validate_blueprint(blueprint, mode=mode)


def validate_blueprint(value: Any, *, mode: str) -> dict[str, Any]:
    """Structural check used before a stored blueprint constrains a model phase."""
    fields = {
        "schema_version", "profile", "fingerprint_sha256", "generic_fallback", "lenses",
        "domains", "excluded_domains", "obligations", "unsupported_families",
        "budget_deferred_families", "history_status",
    }
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError(f"question blueprint fields must be exactly {sorted(fields)}")
    if value["schema_version"] != BLUEPRINT_SCHEMA_VERSION or value["profile"] != mode:
        raise ValueError("question blueprint schema version or profile is invalid")
    lenses = value["lenses"]
    if not isinstance(lenses, list) or not lenses or any(
        lens not in TECHNOLOGY_LENSES for lens in lenses
    ):
        raise ValueError("question blueprint lenses must name known technology lenses")
    known_families = {
        family.id: (domain.id, family) for domain in ALL_DOMAINS for family in domain.families
    }
    obligations = value["obligations"]
    if not isinstance(obligations, list) or not obligations:
        raise ValueError("question blueprint must contain at least one obligation")
    if len(obligations) > BLUEPRINT_LIMITS[mode]["max_obligations"]:
        raise ValueError("question blueprint exceeds its profile obligation limit")
    seen_ids: set[str] = set()
    seen_families: set[str] = set()
    obligation_fields = {
        "id", "family", "domain", "tier", "outcome", "survival_property",
        "expert_questions", "absence_probe", "history_refs", "evidence",
    }
    for index, item in enumerate(obligations):
        label = f"blueprint.obligations[{index}]"
        if not isinstance(item, dict) or set(item) != obligation_fields:
            raise ValueError(f"{label} fields are invalid")
        if (
            not re.fullmatch(r"ob-[0-9]{3}", str(item["id"]))
            or item["id"] in seen_ids or item["family"] in seen_families
        ):
            raise ValueError(f"{label}.id or family is invalid or duplicated")
        seen_ids.add(item["id"])
        seen_families.add(item["family"])
        if item["family"] not in known_families or known_families[item["family"]][0] != item["domain"]:
            raise ValueError(f"{label}.family is not in the expert registry")
        if item["tier"] not in {1, 2} or item["outcome"] not in OUTCOME_CLASSES:
            raise ValueError(f"{label} tier or outcome is invalid")
    return value


def obligation_ids(blueprint: dict[str, Any]) -> set[str]:
    return {str(item["id"]) for item in blueprint["obligations"]}


def validate_blueprint_coverage(
    value: Any,
    *,
    blueprint: dict[str, Any],
    meta_document: dict[str, Any],
    include_paths: set[str],
    path_exists: Callable[[str], bool] | None = None,
    symbol_exists: Callable[[str, str], bool] | None = None,
) -> list[dict[str, Any]]:
    """Require one typed architect disposition per blueprint obligation."""
    if not isinstance(value, list):
        raise ValueError("blueprint_coverage must be a list with one entry per obligation")
    by_id = {str(item["id"]): item for item in blueprint["obligations"]}
    meta_ids = {str(item["id"]) for item in meta_document["protocol_breaking_questions"]}
    seen: set[str] = set()
    fields = {"obligation_id", "status", "meta_question_refs", "reason", "source_basis"}
    for index, entry in enumerate(value):
        label = f"blueprint_coverage[{index}]"
        if not isinstance(entry, dict) or set(entry) != fields:
            raise ValueError(f"{label} must contain exactly {sorted(fields)}")
        obligation_id = str(entry.get("obligation_id", ""))
        if obligation_id not in by_id or obligation_id in seen:
            raise ValueError(f"{label}.obligation_id is unknown or duplicated: {obligation_id}")
        seen.add(obligation_id)
        obligation = by_id[obligation_id]
        status = entry.get("status")
        if status not in COVERAGE_STATUSES:
            raise ValueError(f"{label}.status must be one of {list(COVERAGE_STATUSES)}")
        _string(entry.get("reason"), label=f"{label}.reason")
        refs = entry.get("meta_question_refs")
        basis = entry.get("source_basis")
        if not isinstance(refs, list) or not isinstance(basis, list):
            raise ValueError(f"{label}.meta_question_refs and source_basis must be lists")
        if status == "covered":
            if not refs or len(refs) != len(set(refs)) or not set(map(str, refs)) <= meta_ids:
                raise ValueError(f"{label} covered status must name existing meta questions")
            if basis:
                raise ValueError(f"{label} covered status must not carry source_basis")
            continue
        if refs:
            raise ValueError(f"{label} {status} status must not name meta questions")
        if status == "deferred":
            if obligation["tier"] == 1:
                raise ValueError(
                    f"{label} tier-1 obligation {obligation_id} cannot be deferred; cover it "
                    "or prove it not_applicable from mapped source"
                )
            if basis:
                raise ValueError(f"{label} deferred status must not carry source_basis")
            continue
        if not 1 <= len(basis) <= 4:
            raise ValueError(f"{label} not_applicable needs 1 through 4 source_basis points")
        for point_index, point in enumerate(basis):
            _validate_source_point(
                point, label=f"{label}.source_basis[{point_index}]",
                include_paths=include_paths, path_exists=path_exists,
                symbol_exists=symbol_exists, require_reason=False,
            )
        signal_paths = {
            str(item).rsplit(":", 1)[0] for item in obligation["evidence"]
        } & include_paths
        if signal_paths and not signal_paths & {str(point["path"]) for point in basis}:
            raise ValueError(
                f"{label} not_applicable must cite a file where the controller detected the "
                f"family signal: {sorted(signal_paths)}"
            )
    missing = sorted(set(by_id) - seen)
    if missing:
        raise ValueError("blueprint_coverage omitted obligations: " + ", ".join(missing))
    return value


def validate_obligation_links(
    value: Any,
    *,
    blueprint: dict[str, Any],
    coverage: list[dict[str, Any]],
    catalog: dict[str, Any],
) -> list[dict[str, Any]]:
    """Bind covered obligations to catalog questions that serve their covering invariant."""
    if not isinstance(value, list):
        raise ValueError("obligation_links must be a list")
    tiers = {str(item["id"]): int(item["tier"]) for item in blueprint["obligations"]}
    covering = {
        str(entry["obligation_id"]): set(map(str, entry["meta_question_refs"]))
        for entry in coverage if entry["status"] == "covered"
    }
    questions = {str(item["id"]): item for item in catalog["questions"]}
    seen: set[str] = set()
    for index, link in enumerate(value):
        label = f"obligation_links[{index}]"
        if not isinstance(link, dict) or set(link) != {"obligation_id", "question_ids"}:
            raise ValueError(f"{label} must contain exactly obligation_id and question_ids")
        obligation_id = str(link.get("obligation_id", ""))
        if obligation_id not in covering or obligation_id in seen:
            raise ValueError(f"{label}.obligation_id is not a covered obligation or is duplicated")
        seen.add(obligation_id)
        question_ids = link.get("question_ids")
        if (
            not isinstance(question_ids, list) or not question_ids
            or len(question_ids) != len(set(question_ids))
        ):
            raise ValueError(f"{label}.question_ids must be a non-empty unique list")
        for question_id in map(str, question_ids):
            question = questions.get(question_id)
            if question is None:
                raise ValueError(f"{label} names unknown question {question_id}")
            if str(question["meta_question_ref"]) not in covering[obligation_id]:
                raise ValueError(
                    f"{label} question {question_id} does not serve a meta question covering "
                    f"{obligation_id}"
                )
    missing = sorted(
        obligation_id for obligation_id in covering
        if tiers[obligation_id] == 1 and obligation_id not in seen
    )
    if missing:
        raise ValueError(
            "covered tier-1 obligations need at least one linked catalog question: "
            + ", ".join(missing)
        )
    return value


def coverage_record(*, blueprint: dict[str, Any], coverage: list[dict[str, Any]],
                    links: list[dict[str, Any]] | None) -> dict[str, Any]:
    """Merge architect dispositions and decomposer links into one artifact."""
    linked = {str(item["obligation_id"]): list(item["question_ids"]) for item in links or []}
    by_id = {str(entry["obligation_id"]): entry for entry in coverage}
    rows = []
    for obligation in blueprint["obligations"]:
        entry = by_id[str(obligation["id"])]
        rows.append({
            "obligation_id": obligation["id"],
            "family": obligation["family"],
            "tier": obligation["tier"],
            "status": entry["status"],
            "meta_question_refs": list(entry["meta_question_refs"]),
            "question_ids": linked.get(str(obligation["id"]), []),
            "reason": entry["reason"],
            "source_basis": list(entry["source_basis"]),
        })
    counts = {status: sum(1 for row in rows if row["status"] == status)
              for status in COVERAGE_STATUSES}
    return {
        "schema_version": BLUEPRINT_SCHEMA_VERSION,
        "fingerprint_sha256": blueprint["fingerprint_sha256"],
        "counts": counts,
        "obligations": rows,
    }


def _prompt_obligations(blueprint: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        {
            "id": item["id"], "family": item["family"], "tier": item["tier"],
            "outcome": OUTCOME_CLASSES[item["outcome"]],
            "survival_property": item["survival_property"],
            "expert_questions": item["expert_questions"],
            "absence_probe": item["absence_probe"],
            "signal_evidence": item["evidence"],
            "history_refs": item["history_refs"],
        }
        for item in blueprint["obligations"]
    ]


def architect_blueprint_section(blueprint: dict[str, Any]) -> str:
    domains = [
        {"id": row["id"], "title": row["title"], "signal_evidence": row["evidence"]}
        for row in blueprint["domains"]
    ]
    return f"""Question blueprint (compiled by the controller from a deterministic source
fingerprint; a required checklist of expert attack routes, never evidence that a route is
broken). Applicable expert domains:
{json.dumps(domains, indent=2, sort_keys=True)}
Obligations:
{json.dumps(_prompt_obligations(blueprint), indent=2, sort_keys=True)}

Blueprint contract:
- Obligations are expert routes toward a protocol-fatal outcome, not meta questions. Do not
  emit one meta question per obligation. One survival invariant normally covers several
  obligations that threaten the same outcome.
- Return a top-level "blueprint_coverage" list with exactly one entry per obligation ID:
  {{"obligation_id": "ob-001", "status": "covered | not_applicable | deferred",
   "meta_question_refs": ["mq-001"], "reason": "...", "source_basis": []}}
  covered: meta_question_refs names the meta question(s) whose survival invariant this route
  would break; source_basis is empty.
  not_applicable: meta_question_refs is empty and source_basis holds 1 through 4 exact
  {{"path", "symbol"}} points, including a file listed in that obligation's signal_evidence,
  that show the route's precondition is absent in this mapped source; reason explains it.
  deferred: tier-2 only; empty refs and source_basis; reason gives the concrete budget reason.
- Tier-1 obligations must be covered or proven not_applicable.
- The blueprint is a floor, not a ceiling: add a meta question that covers no obligation when
  mapped source shows a project-specific survival invariant the registry did not anticipate.
- Signal evidence only tells you where to reopen source. Re-derive every claim from source."""


def critic_blueprint_section(blueprint: dict[str, Any],
                             coverage: list[dict[str, Any]]) -> str:
    return f"""Controller-compiled question blueprint obligations (search guidance, not evidence):
{json.dumps(_prompt_obligations(blueprint), indent=2, sort_keys=True)}
Architect blueprint_coverage:
{json.dumps(coverage, indent=2, sort_keys=True)}

Also review the blueprint coverage. Report issue code "blueprint_gap" (name the obligation ID
in reason; question_id is the cited meta question or empty) when a covered obligation's route
would not actually break the cited meta question's invariant, when a not_applicable
source_basis does not show the route's precondition is absent, or when a deferral hides a
route that mapped source shows is reachable. Do not demand one meta question per obligation:
several routes may share one survival invariant."""


def revision_blueprint_section(blueprint: dict[str, Any],
                               coverage: list[dict[str, Any]]) -> str:
    return f"""{architect_blueprint_section(blueprint)}

Previous blueprint_coverage (re-derive it; it is not evidence):
{json.dumps(coverage, indent=2, sort_keys=True)}
For each blueprint_gap issue, cover the cited obligation with the survival invariant it would
actually break, or prove it not_applicable with exact source that shows its precondition is
absent. Return the complete corrected document including "blueprint_coverage"."""


def decomposer_blueprint_section(blueprint: dict[str, Any],
                                 coverage: list[dict[str, Any]]) -> str:
    by_id = {str(item["id"]): item for item in blueprint["obligations"]}
    seeds = []
    for entry in coverage:
        if entry["status"] != "covered":
            continue
        obligation = by_id[str(entry["obligation_id"])]
        seeds.append({
            "obligation_id": obligation["id"],
            "tier": obligation["tier"],
            "covering_meta_questions": entry["meta_question_refs"],
            "expert_questions": obligation["expert_questions"],
            "absence_probe": obligation["absence_probe"],
            "history_refs": obligation["history_refs"],
            "signal_evidence": obligation["evidence"],
        })
    return f"""Expert decomposition seeds from the accepted question blueprint (search pressure,
not facts):
{json.dumps(seeds, indent=2, sort_keys=True)}
Instantiate each applicable seed against exact mapped source as an assumption and catalog
question under one of its covering meta questions. Prefer the absence probe for the absence
question. History refs may support history_informed questions only through history_basis
citations that exist in QUESTION_HISTORY.md.
Add one extra top-level field to the fragment:
"obligation_links": [{{"obligation_id": "ob-001", "question_ids": ["qi-001"]}}]
Every tier-1 seed above needs an entry; tier-2 entries are optional. Each linked question
must use one of that obligation's covering meta questions as meta_question_ref."""


def render_blueprint_markdown(blueprint: dict[str, Any],
                              coverage: dict[str, Any] | None = None) -> str:
    lines = [
        "# Question blueprint",
        "",
        "Controller-compiled from a deterministic fingerprint of the mapped source. It decides",
        "which expert routes the question program must account for; it is planning",
        "provenance, not evidence that any route is broken.",
        "",
        f"Profile: `{blueprint['profile']}`  ",
        f"Fingerprint: `{blueprint['fingerprint_sha256'][:16]}`  ",
        f"Lenses: {', '.join(f'`{lens}`' for lens in blueprint['lenses'])}",
        "",
        "## Selected expert domains",
        "",
    ]
    for row in blueprint["domains"]:
        evidence = ", ".join(f"`{item}`" for item in row["evidence"][:3]) or "none"
        lines.append(f"- **{row['id']}** · {row['title']} · {row['reason']} · evidence: {evidence}")
    rows = {
        str(item["obligation_id"]): item for item in (coverage or {}).get("obligations", [])
    }
    lines.extend(["", "## Obligations", ""])
    for item in blueprint["obligations"]:
        lines.append(
            f"### {item['id']} · `{item['family']}` · tier {item['tier']} · "
            f"{OUTCOME_CLASSES[item['outcome']]}"
        )
        lines.extend(["", item["survival_property"], ""])
        lines.extend(f"- Expert question: {question}" for question in item["expert_questions"])
        lines.append(f"- Absence probe: {item['absence_probe']}")
        if item["history_refs"]:
            lines.append(f"- History: {', '.join(item['history_refs'])}")
        row = rows.get(str(item["id"]))
        if row:
            target = (
                ", ".join(row["meta_question_refs"]) if row["status"] == "covered" else
                ", ".join(f"{point['path']}:{point['symbol']}" for point in row["source_basis"])
            )
            lines.append(
                f"- Disposition: **{row['status']}**"
                + (f" → {target}" if target else "")
                + (f" · questions {', '.join(row['question_ids'])}" if row["question_ids"] else "")
                + f" · {row['reason']}"
            )
        lines.append("")
    if blueprint["excluded_domains"]:
        lines.extend(["## Excluded domains", ""])
        lines.extend(
            f"- {item['id']}: {item['reason']}" for item in blueprint["excluded_domains"]
        )
        lines.append("")
    skipped = blueprint["unsupported_families"] + blueprint["budget_deferred_families"]
    if skipped:
        lines.extend(["## Families not compiled into obligations", ""])
        lines.extend(f"- `{item['family']}`: {item['reason']}" for item in skipped)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Preview the deterministic question blueprint for one mapped scope.",
    )
    parser.add_argument("--repo", required=True, type=Path, help="checkout root")
    parser.add_argument("--include", nargs="+", required=True, help="mapped scope paths")
    parser.add_argument("--mode", default="balanced", choices=sorted(BLUEPRINT_LIMITS))
    parser.add_argument("--threat-model", type=Path)
    parser.add_argument("--components", type=Path)
    parser.add_argument("--history", type=Path, help="question-history.json")
    parser.add_argument("--json", action="store_true", help="print JSON instead of Markdown")
    args = parser.parse_args(argv)

    def read(path: Path | None) -> str:
        return path.read_text(errors="replace") if path else ""

    fingerprint = fingerprint_target(
        repo_dir=args.repo, include_paths=set(args.include),
        threat_model_text=read(args.threat_model), components_text=read(args.components),
    )
    history = json.loads(args.history.read_text()) if args.history else None
    blueprint = compile_blueprint(fingerprint, mode=args.mode, history=history)
    if args.json:
        print(json.dumps({"fingerprint": fingerprint, "blueprint": blueprint},
                         indent=2, sort_keys=True))
    else:
        sys.stdout.write(render_blueprint_markdown(blueprint))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
