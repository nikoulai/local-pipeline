# Project-type attack priors

Use this catalog only during threat-model and goal-plan construction. It is a
recall aid, not a reusable goal list and not evidence that a project contains a
bug.

## Selection contract

1. Classify the project from its actual value flows, state machines, external
   dependencies, and privileged boundaries. A project may have several types.
2. Select a prior only when exact source or deployment evidence makes it
   applicable.
3. Rewrite the prior as a project-specific hypothesis containing a realistic
   attacker, reachable entry point, trust boundary, sink, and violated invariant.
4. Name the evidence paths that justify selection and explicitly exclude common
   classes whose prerequisites the project does not have.
5. Goals remain outcome-based. Put selected priors in the goal's attack profile,
   not in its completion condition.

## EVM protocol families

| Project type | Common bug-class priors to test when grounded |
|---|---|
| Lending / credit market | debt-share and interest-index drift; health-factor or LLTV boundary errors; liquidation incentive/liveness failure; bad-debt socialization; repay/borrow rounding; collateral-accounting mismatch; stale or manipulable oracle consumption; flash-liquidity state ordering |
| Vault / ERC-4626 / yield strategy | first-depositor or donation inflation; preview/execute mismatch; wrong rounding direction; share/asset decimal mismatch; missing min-shares/max-assets bounds; strategy debt or loss realization; withdrawal-queue liveness; reentrancy across token/vault callbacks; residual balance capture |
| AMM / DEX / order settlement | invariant or reserve desynchronization; price/fee rounding; partial-fill replay or overfill; signature/domain/nonce binding; callback/reentrancy ordering; settlement principal or recipient confusion; slippage/deadline bypass; fee-on-transfer/rebasing integration mismatch |
| Router / aggregator / migration adapter | initiator/principal confusion; arbitrary-call or callback authority; cross-protocol conservation mismatch; unit/sign/decimal mismatch; approval or residual-balance capture; nested execution/double counting; partial-fill partition dependence; final-fill unreachability; missing end-to-end slippage bounds |
| Oracle / price adapter | decimal/scaling inversion; zero/negative price acceptance; stale round or timestamp; sequencer downtime; fail-open/fail-closed error; correlated validation feeds; unsafe deviation threshold; pause/fallback inconsistency; circular dependency |
| Liquidation gate / executor | grace-period or timer reuse; priority capture; repay/collateral mismatch; callback/reentrancy ordering; unsupported collateral/executor composition; dust or rounding preventing closure; denial of every permissionless path; bad-debt timing |
| Staking / rewards / restaking | reward-index/checkpoint drift; repeated claim or replay; emission precision; deposit-withdraw timing; slash accounting; validator/delegation authority; queue escape; share exchange-rate manipulation; cross-domain accounting mismatch |
| Bridge / cross-chain messaging | source/destination domain confusion; message replay; nonce/order errors; finality assumptions; validator/threshold bypass; proof parsing; mint/burn or lock/release mismatch; retry/double execution; destination recipient or token mismatch |
| Governance / timelock | snapshot or vote-power manipulation; quorum/threshold rounding; proposal-state transition bugs; execution replay; queue/cancel bypass; delegate/signature replay; emergency-role escalation; timelock predecessor/salt confusion |
| Derivatives / perpetuals / options | margin and PnL accounting; funding accrual; oracle mark/index divergence; liquidation boundary; fee/rebate sign errors; position netting; settlement expiry; precision overflow/underflow; collateral withdrawal ordering |
| Token / NFT / marketplace | supply or balance conservation; allowance/permit replay; hook/reentrancy behavior; transfer-fee/rebase assumptions; order fill/replay; asset/recipient substitution; royalty/fee accounting; token-standard deviation; batch partial failure |
| Wallet / account abstraction / session keys | signature and domain binding; nonce/replay; calldata/target/value binding; session-key scope and expiry; validation/execution divergence; paymaster sponsorship accounting; delegatecall/plugin authority; upgrade/recovery bypass |
| Proxy / upgrade / factory | uninitialized implementation or proxy; upgrade authorization; storage collision/layout drift; initializer replay; deterministic deployment/front-running; factory/direct-deploy invariant gap; implementation/proxy configuration mismatch |

## Cross-cutting priors

Apply these only when their prerequisites appear in the threat model:

- authorization principal confusion and confused-deputy paths;
- cross-function or read-only reentrancy through an actual external-call edge;
- rounding, truncation, decimal, unit, sign, and sentinel mistakes;
- stale state, replay, nonce, or one-time-action reuse;
- unsafe initialization, upgrade, factory, and direct-deployment differences;
- external dependency semantic mismatch;
- denial of a safety-critical exit, repayment, withdrawal, or liquidation path;
- griefing where the attacker can impose disproportionate, repeatable loss;
- unchecked return/balance-delta assumptions for supported tokens or protocols;
- sequence/partition dependence where repeated small operations differ materially
  from one equivalent aggregate operation.

## Quality gate

Reject a selected prior from the plan when it cannot name all of: project type,
source evidence, constrained attacker path, boundary/sink, and invariant. A label
such as `reentrancy` or `oracle manipulation` by itself is not an attack profile.
