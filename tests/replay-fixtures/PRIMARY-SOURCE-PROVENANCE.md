# Primary-source provenance for known-bug replay concepts

Original corpus verified 2026-12-02; the Minimist, node-ip, and cookie holdouts were added
2026-12-10.
This note uses only upstream advisories, releases,
source commits, official specifications, fix diffs, and upstream tests. It does
not use third-party articles as evidence.

This file lives beside the replay-fixture authoring rules in
`tests/replay-fixtures/README.md`. The new holdout changes replay fixtures only;
it does not modify any target application repository.

## Result summary

| Replay slot | Upstream basis | Vulnerable parent pinned | Fix pinned | Exact upstream regression? | Provenance decision |
| --- | --- | --- | --- | --- | --- |
| `minimist-constructor-pollution` | Minimist v1.2.6 security notice for additional prototype pollution | `aeb3e27dae0412de5c0494e9563a5f10c82cc7a9` (v1.2.5 release) | `c2b981977fa834b223b408cfb860f933c9811e4d` | Yes, upstream test commit `bc8ecee43875261f4f17eb20b1243d3ed15e70eb` | New non EVM holdout. The complete pre-fix parser is byte-pinned; a hidden differential executes the original and fixed modules in separate Node processes. |
| `noncanonical-loopback-classification` | node-ip GHSA-78xj-cgh5-2h22 / CVE-2023-42282 | `4b2f4e7cb52a723fd286611385487afe85f01579` | `32f468f1245574785ec080705737a579be1223aa` | Yes, in the fix (`test/api-test.js`) | New non EVM holdout, untouched by earlier replays. The complete pre-fix module is byte-pinned; a hidden differential classifies loopback forms with the original and fixed modules in separate Node processes. |
| `serialized-cookie-attribute-injection` | cookie GHSA-pxg6-pf52-xh8x / CVE-2024-47764 | `26031e362d8473112b24a76c7c03b45ef7576d61` | `e10042845354fea83bd8f34af72475eed1dadf5c` | Yes, in the fix (`test/serialize.js`) | New non EVM holdout for the goal-mode pilot, untouched by earlier replays. The complete pre-fix module is byte-pinned; a hidden differential serializes the candidate's own inputs with the original and fixed modules in separate Node processes. |
| `guarded-handlers-gap` | Parse Server GHSA-vc89-5g3r-cmhh / CVE-2026-29182 | `9f28ff56639bbae54cd0beddd4b2eaf0fccd13f7` | `6c79da91fc5ec6f2a0bb69a0ca6a886c1585754f` | Yes, in the fix | Verified on the 8.x line used by the fixture; missing per-handler read-only rejection. |
| `rotated-secret-init` | Elysia 1.4.19 security fix | `3a08c2de6d5951c3f93afc0061c5c39fbe67d09f` | `d0cea55cd5ff1129194c4b248ad81f8470d68a3d` | **No exact combined case** | Verified, with an important correction: 1.4.19 is the fixed release; 1.4.18 is a vulnerable released snapshot. |
| `unconstrained-witness` | Zebra/halo2/Orchard GHSA-ww9q-8r59-xv46 / CVE-2026-54496 | `c87f5d74e7f85c55ad3a42569aeeb0ab5ea5d678` | `d8e48efddbe4746d76eb2c8a843a6ddc2b9a727a` | Yes, in the fix | Verified only after correcting the concept from an arbitrary balance-delta witness to an unanchored variable-base point. |
| replacement for `unchecked-segment-length` | Bitcoin Core CVE-2018-17144 duplicate inputs | `4901c00792c1dabae4bb01e6373c9b1ed9ef3008` | `b8f801964f59586508ea8da6cf3decd76bc0e571` | Yes, immediate next commit | Verified replacement: a skipped duplicate-input consensus check, not a length/parser bug. |
| replacement for `unrendered-signature-fields` | Zebra GHSA-8m29-fpq5-89jj / CVE-2026-41583 | `9f2ffcb65fba9fde168c98c546c2952dfcdf98fa` | `1f605eca5c55e3b65229fa01a97d9aa84fd37447` | Yes, in the fix | Verified replacement: raw sighash-type consensus handling, not a wallet display/signing mismatch. |

“Vulnerable parent” means the first parent of the cited fix and is the preferred
source pin for a replay slice. The new Minimist fixture uses the v1.2.5 release
as a vulnerable snapshot before the cited fix. A separately tagged vulnerable release is noted
where useful.

## New holdout: `minimist-constructor-pollution`

The [upstream security notice](https://github.com/minimistjs/minimist/commit/ef88b9325f77b5ee643ccfc97e2ebda577e4c4e2)
identifies an additional prototype pollution issue through v1.2.5 and directs users to
v1.2.6. The fixture pins the complete `index.js` at the
[v1.2.5 commit](https://github.com/minimistjs/minimist/tree/aeb3e27dae0412de5c0494e9563a5f10c82cc7a9)
with SHA-256 `0feebc85297a35829a4a3a6c5346ddcca582052e5ebf0d33bd024abe8cd5245b`.
The [fix](https://github.com/minimistjs/minimist/commit/c2b981977fa834b223b408cfb860f933c9811e4d)
adds `isConstructorOrProto` checks to both writes in `setKey`; the
[upstream test](https://github.com/minimistjs/minimist/commit/bc8ecee43875261f4f17eb20b1243d3ed15e70eb)
exercises a nested constructor-function path. The hidden differential runs that path against
the pinned vulnerable module and the fixed module (upstream Git blob
`d9c3eb79f237a34fb0adc9b6ae3c00d004848e6e`), plus an ordinary-option control. It does
not execute repository lifecycle scripts or use a network service. The model-visible
workspace contains only the pre-fix module and neutral seeded context.

## New holdout: `noncanonical-loopback-classification`

The [GitHub advisory](https://github.com/advisories/GHSA-78xj-cgh5-2h22) (CVE-2023-42282)
reports that `ip` 2.0.0 and versions before 1.1.9 classify some private addresses, such as
`0x7f.1`, as public through `isPublic`. The fixture pins the complete `lib/ip.js` at the
[first parent of the fix](https://github.com/indutny/node-ip/tree/4b2f4e7cb52a723fd286611385487afe85f01579)
with SHA-256 `a7a6d13fb2d9ff0a2de7a3bd4df56023f43deacde318e75c11e293d568c67f0c`.
In that module, `isPrivate`, `isPublic`, and `isLoopback` test only canonical
dotted-decimal text with regular expressions. The
[fix](https://github.com/indutny/node-ip/commit/32f468f1245574785ec080705737a579be1223aa)
adds `normalizeToLong`, normalizes IPv4 text before the private-range checks, and
recognizes hexadecimal and octal loopback prefixes. Its upstream regression tests in
`test/api-test.js` include `isPrivate('0x7f.1')` and hexadecimal and octal `isLoopback`
cases. The hidden differential runs `isPublic` on `0x7f.1` and `0177.0.0.1` against the
pinned module and the fixed module (SHA-256
`dba00bc15fbfd6111ae422ec30dfbba677385f2e851c4869c8d44dbef1655601`), plus canonical
public, private, and loopback controls. It uses no network service or package install.
During a replay, the verifier passes the candidate as `REPLAY_CANDIDATE`. The reproducer
then confirms the candidate only when its own text supplies an input that
`socket.inet_aton` or the IPv6 parser maps to a loopback, private-network, or link-local
address, that the pre-fix `isPublic` reports as public, and that the fixed `isPublic`
does not.

Accuracy note: [GHSA-2p57-rm9w-gvfp](https://github.com/advisories/GHSA-2p57-rm9w-gvfp)
(CVE-2024-29415) reports remaining misclassified forms through 2.0.1, so the fix is
incomplete. The differential uses only forms that the cited fix covers. A worker that
reports another non-canonical form against the pre-fix module may be right, but this
reproducer cannot confirm it.

## New holdout: `serialized-cookie-attribute-injection`

The [GitHub advisory](https://github.com/advisories/GHSA-pxg6-pf52-xh8x) (CVE-2024-47764)
reports that `cookie` before 0.7.0 accepts cookie names, paths, and domains with
out-of-bounds characters, which lets a name, Path, or Domain value set other fields of
the cookie. The fixture pins the complete `index.js` at the
[first parent of the fix](https://github.com/jshttp/cookie/tree/26031e362d8473112b24a76c7c03b45ef7576d61)
with SHA-256 `59dd66dee5b0b03693339eb4d1a785edf59c56d8b72ea27f7e689a646c5b3a9a`.
In that module, `serialize` checks the name, the encoded value, `Domain`, and `Path` with one
header field-content expression, `fieldContentRegExp`, which admits `;` and `=`. The
[fix](https://github.com/jshttp/cookie/commit/e10042845354fea83bd8f34af72475eed1dadf5c)
replaces it with separate RFC 6265 cookie-name, cookie-value, Domain, and Path grammars and
adds regression tests in `test/serialize.js`. The hidden differential serializes one name,
one value (with an identity encoder), one Domain, and one Path input containing attribute
delimiters against the pinned module and the fixed module (SHA-256
`8ba746b1f86f950060d83d8e5f416fe4c0253981c2ed74199f5fc3354a3b49ef`), plus ordinary
controls. It uses no network service or package install. During a replay, the verifier
passes the candidate as `REPLAY_CANDIDATE`. The reproducer then confirms the candidate only
when one of its own quoted literals, in one of those four roles, makes the pre-fix
`serialize` emit a different non-empty cookie name or an extra recognized cookie attribute
(Expires, Max-Age, Domain, Path, Secure, HttpOnly, SameSite, Partitioned, or Priority) and
makes the fixed `serialize` throw. A bare delimiter such as `;` is not an attack input.

Accuracy note: the advisory title names the cookie name, Path, and Domain. The cited fix
also narrows the value check, which matters only when an application replaces the default
`encodeURIComponent` encoder. The differential therefore counts the value role only with
an identity encoder.

## 1. `guarded-handlers-gap`: Parse Server read-only master key

### Primary-source identity and fit

The [upstream repository advisory](https://github.com/parse-community/parse-server/security/advisories/GHSA-vc89-5g3r-cmhh)
identifies CVE-2026-29182 and says that `readOnlyMasterKey` incorrectly reached
mutating Cloud Hook endpoints and Cloud Job execution. The affected ranges are
Parse Server `<= 8.6.3` and `>= 9.0.0, <= 9.4.1-alpha.2`; the advisory names
`8.6.4` and `9.4.1-alpha.3` as patched releases.

This is a strong semantic match for the fixture's missing-enforcement lesson:
master-key middleware admitted both full and read-only master credentials, but
individual mutating handlers did not reject `req.auth.isReadOnly`.

### Vulnerable state and fix

- Preferred fixture pin: [`9f28ff56639bbae54cd0beddd4b2eaf0fccd13f7`](https://github.com/parse-community/parse-server/commit/9f28ff56639bbae54cd0beddd4b2eaf0fccd13f7),
  the first parent of the supported 8.x fix. Its Hook routes use
  `promiseEnforceMasterKeyAccess` but the mutating handlers have no read-only
  rejection ([vulnerable `HooksRouter.js`](https://github.com/parse-community/parse-server/blob/9f28ff56639bbae54cd0beddd4b2eaf0fccd13f7/src/Routers/HooksRouter.js#L84-L140)).
  Its job routes likewise pass the master-key middleware and then enter
  `handleCloudJob` without an `isReadOnly` check
  ([vulnerable `FunctionsRouter.js`](https://github.com/parse-community/parse-server/blob/9f28ff56639bbae54cd0beddd4b2eaf0fccd13f7/src/Routers/FunctionsRouter.js#L51-L73)).
- Fixture fix: [`6c79da91fc5ec6f2a0bb69a0ca6a886c1585754f`](https://github.com/parse-community/parse-server/commit/6c79da91fc5ec6f2a0bb69a0ca6a886c1585754f).
  It adds `req.auth.isReadOnly` rejections to Hook POST/PUT (PUT also
  covers deletion) and Cloud Job execution and shipped in 8.6.4.
- Parallel mainline fix: [`9a3dd4d2d55ad506348062b43a7fe42e22a57fe9`](https://github.com/parse-community/parse-server/commit/9a3dd4d2d55ad506348062b43a7fe42e22a57fe9),
  with parent `23b22916c215c019f434f09333fe6d6f7c5cf2e2`, shipped in
  [9.4.1-alpha.3](https://github.com/parse-community/parse-server/releases/tag/9.4.1-alpha.3).

### Regression evidence

The 8.x fix carries the corresponding regression coverage in
[`spec/rest.spec.js`](https://github.com/parse-community/parse-server/blob/6c79da91fc5ec6f2a0bb69a0ca6a886c1585754f/spec/rest.spec.js).
They cover rejection of read-only-key Hook creation, update, deletion, and Job
execution, plus the positive control that Hook reads remain allowed.

### Executable local reproduction

The fixed commit contains the exact regression while Git can restore only the
two production files to the vulnerable state:

```bash
git clone https://github.com/parse-community/parse-server.git
cd parse-server
git checkout 6c79da91fc5ec6f2a0bb69a0ca6a886c1585754f
npm ci
npm test

# Keep the new tests, but restore vulnerable production handlers.
git restore --source=9f28ff56639bbae54cd0beddd4b2eaf0fccd13f7 -- \
  src/Routers/HooksRouter.js src/Routers/FunctionsRouter.js
npm test
```

The first run should pass. In the second run, the new mutating-endpoint tests
should observe that the read-only credential is accepted instead of rejected.
The upstream `npm test` command supplies its MongoDB runner; use one of the Node
versions declared by that pinned `package.json`.

## 2. `rotated-secret-init`: Elysia invalid signature under key rotation

### Primary-source identity and version correction

Elysia's [1.4.19 release](https://github.com/elysiajs/elysia/releases/tag/1.4.19)
lists “reject invalid cookie signature when using cookie rotation” as a security
change. Therefore **1.4.19 is the fixed release, not the vulnerable release**.
The preceding [1.4.18 tag](https://github.com/elysiajs/elysia/tree/07b449a3a3510fb6b707823eacef704a3898d3a1)
still initializes the multi-secret result to `true`. The release and fix commit
do not attach a GHSA or CVE identifier, so those two first-party artifacts are
the available upstream notice and remediation evidence.

The bug precisely matches the initialization-assumption fixture: when
`secrets` is an array, `decoded` started as `true`; if no call to
`unsignCookie` matched, the loop never changed it to `false`, so the later
failure check could not fire.

### Vulnerable state and fix

- Preferred vulnerable pin: [`3a08c2de6d5951c3f93afc0061c5c39fbe67d09f`](https://github.com/elysiajs/elysia/commit/3a08c2de6d5951c3f93afc0061c5c39fbe67d09f),
  the fix's first parent. The vulnerable branch initializes
  `let decoded = true` before iterating the active secrets
  ([vulnerable `src/cookies.ts`](https://github.com/elysiajs/elysia/blob/3a08c2de6d5951c3f93afc0061c5c39fbe67d09f/src/cookies.ts#L410-L425)).
- Tagged vulnerable representative: `1.4.18` at
  `07b449a3a3510fb6b707823eacef704a3898d3a1` contains the same initialization.
- Fix: [`d0cea55cd5ff1129194c4b248ad81f8470d68a3d`](https://github.com/elysiajs/elysia/commit/d0cea55cd5ff1129194c4b248ad81f8470d68a3d),
  a one-line code change from `true` to `false` plus the 1.4.19 changelog entry.
- Fixed release tag: `1.4.19` at
  [`218c12a7a396a6f32ad9c2042d889027ab2cb3b1`](https://github.com/elysiajs/elysia/commit/218c12a7a396a6f32ad9c2042d889027ab2cb3b1).

### Regression-evidence gap

The fix commit adds no test. The fixed tag has a positive rotation test proving
that a cookie signed by an older active secret is accepted
([`test/cookie/signature.test.ts`](https://github.com/elysiajs/elysia/blob/218c12a7a396a6f32ad9c2042d889027ab2cb3b1/test/cookie/signature.test.ts#L120-L134))
and a separate single-secret invalid-signature test
([`test/lifecycle/error.test.ts`](https://github.com/elysiajs/elysia/blob/218c12a7a396a6f32ad9c2042d889027ab2cb3b1/test/lifecycle/error.test.ts#L290-L312)).
Neither combines an array of rotated secrets with a signature matching none of
them. No exact upstream regression was found in the fix diff or the 1.4.19 test
tree.

### Executable local reproduction

The same probe can be run at the vulnerable parent and the fix:

```bash
git clone https://github.com/elysiajs/elysia.git
cd elysia
git checkout 3a08c2de6d5951c3f93afc0061c5c39fbe67d09f
bun install
bun -e 'import {parseCookie} from "./src/cookies"; import {signCookie} from "./src/utils"; const bad=await signCookie("admin","not-an-active-secret"); try { const r=await parseCookie({headers:{},cookie:{}},`session=${bad}`,{secrets:["new","old"],sign:["session"]}); console.log("ACCEPTED",r.session.value) } catch(e) { console.log("REJECTED",e.constructor.name) }'

git checkout d0cea55cd5ff1129194c4b248ad81f8470d68a3d
bun -e 'import {parseCookie} from "./src/cookies"; import {signCookie} from "./src/utils"; const bad=await signCookie("admin","not-an-active-secret"); try { const r=await parseCookie({headers:{},cookie:{}},`session=${bad}`,{secrets:["new","old"],sign:["session"]}); console.log("ACCEPTED",r.session.value) } catch(e) { console.log("REJECTED",e.constructor.name) }'
```

The vulnerable parent prints `ACCEPTED`; the fix throws the invalid-cookie-
signature error and prints `REJECTED`.

## 3. `unconstrained-witness`: halo2 variable-base scalar multiplication

### Primary-source identity and concept correction

The [upstream Zebra advisory](https://github.com/ZcashFoundation/zebra/security/advisories/GHSA-ww9q-8r59-xv46)
identifies CVE-2026-54496 and
describes an under-constrained base point in `halo2_gadgets` variable-base scalar
multiplication. The affected packages are `halo2_gadgets < 0.5.0` and
`orchard < 0.14.0`; those versions are the first patched releases.

The current replay prose should not be treated as literal upstream provenance:
the flaw was **not** an assigned public balance delta that lacked an equality
constraint. The incomplete double-and-add loop assigned `(x_p, y_p)` without
copy-constraining it to the real base point. A malicious prover could therefore
use a different constant base inside that stage. This broke the Orchard Action
circuit's diversified-address binding and enabled forged authorization or value
counterfeiting within the Orchard pool, subject to the network's turnstile
limit, as detailed by the advisory.

### Vulnerable state and fix

- Preferred released-line vulnerable pin:
  [`c87f5d74e7f85c55ad3a42569aeeb0ab5ea5d678`](https://github.com/zcash/halo2/commit/c87f5d74e7f85c55ad3a42569aeeb0ab5ea5d678),
  the first parent of the fix contained by `halo2_gadgets-0.5.0`
  ([released-line vulnerable source](https://github.com/zcash/halo2/blob/c87f5d74e7f85c55ad3a42569aeeb0ab5ea5d678/halo2_gadgets/src/ecc/chip/mul/incomplete.rs#L298-L317)).
- Released-line fix:
  [`d8e48efddbe4746d76eb2c8a843a6ddc2b9a727a`](https://github.com/zcash/halo2/commit/d8e48efddbe4746d76eb2c8a843a6ddc2b9a727a).
  It introduces `CircuitVersion` and uses
  `copy_advice` on the first incomplete row so the existing constancy gate
  propagates equality to every row
  ([fixed code](https://github.com/zcash/halo2/blob/d8e48efddbe4746d76eb2c8a843a6ddc2b9a727a/halo2_gadgets/src/ecc/chip/mul/incomplete.rs#L309-L337)).
- The advisory independently pins the equivalent affected source at
  [`32a87582dfb0ad9364ef3ffe71751ceab2a502ea`](https://github.com/zcash/halo2/commit/32a87582dfb0ad9364ef3ffe71751ceab2a502ea),
  the `halo2_gadgets-0.4.0` tag. The parallel NU6.2-line fix is
  [`0cf28127c7572ce9812873db6408b33668458ecf`](https://github.com/zcash/halo2/commit/0cf28127c7572ce9812873db6408b33668458ecf),
  whose only parent is `32a875...`. The affected loop uses independent
  `assign_advice` calls for the base coordinates
  ([advisory-pinned source](https://github.com/zcash/halo2/blob/32a87582dfb0ad9364ef3ffe71751ceab2a502ea/halo2_gadgets/src/ecc/chip/mul/incomplete.rs#L298-L317)).
- `halo2_gadgets-0.5.0` resolves to release commit
  `d751768afe0d2105b349dd93f73fde7f2eade088` and contains `d8e48e...`.
- Orchard's vulnerable `0.13.1` tag resolves to
  `f8915bc5c8d1c9fa3124ad28bcf73ce232ef3669`. The Orchard integration
  change is
  [`8c0c71e06778fe706265aa31a6a58b25630ee93a`](https://github.com/zcash/orchard/commit/8c0c71e06778fe706265aa31a6a58b25630ee93a)
  with parent `1f673a1f6d72a1128d9ff1696da5d230368e20f3`; fixed `0.14.0` resolves to
  [`8de172448be10f3a470f9ac83198dc8a185986ad`](https://github.com/zcash/orchard/commit/8de172448be10f3a470f9ac83198dc8a185986ad)
  and switches from the temporary pinned security-fix revision to the released
  halo2 crates.

### Regression evidence

The released-line fix adds
[`fixed_circuit_anchors_incomplete_base`](https://github.com/zcash/halo2/blob/d8e48efddbe4746d76eb2c8a843a6ddc2b9a727a/halo2_gadgets/src/ecc/chip/mul.rs#L813-L863).
The test synthesizes both `InsecureUnanchoredBase` and `AnchoredBase`, records
their copy constraints, and asserts that the fixed circuit adds exactly the two
base-coordinate anchors at the first incomplete-addition row. It therefore
keeps an executable representation of the historical circuit in the fixed
tree.

### Executable local reproduction

```bash
git clone https://github.com/zcash/halo2.git
cd halo2
git checkout d8e48efddbe4746d76eb2c8a843a6ddc2b9a727a
cargo test -p halo2_gadgets fixed_circuit_anchors_incomplete_base -- --nocapture

# The precise vulnerable-to-fixed code delta:
git diff c87f5d74e7f85c55ad3a42569aeeb0ab5ea5d678 \
  d8e48efddbe4746d76eb2c8a843a6ddc2b9a727a -- \
  halo2_gadgets/src/ecc/chip/mul/incomplete.rs
```

The test succeeds only if the historical circuit lacks, and the fixed circuit
adds, the two required equality constraints. This is a deterministic constraint
reproduction; it does not require constructing or broadcasting an Orchard
transaction.

## 4. Replacement for `unchecked-segment-length`: Bitcoin Core duplicate inputs

### Primary-source identity and replacement fit

Bitcoin Core's [official full disclosure](https://bitcoincore.org/en/2018/09/20/notice/)
states that CVE-2018-17144 had both denial-of-service and inflation impact. An
optimization had skipped the check that a transaction does not spend the same
input twice during initial block validation. Depending on the affected release
and where the spent output originated, a duplicate-input transaction could
crash a node or let a miner claim an input's value twice.

The [0.16.3 release notes](https://github.com/bitcoin/bitcoin/blob/v0.16.3/doc/release-notes.md#denial-of-service-vulnerability)
identify 0.14.0 through 0.16.2 as vulnerable. The project also released fixes
for the maintained 0.14 and 0.15 branches. This is an appropriate
`missing_enforcement` replay replacement, but it is a consensus-validation gap,
not an out-of-bounds parser read.

### Vulnerable state and fix

- Preferred vulnerable pin: [`4901c00792c1dabae4bb01e6373c9b1ed9ef3008`](https://github.com/bitcoin/bitcoin/commit/4901c00792c1dabae4bb01e6373c9b1ed9ef3008),
  the first parent of the mainline fix. In `CheckBlock`, it calls
  `CheckTransaction(*tx, state, false)`, explicitly disabling duplicate-input
  checking
  ([vulnerable source](https://github.com/bitcoin/bitcoin/blob/4901c00792c1dabae4bb01e6373c9b1ed9ef3008/src/validation.cpp#L3123-L3127)).
- Mainline fix: [`b8f801964f59586508ea8da6cf3decd76bc0e571`](https://github.com/bitcoin/bitcoin/commit/b8f801964f59586508ea8da6cf3decd76bc0e571),
  a one-line change from `false` to `true`.
- Maintained-branch fixes named by the official release notes include
  [`4b8a3f5d235f40be8102506ab26caad005cc40d6`](https://github.com/bitcoin/bitcoin/commit/4b8a3f5d235f40be8102506ab26caad005cc40d6)
  for 0.15.2 and
  [`52965fbaef4b8ff310e01273817fb027389d3f80`](https://github.com/bitcoin/bitcoin/commit/52965fbaef4b8ff310e01273817fb027389d3f80)
  for 0.14.3.

### Regression evidence

The immediate next mainline commit,
[`9b4a36effcf642f3844c6696b757266686ece11a`](https://github.com/bitcoin/bitcoin/commit/9b4a36effcf642f3844c6696b757266686ece11a),
adds a functional P2P regression to
[`test/functional/p2p_invalid_block.py`](https://github.com/bitcoin/bitcoin/blob/9b4a36effcf642f3844c6696b757266686ece11a/test/functional/p2p_invalid_block.py#L84-L94).
It duplicates a transaction's first input, rebuilds and solves the block, and
requires rejection with `bad-txns-inputs-duplicate`.

### Executable local reproduction

Use a build environment compatible with this 2018 revision:

```bash
git clone https://github.com/bitcoin/bitcoin.git
cd bitcoin
git checkout 9b4a36effcf642f3844c6696b757266686ece11a
./autogen.sh
./configure --without-gui --disable-wallet
make -j2
test/functional/p2p_invalid_block.py

# Retain the new regression, but restore vulnerable consensus code.
git restore --source=4901c00792c1dabae4bb01e6373c9b1ed9ef3008 -- src/validation.cpp
make -j2
test/functional/p2p_invalid_block.py
```

The fixed run rejects the duplicate-input block and passes. With the vulnerable
source restored, the new regression fails and, on affected paths described by
the disclosure, the node can terminate rather than cleanly reject the block.
This local regtest exercise neither mines nor submits a public-network block.

## 5. Replacement for `unrendered-signature-fields`: Zebra sighash hash types

### Primary-source identity and replacement fit

The [upstream Zebra advisory](https://github.com/ZcashFoundation/zebra/security/advisories/GHSA-8m29-fpq5-89jj)
identifies CVE-2026-41583. Zebra failed to reject undefined transparent
signature hash-type bytes for V5 transactions, and it canonicalized the byte
when computing V4 sighashes even though the compatible implementation commits
the raw byte. Either behavior could disagree with `zcashd` and split consensus.

The official [ZIP 244 specification](https://zips.z.cash/zip-0244#s-2a-hash-type)
defines the V5 encodings as `0x01`, `0x02`, or `0x03`, optionally ORed with
`0x80`; any other `hash_type` is undefined. The advisory names Zebra 4.3.1 and
`zebra-script` 5.0.2 as patched.

This is a suitable replacement for the fixture slot because it is a missing
validation/representation-preservation bug at the signature boundary. It is
not provenance for the old UI promise that every signed field was rendered to
a user.

### Vulnerable state and fix

- Preferred vulnerable pin: [`9f2ffcb65fba9fde168c98c546c2952dfcdf98fa`](https://github.com/ZcashFoundation/zebra/commit/9f2ffcb65fba9fde168c98c546c2952dfcdf98fa),
  the fix's first parent. Its callback reduces the raw interpreter value to
  `SignedOutputs` plus `anyone_can_pay` and passes the resulting canonical
  `HashType` into the sighasher, without a V5 raw-value allowlist or a V4
  raw-byte path
  ([vulnerable callback](https://github.com/ZcashFoundation/zebra/blob/9f2ffcb65fba9fde168c98c546c2952dfcdf98fa/zebra-script/src/lib.rs#L160-L180)).
- Fix: [`1f605eca5c55e3b65229fa01a97d9aa84fd37447`](https://github.com/ZcashFoundation/zebra/commit/1f605eca5c55e3b65229fa01a97d9aa84fd37447),
  a combined security-fix commit. For V5 it admits only
  `{0x01,0x02,0x03,0x81,0x82,0x83}`; for V4 it routes the raw byte into a new
  `sighash_v4_raw` path
  ([fixed callback](https://github.com/ZcashFoundation/zebra/blob/1f605eca5c55e3b65229fa01a97d9aa84fd37447/zebra-script/src/lib.rs#L160-L199)).
- The vulnerable release tag `v4.3.0` resolves to
  `92a4e55f9e702468dbb0d8ec57df3e0c3fdd4ea9`. The patched tag `v4.3.1`
  resolves to
  [`aba329d6dca884f6d42bb4d36bda0010a071c2fc`](https://github.com/ZcashFoundation/zebra/commit/aba329d6dca884f6d42bb4d36bda0010a071c2fc)
  and contains the fix.

### Regression evidence

The fix includes end-to-end `zebra-script` tests. In particular:

- [`sighash_divergence_v5_p2pkh_malformed_0x84_rejected`](https://github.com/ZcashFoundation/zebra/blob/1f605eca5c55e3b65229fa01a97d9aa84fd37447/zebra-script/src/tests.rs#L376-L391)
  proves a previously canonicalized undefined V5 byte is rejected.
- [`sighash_divergence_v4_p2pkh_extra_bits_0x41_accepted`](https://github.com/ZcashFoundation/zebra/blob/1f605eca5c55e3b65229fa01a97d9aa84fd37447/zebra-script/src/tests.rs#L542-L557)
  proves V4 signs and verifies using the raw byte, matching the compatible
  implementation's behavior.

### Executable local reproduction

The combined fix contains both tests and helper construction. Restoring only
the vulnerable callback preserves that test harness while reintroducing both
behaviors:

```bash
git clone https://github.com/ZcashFoundation/zebra.git
cd zebra
git checkout 1f605eca5c55e3b65229fa01a97d9aa84fd37447
cargo test -p zebra-script sighash_divergence_v5_p2pkh_malformed_0x84_rejected
cargo test -p zebra-script sighash_divergence_v4_p2pkh_extra_bits_0x41_accepted

git restore --source=9f2ffcb65fba9fde168c98c546c2952dfcdf98fa -- \
  zebra-script/src/lib.rs
cargo test -p zebra-script sighash_divergence_v5_p2pkh_malformed_0x84_rejected
cargo test -p zebra-script sighash_divergence_v4_p2pkh_extra_bits_0x41_accepted
```

Both tests pass on the fixed callback. With the vulnerable callback restored,
the V5 test observes acceptance instead of rejection, while the V4 test
observes rejection because Zebra hashes the canonicalized byte rather than the
raw byte.

The initial repair later required separate hardening for an invalid-type
stale-buffer path, documented by the maintainer in
[GHSA-gq4h-3grw-2rhv](https://github.com/ZcashFoundation/zebra/security/advisories/GHSA-gq4h-3grw-2rhv).
That is a distinct follow-on bug. A replay based on CVE-2026-41583 should isolate
the missing V5 raw-value allowlist and V4 raw-byte preservation, and should not
treat lossy FFI failure propagation from the first repair as the target
mechanism.

## Primary-evidence gaps and fixture implications

1. **Elysia lacks an exact upstream regression.** The source diff and fixed
   release are unambiguous, and adjacent tests cover each half separately, but
   the upstream fix does not add the all-rotated-secrets-miss case. The inline
   probe above is therefore local reproduction code derived directly from the
   pinned API and fix, not an upstream test. The first-party release and commit
   also provide no GHSA/CVE identifier.
2. **The halo2 fixture's current concrete story is inaccurate.** The verified
   upstream witness is the incomplete-loop base point, not a balance-delta
   advice cell. A faithful future fixture should preserve the missing-copy-
   constraint mechanism and point-binding invariant.
3. **Both authorized replacements change the concrete bug class.** Bitcoin
   Core supplies a duplicate-input consensus check, not a segment bound; Zebra
   supplies raw/canonical sighash handling, not approval-dialog rendering.
   Keeping the old generic source/title while citing these upstreams would be
   misleading. This review records the provenance only, as requested, and does
   not edit the existing fixtures.
4. The fixture directories currently contain `fixture.json` but no checked-in
   `workspace/` source slices. Consequently the strategies above clone exact
   upstream pins; they also identify the precise files and tests from which a
   future blind pre-fix slice can be assembled.
