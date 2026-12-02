# Interleaved input-class timing runs

Each row is one run of `scripts/ct_timing` at the protocol its source fixes:
800,000 measurements per experiment, the first 10,000 discarded, classes drawn
by a seeded coin and interleaved, tails cropped at ten percentiles, and the
statistic the largest `|t|` over those crops — computed on the first quarter of
the measurements and on all of them — against dudect's threshold of 4.5.

Two controls bracket every run. The positive control is a comparison that stops
at the first differing byte and must be flagged; a run that does not flag it has
not shown the apparatus can see a leak, and its other results say nothing. The
negative control is a pair of identical classes and must not be flagged; if it
is, the apparatus separates equal inputs and the run says nothing either.

Every pair is two *fixed* values, each fixture built once and copied whole into
the slot the timed span reads. Four versions of this program have measured
themselves instead of the crate, and each flag went away when the classes were
made to differ only in the secret:

- one drew random bytes for one class and not the other;
- one flipped a tag byte at a different offset per class, immediately before
  the comparison read it;
- one let the two classes share two long-lived AEAD ciphers, one of which the
  previous experiment had just run 800,000 times, so the classes differed in
  cache state as well as in key: 1589 on one host, 5.1 on another, 1.8 once
  each class built its own;
- one handed the timed span a reference to one of two message fixtures rather
  than copying the chosen one into a single buffer, so the classes differed in
  where their message sat: 12.2 on an idle Intel host, 1.9 once they shared a
  slot.

Two fixtures at two addresses is the subtlest of these, and the reason the rule
is *copy into one slot* rather than *point at one of two*.

A statistic below the threshold is not proof of constant time. It says this
experiment, at this sample size, on this machine, found no difference.

## 2026-09-17

Every column is one run of the whole battery at `e312ab3`, so the rows compare.

| Experiment | Classes | dmz (i5-8259U) | dyson (Apple M4 Pro) | darby (Cortex-A76) | baase (Cortex-X925) |
|---|---|---|---|---|---|
| control: early-exit compare | differs at byte 0 / byte 31 | 1119 **flagged** | 50 **flagged** | 651 **flagged** | 268 **flagged** |
| control: identical classes | differs at byte 31, both | 1.7 | 2.3 | 1.4 | 1.9 |
| `Hmac::<Sha256>::verify` | differs at byte 0 / byte 31 | 2.4 | 1.3 | 2.0 | 2.6 |
| `Hmac::<Sha256>::verify` | differs at byte 15 / byte 31 | 1.1 | 2.0 | 2.2 | 1.8 |
| `Aes128Ct::encrypt_block` | all-zero / dense key and block | 1.4 | 0.6 | 2.2 | 0.4 |
| `X25519::scalar_mult` | all-zero / dense scalar | 1.1 | 14.2 **flagged** | 2.6 | 1.4 |
| `X25519::scalar_mult` | two ordinary fixed scalars | 1.4 | 1.4 | 1.2 | 0.8 |
| `X25519::scalar_mult` | alternating bits / long runs | 1.0 | 15.1 **flagged** | 1.2 | 1.5 |
| `X25519::scalar_mult` | low-order point / base point | 2.6 | 1.3 | 6.9 **flagged** | 1.3 |
| `ChaCha20Poly1305::open` | tag differs at byte 0 / byte 7, both reject | 1.1 | 1.6 | 1.8 | 0.7 |
| `ChaCha20Poly1305::open` | two keys, both accept | 3.2 | 1.1 | 3.9 | 2.4 |
| `Ed25519::sign_message` | dense seed / one-bit seed | 66 **flagged** | 19 **flagged** | 426 **flagged** | 5.3 **flagged** |
| `Ed25519::sign_message` | one key, nonce of 97 / 157 set bits | 7.9 **flagged** | 7.2 **flagged** | 244 **flagged** | 35 **flagged** |
| `MlKem::decaps` | well-formed / tampered ciphertext | 1.1 | 0.7 | 1.2 | 1.4 |

The hosts: dmz an idle Intel Core i5-8259U under Linux, pinned to four cores;
dyson an Apple M4 Pro under macOS 27.0, this session's own machine, which was
doing nothing else during its run but is not a quiet benchmark host; darby a
Raspberry Pi 5 under Linux 6.18; baase an idle heterogeneous ARM machine under
Linux 7.0, pinned to five Cortex-X925 cores of one cluster so the run cannot
migrate to the Cortex-A725 cores beside them, which run at a different
frequency.

The dyson column's magnitudes are lower than earlier runs of the same
experiments — 14.2 where five earlier runs gave 44 to 52 — and its control is
lower too, which is what a less quiet machine looks like; which pairs separate
is unchanged. The `ChaCha20Poly1305::open` pair on two accepting keys reached
5.0 on the Raspberry Pi in an earlier run, over the threshold but growing only
1.18× from its quarter statistic, which by this file's rule is not a flag; it
is 3.9 here and quiet on the other three hosts.

## Degenerate inputs, and only on two hosts

Two pairs are flagged, each on one host and each contrasting a degenerate input
with an ordinary one:

- On the Apple host, an all-zero scalar. Clamping turns it into exactly `2^254`,
  so RFC 7748's conditional swap fires once and then never again through 254
  rounds, against about 127 times for a dense scalar.
- On the Raspberry Pi, `u = 1` as the peer's point, which keeps the ladder's
  field elements small and structured where an ordinary point makes them look
  random.

Neither host flags the other's pair, neither the idle Intel host nor the
Cortex-X925 flags either, and no host separates two ordinary scalars of similar
swap count — the section below takes up the pair that does. The machine-code evidence in
`scripts/ct_budgets/` shows no branch and no secret-dependent index anywhere in
the ladder, and `fe_cswap` touches every limb whatever the mask says, so this is
not the code taking a different path for one class. It is the same instructions
over different data, finishing at different speeds on those processors.

## The swap count is what the Apple host sees

The experiment the all-zero scalar asked for has now been run: two *ordinary*
scalars, one of alternating bits (the swap fires on almost every round) and one
of long runs (about a sixth of them). On the Apple host they separate at `|t|`
of 11.0 and 13.2 over two runs, each growing from a quarter statistic near 4;
on the idle Intel host the same pair gives 1.3, on the Cortex-X925 2.8 and on
the Raspberry Pi 1.8. Two ordinary scalars whose swap counts are alike stay
quiet on every host.

So what that processor resolves is not a degenerate input but how often the
ladder's conditional swap fires, which is a property of the secret scalar: the
number of positions where consecutive bits differ. It is an aggregate over the
whole scalar, the same for every call with that key, so what it can give an
attacker who times many agreements is a few bits about the key, not the key.

**A countermeasure was tried and not kept.** `fe_cswap` writes each limb twice,
and with `swap == 0` the plain form stores the value the limb already holds. An
alternative that XORs a nonzero constant in and out — so no store is ever a
no-op, with a compiler fence between the passes to keep them apart — halved the
statistic (46 to 10 for the degenerate pair, 11–13 to 7.5 for the ordinary one)
without removing it, at a measured cost of 11% on the ladder (20.8 s against
18.7 s for a million scalar multiplications). A store that leaves the value
unchanged is therefore part of what is observable, but not all of it, and an
11% cost for a distinguisher that remains is not a trade worth making. The
emitted code was checked: the two passes survived, the constant appears sixty
times in the ladder.

## What repeats of one run say about the instrument

After the signing rewrite, each host's battery was run three more times on
identical code. The rows that had ever flagged, as three readings each:

| Experiment | dmz (i5-8259U) | darby (Cortex-A76) |
|---|---|---|
| `Ed25519::sign_message`, one key, nonce of 97 / 157 set bits | 6.7, 0.9, **60.3** | 1.6, 1.6, 1.2 |
| `Ed25519::sign_message`, dense seed / one-bit seed | **90.2**, 5.9, 9.1 | 2.3, 6.0, 1.9 |
| `X25519::scalar_mult`, two ordinary fixed scalars | 1.3, 1.3, 1.7 | **10.7**, 2.5, 4.0 |
| `X25519::scalar_mult`, alternating bits / long runs | 1.0, 1.2, 0.9 | 4.5, **7.4**, **10.1** |
| `ChaCha20Poly1305::open`, two keys, both accept | 3.1, 4.0, 3.4 | **14.5**, 3.6, 2.1 |
| control: identical classes | 1.5, 1.6, 2.0 | 1.0, 2.1, 1.4 |

Two things follow. The nonce pair is quiet on the Raspberry Pi three times
running, and quiet on the M4 Pro and the Cortex-X925, while on the Intel host
it reads 0.9 in one process and 60.3 in the next on the same binary and the
same inputs. That is not a data-dependent path — a path would separate every
time — and the step-level pricing in `ed25519_group::tests` and
`sc25519::tests` finds the comb, the encoding, the reduction and the
multiply-add flat on that host to a tenth of a percent. What varies between
processes is placement: where the allocator puts the harness's buffers
relative to the comb table's 160 KB, which the Intel part's 32 KB L1 cannot
hold, so a class whose fixture shares cache sets with the entries the
signature reads pays for it and the other does not.

The second is that the Raspberry Pi's ladder rows, which were quiet across
every earlier run, now separate in two of three, on code that did not change.
The negative control stays quiet throughout. A control that compares 32 bytes
cannot see the drift a 256-round ladder sees, so its silence certifies less
than the file's opening paragraph implies. The apparatus needs a control of
the same weight as the operations it judges, and it needs repeats: one run
reads one process's placement, and the readings above are what a single run
would have reported as fact.

## A quiet EPYC, with a control of the operations' own weight

`twilight`, an AMD EPYC 7452 at load 0.00, ran the battery once after the
harness gained its identical-signature control:

| Experiment | twilight (EPYC 7452) |
|---|---|
| control: early-exit compare | 472 **flagged** |
| control: identical classes | 1.4 |
| control: identical signatures | 1.7 |
| `Ed25519::sign_message`, one key, nonce of 97 / 157 set bits | 2.5 |
| `Ed25519::sign_message`, dense seed / one-bit seed | 8.4 **flagged** |
| `ChaCha20Poly1305::open`, two keys, both accept | 56 **flagged** |
| every other row | 1.1 to 2.5 |

The heavy control is quiet, so the machine held still for operations of a
signature's weight, and the nonce pair — the one the rewrite was for — is
quiet with it. The two rows that flag are the two whose classes differ in a
heap object rather than in bytes copied into one slot: the two-key
experiment clones a key, with its big-integer scalar and public point, and
the accepting-path AEAD experiment cloned its body onto the heap. A clone's
address is the allocator's answer, and the allocator's state is what the
class's source left it in. With the AEAD body copied into a fixed-size stack
buffer instead, the same host read that row at 1.4 on the next run, with
every other row where it was — and the key row at 17.6. The key experiment
now copies the class's *seed* into one slot and derives the key inside the
timed span, so both classes make the same allocations in the same order;
key generation runs the same constant-time comb as signing, so the span
holds two covered operations and nothing else. On the same host that row
then read 1.9, with the nonce pair at 2.4 and the heavy control at 1.5. The
accept-path AEAD row read 5.8 on that run after 1.4 on the one before, on
identical code: a 1024-byte open under two keys sits at this instrument's
floor, and one run of it decides nothing either way.

## Ed25519 signing publishes its nonce

Signing separates two secret keys on every host — 66, 19, 426 and 5.3 — which
the crate's policy allows: public-key code here is variable-time by design,
X25519 and X448 excepted, and the module says so. What the policy does not say,
and what the second experiment measures, is *which* secret the timing follows.

One key signs two messages. Everything is fixed but the nonce `r`, which
RFC 8032 derives as `H(prefix ‖ M) mod L`; the two messages were searched for
beforehand, over twenty thousand candidates, as the ones whose reduced nonces
have the fewest and the most set bits — 97 against 157. They separate on every
host: 7.9, 7.2, 244 and 35.

The code says why. `scalar_mul_with_table` runs one window per
`ED25519_BASE_WINDOW_BITS` bits of the scalar, so the loop count follows `r`'s
bit length, and each window reads `table[value]` from 256 precomputed extended
points with 8 bits of `r` as the index, so the memory pattern follows `r`'s
value. A sparse nonce reads a few entries many times and a dense one reads
many; that difference is what the statistic sees.

This is the leak a signature scheme can least afford. A key is used for many
signatures and an attacker sees the timing of each, while partial knowledge of
many nonces recovers the private key by lattice reduction — the attack that
`k`-bias and `k`-leak papers have been building since the first ECDSA nonce
results. The private key's own scalar `a` is multiplied by the same code, so
`A = a·B` at key generation leaks in the same way, once.

Closing it means a fixed-base multiplication whose loop count and memory
pattern do not depend on the scalar: a fixed number of windows over the full
scalar length, and a table read that touches every entry under a mask, as
`fe_cswap` does in the X25519 ladder. That is the research-grade
constant-time public-key work this crate's README puts out of scope, and it is
the owner's call whether Ed25519 should be the exception beside X25519 and
X448. Until then the honest statement is the one the module now carries: this
signing implementation is unsuitable where an attacker can time it, and the
quantity it publishes is the nonce.

## What scalar blinding would cost, and why it is not here

The channel is the swap count, a property of the secret scalar, so the
countermeasure that would close it is one that makes the scalar's bit pattern
differ from call to call: replace `k` by `k + rM` for a random `r` and a
modulus `M` that leaves every result unchanged. What `M` has to be decides the
price.

RFC 7748 §5 defines `X25519(k, u)` for every 32-byte `u`, which includes the
points of the quadratic twist; §6.1's warning is about the shared secret, not
about which `u` the function accepts. So `M` must annihilate every point the
function may be handed:

- Curve25519's group order is `8ℓ`, `ℓ = 2^252 + 27742317777372353535851937790883648493`.
- Its twist's is `4ℓ'`, `ℓ' = 2^253 - 55484635554744707071703875581767296995`,
  from `#E + #E_twist = 2p + 2`. Both `ℓ` and `ℓ'` are prime.
- Any point on either curve has order dividing one of them, so
  `M = lcm(8ℓ, 4ℓ') = 8ℓℓ'`, which is 508 bits.

The ladder's cost is linear in the scalar's length, so with a 64-bit `r` the
scalar is 572 bits and the ladder takes 2.24 times as long. Blinding by the
curve order alone — 320 bits, 1.25 times as long — changes the result for
twist inputs, which is not X25519 as the RFC defines it, and this crate obeys
the standard it names.

Against that: what the measurement found is an aggregate over the whole
scalar, the same for every call with that key, on one of four processors, in
the pair that contrasts alternating bits with long runs. Two ordinary scalars
of similar swap count are not separated on any host. A 2.24-fold cost on every
agreement is not a trade this crate makes for that, and a 1.25-fold one is not
available at all. The door stays open: if a caller's threat model puts the
few bits of aggregate at issue, blinding by `8ℓℓ'` is what it would take, and
the measurement above is what it would have to be re-run against.

What the measurement is worth knowing for:

- The comparison that bears on key recovery is two ordinary scalars of similar
  swap count, and no host separates them.
- A low-order peer point is chosen by whoever sends it, and the agreement
  refuses the all-zero shared secret it produces, so a timing difference there
  tells an attacker only what they already know.
- The machine code holds no branch and no secret-dependent index, on either
  architecture, which `scripts/ct_budgets/` records. What remains is what a
  processor does with the data, and the answer differs between processors:
  four hosts, two of them ARM, and each flagged pair belongs to exactly one of
  them. A newer ARM core than the Pi's, the Cortex-X925, separates none of the
  pairs at all.

## 2026-12-02: repeated process runs, and what the preparation measured

`repeat.sh <runs> <directory>` builds the battery once, records the host, the
revisions and the binary's SHA-256, runs the binary as that many separate
processes and keeps each run's output with a summary of every row across
them. The records of this section are in [runs/2026-12-02](runs/2026-12-02/),
one directory per host and harness commit.

### The September harness, five processes a host

At `4724d82` the battery was the harness of the sections above: each
experiment's preparation chose its class's input by a test on the class. Five
runs on the Ryzen AI Max+ 395 (`singerie`) and the Cortex-X925 (`hathor`), two
on the Cortex-A76 (`darby`), each pinned to one core:

| Host | Row | Flagged | Readings |
|---|---|---|---|
| Ryzen AI Max+ 395 | `ChaCha20Poly1305::open`, two keys, both accept | 4 of 5 | 74.75, 25.87, 12.72, 29.28, 3.78 |
| Cortex-X925 | `MlKem::decaps`, well-formed / tampered | 2 of 5 | 9.76, 1.89, 4.78, 1.46, 1.72 |
| Cortex-A76 | `X25519::scalar_mult`, all-zero / dense scalar | 2 of 2 | 9.35, 6.06 |
| Cortex-A76 | `X25519::scalar_mult`, alternating bits / long runs | 2 of 2 | 12.19, 17.07 |

Every other row read 0.71 to 2.85 on the Ryzen, 0.42 to 3.31 on the
Cortex-X925 and 0.68 to 2.75 on the Cortex-A76, and the early-exit control was
flagged in every run. The two rows flagged on the Ryzen and the Cortex-X925
are the two whose preparations did unequal work by class: the AEAD row built
its input in an `if` on the class with two different arms, and the ML-KEM row
flipped a ciphertext bit inside the loop for one class.

### What the preparation contributes

Two reduced batteries took the AEAD and ML-KEM rows apart. Their sources are
[battery-a.rs](runs/2026-12-02/preparation/battery-a.rs) and
[battery-b.rs](runs/2026-12-02/preparation/battery-b.rs); battery A was built
three times as experiments were added, and each build ran five times on an
EPYC 7452 (`dennard`). The third build ran once and battery B five times on
the Ryzen and the Cortex-X925. Each row below has one input in both classes
unless it says otherwise, so a reading above the threshold is the harness.

| Preparation | EPYC 7452 | Ryzen AI Max+ 395 | Cortex-X925 |
|---|---|---|---|
| A branch on the class whose two arms build the same AEAD input (A7) | 19.75, 17.24, 14.61, 14.87, 9.79 in one build; 1.85, 81.07, 48.74, 51.18, 94.55 in the next | 1.94 | 13.92 |
| The class indexes a pair of AEAD fixtures (A9) | 0.49 to 3.06 over ten runs | 4.58; then 4.69, 1.64, 1.34, 1.75, 2.32 | 1.08 to 2.56 over six runs |
| The class indexes a pair of ML-KEM ciphertexts (K6) | 1.10, 1.45, 1.30, 7.51, 4.09; then 2.27, 1.78, 1.21, 12.98, 13.13 | 9.02; then 6.04, 0.61, 1.92, 1.79, 3.75 | 1.82; then 33.29, 1.76, 1.02, 26.70, 14.10 |
| The same pair a page apart (K3, K4) | 0.78 to 3.23 over thirty readings | 2.18, 0.93 | 11.58, 59.19 |
| Both fixtures read, one kept under a mask: AEAD (M2, M2′) | 0.64 to 1.78 | 1.00 to 2.35 | 0.34 to 1.82 |
| Both fixtures read, one kept under a mask: ML-KEM (M4, M4′) | 0.79 to 2.93 | 0.80 to 2.15 | 0.86 to 2.35 |
| Masked, two AEAD keys (M1) | 1.28 to 2.39 | 1.00 to 2.18 | 0.19 to 1.54 |
| Masked, well-formed / tampered ciphertext (M3) | 0.89 to 2.68 | 1.15 to 2.86 | 0.60 to 1.92 |
| Masked, the early-exit control | 274 to 552 | 187 to 252 | 165 to 243 |

A branch steered by the class separates two identical classes, and whether it
does depends on the build: the same source read 19.75 in one binary and 1.85
in the first run of the next. Taking the branch away is not enough. With the
class only indexing a pair of fixtures, identical inputs still separate, at
33.29 and 59.19 on the Cortex-X925: the preparation copies from one of two
addresses, and the span that follows starts from what that copy left in the
caches. With both fixtures read on every iteration and one kept under a mask,
no row with one input in both classes exceeded 2.93 in sixty readings on the
three hosts, and the control still separates.

### The harness now

`experiment` takes an experiment's two fixtures as byte strings of one
length. Every iteration reads both and keeps one under a `black_box` mask,
and the preparation is handed the kept copy and never the class, so before the
timed span the classes differ in data and in no instruction or address. Five
runs of that battery, `d655a27`, on each host, three on the Cortex-A76:

| Row | Ryzen AI Max+ 395 | Cortex-X925 | Cortex-A76 | Apple M4 Pro |
|---|---|---|---|---|
| control: early-exit compare | 207 to 278, **5 of 5 flagged** | 189 to 279, **5 of 5 flagged** | 681 to 759, **3 of 3 flagged** | 44.93 to 51.45, **5 of 5 flagged** |
| control: identical classes | 0.73 to 1.98 | 0.95 to 1.80 | 1.31 to 1.77 | 0.90 to 2.49 |
| `Hmac::<Sha256>::verify`, byte 0 / byte 31 | 1.02 to 2.56 | 0.74 to 2.17 | 1.06 to 2.48 | 1.19 to 2.10 |
| `Aes128Ct::encrypt_block` | 1.33 to 2.19 | 1.03 to 2.37 | 0.53 to 1.18 | 0.56 to 2.50 |
| `X25519::scalar_mult`, all-zero / dense scalar | 1.14 to 2.43 | 1.35 to 2.33 | 1.95 to 2.40 | 17.15 to 40.12, **5 of 5 flagged** |
| `X25519::scalar_mult`, two ordinary fixed scalars | 0.94 to 2.58 | 1.01 to 1.94 | 1.21 to 1.99 | 0.99 to 2.47 |
| `X25519::scalar_mult`, alternating bits / long runs | 1.04 to 2.37 | 1.46 to 2.44 | 0.90 to 1.91 | 5.72 to 8.75, **4 of 5 flagged** |
| `X25519::scalar_mult`, low-order point / base point | 1.10 to 2.36 | 1.20 to 2.79 | 1.08 to 1.42 | 0.80 to 2.71 |
| `Hmac::<Sha256>::verify`, byte 15 / byte 31 | 0.95 to 1.46 | 0.58 to 1.69 | 1.02 to 2.56 | 0.89 to 2.39 |
| `ChaCha20Poly1305::open`, both reject | 0.77 to 1.49 | 0.88 to 2.24 | 0.49 to 1.99 | 0.44 to 1.57 |
| `ChaCha20Poly1305::open`, two keys, both accept | 0.58 to 1.86 | 0.88 to 2.42 | 1.44 to 1.84 | 1.08 to 2.40 |
| `Ed25519::from_seed` + sign, dense / one-bit seed | 0.97 to 2.13 | 1.27 to 3.24 | 1.40 to 1.95 | 1.18 to 2.39 |
| `Ed25519::sign_message`, nonce of few / many set bits | 1.08 to 2.00 | 0.94 to 2.47 | 1.39 to 1.86 | 1.11 to 2.55 |
| control: identical signatures | 1.08 to 2.55 | 1.06 to 2.50 | 1.38 to 2.16 | 1.17 to 2.23 |
| `MlKem::decaps`, well-formed / tampered | 0.94 to 2.18 | 1.60 to 3.20 | 0.97 to 1.87 | 1.05 to 2.01 |

The Ryzen, the Cortex-X925 and the Cortex-A76 were idle and pinned. The M4 Pro
(`dyson`) ran unpinned with builds running beside it; its controls read as the
others' do.

On the Ryzen, the Cortex-X925 and the Cortex-A76 no row under test is flagged
in any run. The AEAD and ML-KEM flags of the September harness were its
preparation, and so were the two X25519 rows it flagged on the Cortex-A76.

### X25519 on the M4 Pro is the processor's timing mode

The M4 Pro separates the all-zero scalar from a dense one in five runs of
five, at 33.68, 21.01, 36.25, 40.12, 17.15, and the alternating scalar
from the long-run one at 6.58, 5.72, 7.52, 8.68, 8.75. Two ordinary scalars
of similar swap count and the two points do not separate. That is the result
of the September sections above, with the preparation ruled out.

`PSTATE.DIT` is the data-independent-timing bit of Armv8.4 (`FEAT_DIT`;
system register `S3_3_C4_C2_5`, bit 24). With it clear the architecture
leaves an instruction's time free to depend on its operands, and with it set
the instructions it lists take time independent of them. The second column
below is the battery of `d655a27` with one change, which sets the bit at the
start of `main` and reads it back as 1. The third is the battery at
`26fb677`, where the X25519 and X448 ladders set the bit themselves for their
own duration and restore it on return (`ct::DataIndependentTiming`). Five runs
each:

| Row | `d655a27` | `d655a27`, bit set in `main` | `26fb677`, set by the ladder |
|---|---|---|---|
| `X25519::scalar_mult`, all-zero / dense scalar | 17.15 to 40.12, **5 of 5 flagged** | 1.51 to 4.18 | 0.86 to 1.88 |
| `X25519::scalar_mult`, alternating bits / long runs | 5.72 to 8.75, **4 of 5 flagged** | 0.84 to 2.32 | 0.98 to 1.78 |
| `X25519::scalar_mult`, two ordinary fixed scalars | 0.99 to 2.47 | 1.07 to 1.82 | 0.67 to 2.80 |
| `X25519::scalar_mult`, low-order point / base point | 0.80 to 2.71 | 1.06 to 2.21 | 0.67 to 1.80 |
| control: early-exit compare | 44.93 to 51.45, **5 of 5 flagged** | 48.55 to 51.78, **5 of 5 flagged** | 44.00 to 56.21, **5 of 5 flagged** |
| control: identical signatures | 1.17 to 2.23 | 0.81 to 3.17 | 0.55 to 1.80 |

Every other row reads 0.24 to 3.06 in the second column and 0.33 to 2.90 in
the third, and neither column has a flagged row under test.

The ladder's code is the same with the bit clear and set, so RFC 7748's
function is unchanged for every input, twist points included. The cswap
variant and the scalar blinding weighed above address a property of the code,
and the cause is not there. `hw.optional.arm.FEAT_DIT` reports the feature on
macOS and the `dit` flag of `/proc/cpuinfo` on Linux; the Cortex-X925 has it
and the Cortex-A76 does not, and the guard does nothing where the processor
does not report it.
