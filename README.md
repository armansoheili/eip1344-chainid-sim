# eip1344-chainid-sim

A pure-Python simulator of **EIP-1344**, the `CHAINID` opcode (`0x46`, 2 gas,
added in the Istanbul hard fork).

Before EIP-1344, a contract had no reliable way to learn which chain it was
executing on — the usual workaround compared `blockhash(0)` against a hardcoded
genesis hash, which breaks after a chain split where both sides share history.
`CHAINID` simply pushes the network's EIP-155 chain ID onto the stack.

## What's inside

`eip1344.py` — no dependencies:

- **Chain table** — `chain_name()`, `is_known()`, `is_mainnet()` for well-known
  chain IDs (Ethereum `1`, Base `8453`, Arbitrum One `42161`, Sepolia
  `11155111`, …).
- **Guards** — `require_chain(current, expected)` and
  `check_allowed(current, allowed)`, the `require(block.chainid == …)` pattern,
  raising `WrongChain` on a mismatch.
- **EIP-155 replay protection** — `encode_v(chain_id, parity)` /
  `decode_v(v)` for the `v = chain_id * 2 + 35 + parity` encoding, and
  `tx_valid_on_chain(v, chain_id)` showing why legacy `v = 27/28` transactions
  are replayable across chains while EIP-155 ones are bound to a single chain.
- **Tiny stack machine** — `run(code, chain_id, fork=…, gas=…)` supporting
  `STOP`, `ADD`, `EQ`, `ISZERO`, `POP`, `PUSH1`–`PUSH32` and `CHAINID`, with
  gas metering, the 1024-item stack limit, and fork gating: `CHAINID` is an
  invalid opcode before Istanbul.
- **Chain guard bytecode** — `chain_guard_bytecode(expected_chain_id)` builds
  `PUSH <id> CHAINID EQ STOP`, leaving `1` on the stack only on the right
  chain (8 gas total).

## Usage

```bash
python3 eip1344.py            # demo
python3 -m doctest eip1344.py # tests
```

Example:

```python
from eip1344 import chain_guard_bytecode, run

guard = chain_guard_bytecode(8453)   # Base only
run(guard, chain_id=8453)            # ([1], 8)  -> allowed
run(guard, chain_id=1)               # ([0], 8)  -> rejected
```

## Why it matters

`block.chainid` is the root of domain separation on-chain: EIP-712 typed-data
domains, ERC-2612 permits and most meta-transaction schemes include it so a
signature made for one network cannot be replayed on another. EIP-155 does the
same job one layer down, inside the transaction signature's `v` value.
