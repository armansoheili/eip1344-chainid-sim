"""EIP-1344 CHAINID opcode simulator in pure Python.

EIP-1344 (Istanbul, Dec 2019) added the CHAINID opcode (0x46), which
pushes the chain ID of the network the contract is executing on onto
the stack. Before it, contracts had no reliable on-chain way to learn
which chain they were on: the usual workaround was comparing
blockhash(0) against a hardcoded genesis hash, which breaks after a
chain split where both sides share history.

CHAINID costs 2 gas (same tier as the other cheap environment reads
like CALLER or CALLVALUE). Its main uses:

* Domain separation: a signature valid on one chain must not be
  replayable on another. EIP-712 domains and permit-style schemes
  include ``block.chainid`` so a signature is bound to one network.
* Fork / deployment guards: a contract can refuse to run (or pick
  different parameters) when deployed on the "wrong" chain.
* Replay protection at the transaction level is the older sibling:
  EIP-155 folds the chain ID into the signature ``v`` value
  (``v = chain_id * 2 + 35 + parity``), so a signed transaction is
  only valid on the chain it was signed for. This module models both.

This is a teaching simulator: a tiny stack machine with CHAINID and
just enough neighbours to write a chain guard, plus helpers for the
EIP-155 ``v`` encoding. No dependencies; run ``python3 eip1344.py``
for a demo, or ``python3 -m doctest eip1344.py -v`` for the tests.
"""

CHAINID_OPCODE = 0x46
CHAINID_GAS = 2
STACK_LIMIT = 1024
WORD_MOD = 1 << 256

# A few well-known EIP-155 chain IDs (chainlist.org).
KNOWN_CHAINS = {
    1: "Ethereum Mainnet",
    10: "OP Mainnet",
    56: "BNB Smart Chain",
    100: "Gnosis Chain",
    137: "Polygon Mainnet",
    324: "zkSync Era",
    8453: "Base",
    42161: "Arbitrum One",
    43114: "Avalanche C-Chain",
    59144: "Linea",
    534352: "Scroll",
    11155111: "Sepolia",
}


class InvalidOpcode(Exception):
    """Raised when bytecode uses an opcode the active fork lacks."""


class OutOfGas(Exception):
    """Raised when execution would exceed the gas budget."""


class WrongChain(Exception):
    """Raised by the guard helpers when the chain ID is not allowed."""


def chain_name(chain_id):
    """Human-readable name for a chain ID, or ``None`` if unknown.

    >>> chain_name(1)
    'Ethereum Mainnet'
    >>> chain_name(8453)
    'Base'
    >>> chain_name(999999) is None
    True
    """
    return KNOWN_CHAINS.get(chain_id)


def is_known(chain_id):
    """Whether ``chain_id`` is in the built-in table.

    >>> is_known(137), is_known(31337)
    (True, False)
    """
    return chain_id in KNOWN_CHAINS


def is_mainnet(chain_id):
    """True only for Ethereum mainnet (chain ID 1).

    >>> is_mainnet(1), is_mainnet(11155111)
    (True, False)
    """
    return chain_id == 1


def require_chain(current, expected):
    """Guard: return ``current`` if it matches, else raise WrongChain.

    This is the on-chain ``require(block.chainid == 1)`` pattern.

    >>> require_chain(8453, 8453)
    8453
    >>> require_chain(1, 8453)
    Traceback (most recent call last):
    ...
    eip1344.WrongChain: expected chain 8453, executing on 1
    """
    if current != expected:
        raise WrongChain(
            "expected chain %d, executing on %d" % (expected, current)
        )
    return current


def check_allowed(current, allowed):
    """Guard for multi-chain deployments: ``current`` must be allowed.

    >>> check_allowed(42161, [1, 42161, 8453])
    42161
    >>> check_allowed(56, [1, 42161, 8453])
    Traceback (most recent call last):
    ...
    eip1344.WrongChain: chain 56 is not in the allowed set [1, 42161, 8453]
    """
    allowed = list(allowed)
    if current not in allowed:
        raise WrongChain(
            "chain %d is not in the allowed set %s" % (current, allowed)
        )
    return current


# ---------------------------------------------------------------------------
# EIP-155 transaction replay protection: the chain ID inside `v`.
# ---------------------------------------------------------------------------

def encode_v(chain_id, parity):
    """EIP-155 ``v`` value for a signature: chain_id * 2 + 35 + parity.

    ``parity`` is the y-parity of the ephemeral point (0 or 1), the
    bit that legacy transactions stored as v = 27 or 28.

    >>> encode_v(1, 0), encode_v(1, 1)
    (37, 38)
    >>> encode_v(8453, 1)
    16942
    >>> encode_v(1, 2)
    Traceback (most recent call last):
    ...
    ValueError: parity must be 0 or 1
    """
    if parity not in (0, 1):
        raise ValueError("parity must be 0 or 1")
    if chain_id < 0:
        raise ValueError("chain_id must be non-negative")
    return chain_id * 2 + 35 + parity


def decode_v(v):
    """Split a signature ``v`` into ``(chain_id, parity)``.

    Legacy (pre-EIP-155) signatures use v = 27/28 and carry no chain
    ID; they decode to ``(None, parity)`` and are replayable on any
    chain, which is exactly the hole EIP-155 closed.

    >>> decode_v(37), decode_v(38)
    ((1, 0), (1, 1))
    >>> decode_v(16942)
    (8453, 1)
    >>> decode_v(27), decode_v(28)
    ((None, 0), (None, 1))
    >>> decode_v(29)
    Traceback (most recent call last):
    ...
    ValueError: invalid v value: 29
    """
    if v in (27, 28):
        return (None, v - 27)
    if v < 35:
        raise ValueError("invalid v value: %d" % v)
    chain_id = (v - 35) // 2
    parity = (v - 35) % 2
    return (chain_id, parity)


def tx_valid_on_chain(v, chain_id):
    """Whether a transaction signed with ``v`` is valid on ``chain_id``.

    EIP-155 transactions are bound to one chain; legacy ones (v 27/28)
    are accepted everywhere and can be replayed across a fork.

    >>> tx_valid_on_chain(encode_v(1, 0), 1)
    True
    >>> tx_valid_on_chain(encode_v(1, 0), 8453)
    False
    >>> tx_valid_on_chain(27, 8453)
    True
    """
    signed_for, _parity = decode_v(v)
    return signed_for is None or signed_for == chain_id


# ---------------------------------------------------------------------------
# Tiny stack machine: CHAINID and just enough neighbours for a guard.
# ---------------------------------------------------------------------------

# opcode -> (name, gas). PUSHn is handled separately (3 gas each).
_OPCODES = {
    0x00: ("STOP", 0),
    0x01: ("ADD", 3),
    0x14: ("EQ", 3),
    0x15: ("ISZERO", 3),
    0x46: ("CHAINID", CHAINID_GAS),
    0x50: ("POP", 2),
}
PUSH_GAS = 3


def run(code, chain_id, fork="istanbul", gas=100_000):
    """Execute ``code`` (bytes) on ``chain_id``; return (stack, gas_used).

    Supported: STOP, ADD, EQ, ISZERO, POP, PUSH1..PUSH32 and CHAINID.
    CHAINID only exists from Istanbul on; on an earlier fork it is an
    invalid opcode, which is why pre-2019 contracts could not read
    their chain ID at all.

    >>> stack, used = run(bytes([0x46, 0x00]), chain_id=8453)
    >>> stack, used
    ([8453], 2)
    >>> run(bytes([0x46, 0x00]), chain_id=1, fork="petersburg")
    Traceback (most recent call last):
    ...
    eip1344.InvalidOpcode: CHAINID (0x46) not available before Istanbul
    """
    stack = []
    gas_used = 0
    pc = 0

    def charge(amount):
        nonlocal gas_used
        gas_used += amount
        if gas_used > gas:
            raise OutOfGas("used %d, budget %d" % (gas_used, gas))

    def push(value):
        if len(stack) >= STACK_LIMIT:
            raise InvalidOpcode("stack overflow")
        stack.append(value % WORD_MOD)

    def pop():
        if not stack:
            raise InvalidOpcode("stack underflow")
        return stack.pop()

    while pc < len(code):
        op = code[pc]
        pc += 1
        if 0x60 <= op <= 0x7F:  # PUSH1..PUSH32
            n = op - 0x5F
            data = code[pc:pc + n]
            if len(data) < n:
                raise InvalidOpcode("truncated PUSH%d" % n)
            pc += n
            charge(PUSH_GAS)
            push(int.from_bytes(data, "big"))
            continue
        if op not in _OPCODES:
            raise InvalidOpcode("unknown opcode 0x%02x" % op)
        name, cost = _OPCODES[op]
        if name == "CHAINID" and fork == "petersburg":
            raise InvalidOpcode(
                "CHAINID (0x46) not available before Istanbul"
            )
        charge(cost)
        if name == "STOP":
            break
        elif name == "ADD":
            push(pop() + pop())
        elif name == "EQ":
            push(1 if pop() == pop() else 0)
        elif name == "ISZERO":
            push(1 if pop() == 0 else 0)
        elif name == "POP":
            pop()
        elif name == "CHAINID":
            push(chain_id)
    return stack, gas_used


def chain_guard_bytecode(expected_chain_id):
    """Bytecode computing ``CHAINID == expected`` (1 = right chain).

    PUSH of the expected ID, CHAINID, EQ, STOP. A real contract would
    follow with ISZERO + a conditional revert; here the boolean left
    on the stack is the whole point.

    >>> code = chain_guard_bytecode(8453)
    >>> run(code, chain_id=8453)
    ([1], 8)
    >>> run(code, chain_id=1)
    ([0], 8)
    >>> run(chain_guard_bytecode(1), chain_id=1)
    ([1], 8)
    """
    if expected_chain_id < 0:
        raise ValueError("chain_id must be non-negative")
    width = max(1, (expected_chain_id.bit_length() + 7) // 8)
    if width > 32:
        raise ValueError("chain_id does not fit in 32 bytes")
    push = bytes([0x5F + width]) + expected_chain_id.to_bytes(width, "big")
    return push + bytes([CHAINID_OPCODE, 0x14, 0x00])


def domain_separator_note(chain_id):
    """One-line summary of why CHAINID matters for signatures.

    >>> domain_separator_note(8453)
    'signatures bound to chain 8453 (Base) cannot be replayed elsewhere'
    >>> domain_separator_note(31337)
    'signatures bound to chain 31337 cannot be replayed elsewhere'
    """
    name = chain_name(chain_id)
    label = "%d (%s)" % (chain_id, name) if name else str(chain_id)
    return (
        "signatures bound to chain %s cannot be replayed elsewhere" % label
    )


def _demo():
    print("EIP-1344 CHAINID opcode (0x46, %d gas, since Istanbul)"
          % CHAINID_GAS)
    for cid in (1, 8453, 42161, 11155111):
        stack, used = run(bytes([CHAINID_OPCODE, 0x00]), chain_id=cid)
        print("  on %-16s CHAINID -> %d (%d gas)"
              % (chain_name(cid), stack[0], used))
    guard = chain_guard_bytecode(8453)
    print("guard for Base:", guard.hex())
    for cid in (8453, 1):
        stack, used = run(guard, chain_id=cid)
        print("  executing on %-16s -> %s (%d gas)"
              % (chain_name(cid), "allowed" if stack[0] else "REJECTED",
                 used))
    v = encode_v(1, 0)
    print("EIP-155: mainnet tx v=%d, valid on Base? %s; legacy v=27? %s"
          % (v, tx_valid_on_chain(v, 8453), tx_valid_on_chain(27, 8453)))
    print(domain_separator_note(8453))


if __name__ == "__main__":
    _demo()
