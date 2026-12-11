"""Merkle tree hashing and proofs, as in RFC 6962 section 2.1.

A hash chain proves that a log was not edited. It cannot prove to an outside
reader that the log they are shown is the same one everybody else was shown,
or that a line they were given is really in it, without handing over the
whole log. A Merkle tree can, with two small proofs:

* an **inclusion proof** shows that one entry sits at a given position in a
  tree with a given root (about log2(n) hashes);
* a **consistency proof** shows that a bigger tree only added entries to a
  smaller one, never changed or removed any (also about log2(n) hashes).

This is the same construction Certificate Transparency and Sigstore use, so a
reader can check TrustGate's proofs with tools they already trust. Leaves and
nodes are domain-separated (0x00 and 0x01 prefixes), so a leaf can never be
passed off as an inner node.

Standard library only. Hashes are raw 32-byte `bytes` throughout.
"""

from __future__ import annotations

import hashlib

EMPTY_ROOT = hashlib.sha256(b"").digest()


def leaf_hash(data: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + data).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def _split(n: int) -> int:
    """The largest power of two strictly smaller than n (n >= 2)."""
    k = 1
    while k << 1 < n:
        k <<= 1
    return k


def root(leaves: list[bytes]) -> bytes:
    """Merkle tree hash of the leaf hashes `leaves` (already hashed)."""
    n = len(leaves)
    if n == 0:
        return EMPTY_ROOT
    if n == 1:
        return leaves[0]
    k = _split(n)
    return node_hash(root(leaves[:k]), root(leaves[k:]))


def inclusion_proof(leaves: list[bytes], index: int) -> list[bytes]:
    """Audit path for leaf `index` in the tree of `leaves` (RFC 6962 PATH)."""
    n = len(leaves)
    if not 0 <= index < n:
        raise IndexError(f"leaf {index} is not in a tree of size {n}")
    if n == 1:
        return []
    k = _split(n)
    if index < k:
        return inclusion_proof(leaves[:k], index) + [root(leaves[k:])]
    return inclusion_proof(leaves[k:], index - k) + [root(leaves[:k])]


def consistency_proof(leaves: list[bytes], old_size: int) -> list[bytes]:
    """Proof that the first `old_size` leaves are a prefix of `leaves` (RFC 6962 PROOF)."""
    n = len(leaves)
    if not 0 < old_size <= n:
        raise ValueError(f"cannot prove size {old_size} against a tree of size {n}")
    return _subproof(leaves, old_size, True)


def _subproof(leaves: list[bytes], m: int, complete: bool) -> list[bytes]:
    n = len(leaves)
    if m == n:
        return [] if complete else [root(leaves)]
    k = _split(n)
    if m <= k:
        return _subproof(leaves[:k], m, complete) + [root(leaves[k:])]
    return _subproof(leaves[k:], m - k, False) + [root(leaves[:k])]


# -- verification (what a stranger runs) ---------------------------------------


def verify_inclusion(leaf: bytes, index: int, size: int, proof: list[bytes],
                     expected_root: bytes) -> bool:
    """Whether `leaf` (a leaf hash) is at `index` in the tree of `size` with that root.

    The iterative check from RFC 9162 section 2.1.3.2, which needs no tree.
    """
    if not 0 <= index < size:
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return sn == 0 and r == expected_root


def verify_consistency(old_size: int, new_size: int, old_root: bytes, new_root: bytes,
                       proof: list[bytes]) -> bool:
    """Whether the tree (new_size, new_root) extends (old_size, old_root).

    RFC 9162 section 2.1.4.2. A true answer means nothing in the old tree was
    changed, reordered or removed: the new tree only appended.
    """
    if old_size < 1 or old_size > new_size:
        return False
    if old_size == new_size:
        return not proof and old_root == new_root
    path = list(proof)
    if old_size & (old_size - 1) == 0:  # a power of two: the old root is a node
        path.insert(0, old_root)
    if not path:
        return False
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            if not fn & 1:
                while fn and not fn & 1:
                    fn >>= 1
                    sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return sn == 0 and fr == old_root and sr == new_root


class Tree:
    """A tree over fixed leaves that remembers every subtree hash it computes.

    The module functions above recompute subtrees on every call, which is
    fine for a few proofs and far too slow for a witness handing out a proof
    per entry on a large log. Here each (start, end) range is hashed once, so
    after the first root every proof costs O(log n) cached lookups.
    """

    def __init__(self, leaves: list[bytes]) -> None:
        self.leaves = leaves
        self._memo: dict[tuple[int, int], bytes] = {}

    def __len__(self) -> int:
        return len(self.leaves)

    def range_root(self, start: int, end: int) -> bytes:
        key = (start, end)
        found = self._memo.get(key)
        if found is not None:
            return found
        n = end - start
        if n == 0:
            value = EMPTY_ROOT
        elif n == 1:
            value = self.leaves[start]
        else:
            k = _split(n)
            value = node_hash(self.range_root(start, start + k), self.range_root(start + k, end))
        self._memo[key] = value
        return value

    def root(self, size: int | None = None) -> bytes:
        return self.range_root(0, len(self.leaves) if size is None else size)

    def inclusion_proof(self, index: int, size: int | None = None) -> list[bytes]:
        size = len(self.leaves) if size is None else size
        if not 0 <= index < size <= len(self.leaves):
            raise IndexError(f"leaf {index} is not in a tree of size {size}")
        return self._path(index, 0, size)

    def _path(self, index: int, start: int, end: int) -> list[bytes]:
        n = end - start
        if n == 1:
            return []
        k = _split(n)
        if index < start + k:
            return self._path(index, start, start + k) + [self.range_root(start + k, end)]
        return self._path(index, start + k, end) + [self.range_root(start, start + k)]

    def consistency_proof(self, old_size: int, size: int | None = None) -> list[bytes]:
        size = len(self.leaves) if size is None else size
        if not 0 < old_size <= size <= len(self.leaves):
            raise ValueError(f"cannot prove size {old_size} against a tree of size {size}")
        return self._sub(old_size, 0, size, True)

    def _sub(self, m: int, start: int, end: int, complete: bool) -> list[bytes]:
        n = end - start
        if m == n:
            return [] if complete else [self.range_root(start, end)]
        k = _split(n)
        if m <= k:
            return self._sub(m, start, start + k, complete) + [self.range_root(start + k, end)]
        return self._sub(m - k, start + k, end, False) + [self.range_root(start, start + k)]
