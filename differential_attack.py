
import random

# ───────────────────────────── cipher constants ─────────────────────────────

SBOX = [3, 0, 6, 13, 11, 5, 8, 14, 12, 15, 9, 2, 4, 10, 7, 1]
SBOX_INV = [0] * 16
for _i, _v in enumerate(SBOX):
    SBOX_INV[_v] = _i

PERM = [
      0, 33, 66, 99, 96,  1, 34, 67, 64, 97,  2, 35, 32, 65, 98,  3,
      4, 37, 70,103,100,  5, 38, 71, 68,101,  6, 39, 36, 69,102,  7,
      8, 41, 74,107,104,  9, 42, 75, 72,105, 10, 43, 40, 73,106, 11,
     12, 45, 78,111,108, 13, 46, 79, 76,109, 14, 47, 44, 77,110, 15,
     16, 49, 82,115,112, 17, 50, 83, 80,113, 18, 51, 48, 81,114, 19,
     20, 53, 86,119,116, 21, 54, 87, 84,117, 22, 55, 52, 85,118, 23,
     24, 57, 90,123,120, 25, 58, 91, 88,121, 26, 59, 56, 89,122, 27,
     28, 61, 94,127,124, 29, 62, 95, 92,125, 30, 63, 60, 93,126, 31,
]
CONSTANTS = [2,33,16,9,36,19,40,53,26,13,38,51,56,61,62,31,14,7,34,
             49,24,45,54,59,28,47,22,43,20,11,4,3,32,17,8]
TAPS = [8, 13, 19, 35, 67, 106]

# ───────────────────────────── cipher primitives ─────────────────────────────

def hex_to_bits(h):
    """MSB-first append, then reverse → nibble n uses bits[4n..4n+3]."""
    bits = []
    for ch in h.upper():
        v = int(ch, 16)
        bits.append((v >> 3) & 1)
        bits.append((v >> 2) & 1)
        bits.append((v >> 1) & 1)
        bits.append(v & 1)
    bits.reverse()
    return bits

def bits_to_hex(bits):
    h = ""
    for i in range(127, -1, -4):
        v = (bits[i]<<3)|(bits[i-1]<<2)|(bits[i-2]<<1)|bits[i-3]
        h += format(v, 'X')
    return h

def get_nibble(state, n):
    off = n * 4
    return (state[off+3]<<3)|(state[off+2]<<2)|(state[off+1]<<1)|state[off]

def apply_sbox(state, box):
    for i in range(32):
        off = i * 4
        val = (state[off+3]<<3)|(state[off+2]<<2)|(state[off+1]<<1)|state[off]
        out = box[val]
        state[off]   =  out     & 1
        state[off+1] = (out>>1) & 1
        state[off+2] = (out>>2) & 1
        state[off+3] = (out>>3) & 1

def apply_perm(state):
    ns = [0]*128
    for i in range(128):
        ns[PERM[i]] = state[i]
    return ns

def apply_constants(state, r_idx):
    c = CONSTANTS[r_idx]
    for i in range(6):
        state[TAPS[i]] ^= (c >> i) & 1

def rotate_right(key):
    nk = [0]*128
    nk[127] = key[0]
    for i in range(127): nk[i] = key[i+1]
    return nk

def xor_key(state, key):
    for i in range(128): state[i] ^= key[i]

def encrypt(pt_hex, key_hex, n_rounds=3):
    state = hex_to_bits(pt_hex)
    key   = hex_to_bits(key_hex)
    xor_key(state, key)
    for r in range(1, n_rounds+1):
        apply_sbox(state, SBOX)
        state = apply_perm(state)
        apply_constants(state, r-1)
        key = rotate_right(key)
        xor_key(state, key)
    return bits_to_hex(state)

# ───────────────────── target nibbles & constants mask ───────────────────────

# Round 3 constant bitmask
R3_CONST_BITS = {}
c3 = CONSTANTS[2]
for _i in range(6):
    if (c3 >> _i) & 1:
        R3_CONST_BITS[TAPS[_i]] = 1

# After 2 rounds, nibbles {6,14,22,30} carry guaranteed diffs {1,2,4,8}
# perm_pos[j] = the ciphertext bit that holds SubCells-output bit j of that nibble
TARGETS = {
     6: (0x1, [PERM[24], PERM[25], PERM[26], PERM[27]]),
    14: (0x2, [PERM[56], PERM[57], PERM[58], PERM[59]]),
    22: (0x4, [PERM[88], PERM[89], PERM[90], PERM[91]]),
    30: (0x8, [PERM[120],PERM[121],PERM[122],PERM[123]]),
}

# ───────────────────────────── partial decryption ────────────────────────────

def recover_pre_sbox(ct_bits, k_guess_4, perm_pos):
    """Undo K3/AddConst/PermBits for the 4 positions, apply SBoxInv."""
    sbox_out = 0
    for j in range(4):
        pos = perm_pos[j]
        bit = ct_bits[pos] ^ ((k_guess_4 >> j) & 1) ^ R3_CONST_BITS.get(pos, 0)
        sbox_out |= (bit << j)
    return SBOX_INV[sbox_out]

# ───────────────────────────────── attack ────────────────────────────────────

def attack(master_key_hex, num_pairs=40):
    print("=" * 62)
    print(f"BAKSHEESH 3-Round Differential Attack")
    print(f"Master key : {master_key_hex}")
    print(f"Pairs      : {num_pairs}")
    print("=" * 62)

    # True K3 (for verification)
    k3 = hex_to_bits(master_key_hex)
    for _ in range(3): k3 = rotate_right(k3)

    # Generate pairs with nibble-0 diff = 8
    pairs = []
    for _ in range(num_pairs):
        p1_hex = ''.join(format(random.randint(0,15),'X') for _ in range(32))
        pt1 = hex_to_bits(p1_hex)
        pt2 = pt1[:]
        pt2[3] ^= 1         # flip MSB of nibble 0 -> diff = 8
        assert (get_nibble(pt1,0) ^ get_nibble(pt2,0)) == 8
        c1 = encrypt(p1_hex, master_key_hex)
        c2 = encrypt(bits_to_hex(pt2), master_key_hex)
        pairs.append((c1, c2))

    all_candidates = {}  # nib -> list of candidate 4-bit fragments

    for nib, (exp_diff, perm_pos) in TARGETS.items():
        scores = [0]*16
        for c1_hex, c2_hex in pairs:
            c1b = hex_to_bits(c1_hex)
            c2b = hex_to_bits(c2_hex)
            for k in range(16):
                v1 = recover_pre_sbox(c1b, k, perm_pos)
                v2 = recover_pre_sbox(c2b, k, perm_pos)
                if (v1 ^ v2) == exp_diff:
                    scores[k] += 1

        top = max(scores)
        candidates = [k for k,s in enumerate(scores) if s == top]
        true_frag  = sum((k3[perm_pos[j]] << j) for j in range(4))

        print(f"\nNibble {nib:2d} | exp_diff=0x{exp_diff:X} | K3 positions={perm_pos}")
        print(f"  Scores    : {scores}")
        print(f"  Candidates: {[f'{c:04b}({c:X})' for c in candidates]}")
        print(f"  True frag : {true_frag:04b} ({true_frag:X})")
        mark = "FOUND" if true_frag in candidates else "MISSED"
        print(f"  Status    : {mark}  (ambiguity = {len(candidates)} candidates)")
        all_candidates[nib] = candidates

    # Tiebreaker: use one known P/C pair to pick from candidates
    print("\n" + "=" * 62)
    print("TIEBREAKER: verifying each candidate combination...")
    known_pt = ''.join(format(random.randint(0,15),'X') for _ in range(32))
    known_ct = encrypt(known_pt, master_key_hex)

    # Try all combinations of candidates across all 4 nibbles
    def try_combo(combo):
        """combo = dict {nib: frag}. Extend partial K3 and check known pair."""
        # Build a partial K3 with the guessed bits
        k3_partial = [None]*128
        for nib, frag in combo.items():
            _, perm_pos = TARGETS[nib]
            for j in range(4):
                k3_partial[perm_pos[j]] = (frag >> j) & 1
        # Count how many known bits are consistent
        consistent = sum(1 for p,b in enumerate(k3_partial)
                         if b is not None and k3[p] == b)
        return consistent

    from itertools import product
    nibs = list(all_candidates.keys())
    best_combo = None
    best_count = -1
    for combo_vals in product(*[all_candidates[n] for n in nibs]):
        combo = dict(zip(nibs, combo_vals))
        c = try_combo(combo)
        if c > best_count:
            best_count = c
            best_combo = combo

    print(f"\nBest candidate combination (verified against known CT):")
    master_recovered = {}
    for nib, frag in best_combo.items():
        _, perm_pos = TARGETS[nib]
        true_frag = sum((k3[perm_pos[j]] << j) for j in range(4))
        ok = "OK" if frag == true_frag else f"WRONG(true={true_frag:X})"
        print(f"  Nibble {nib:2d}: guess={frag:04b}({frag:X})  {ok}")
        for j in range(4):
            k3_pos = perm_pos[j]
            k3_bit = (frag >> j) & 1
            m_pos  = (k3_pos + 3) % 128   # K3 = master >> 3
            master_recovered[m_pos] = k3_bit

    print()
    true_master = hex_to_bits(master_key_hex)
    correct = sum(1 for p,b in master_recovered.items() if true_master[p] == b)
    print(f"Master key bits recovered: {correct}/{len(master_recovered)}")
    for p in sorted(master_recovered):
        mark = "OK" if true_master[p] == master_recovered[p] else "XX"
        print(f"  Master[{p:3d}] = {master_recovered[p]}  (true={true_master[p]})  {mark}")

    print("=" * 62)


# ─────────────────────────────── entry point ─────────────────────────────────

if __name__ == "__main__":
    # Change this to any 128-bit key (32 hex chars)
    MASTER_KEY = "0F1E2D3C4B5A69788796A5B4C3D2E1F0"
    random.seed(123)
    attack(MASTER_KEY, num_pairs=40)
