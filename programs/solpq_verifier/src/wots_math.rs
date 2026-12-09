pub struct HashBytes(pub [u8; 32]);

impl HashBytes {
    pub fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

/// Pure-Rust FIPS-180-4 SHA-256 over slice arrays (matches sol_sha256 & Python hashlib.sha256 bit-for-bit,
/// zero unstable `solana_program::hash` crate dependencies across Anchor 0.28..0.32+).
pub fn hashv(vals: &[&[u8]]) -> HashBytes {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let mut block = [0u8; 64];
    let mut block_len: usize = 0;
    let mut total_len: u64 = 0;

    let compress = |st: &mut [u32; 8], blk: &[u8; 64]| {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([blk[4 * i], blk[4 * i + 1], blk[4 * i + 2], blk[4 * i + 3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *st;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            h = g; g = f; f = e; e = d.wrapping_add(temp1);
            d = c; c = b; b = a; a = temp1.wrapping_add(temp2);
        }
        st[0] = st[0].wrapping_add(a); st[1] = st[1].wrapping_add(b);
        st[2] = st[2].wrapping_add(c); st[3] = st[3].wrapping_add(d);
        st[4] = st[4].wrapping_add(e); st[5] = st[5].wrapping_add(f);
        st[6] = st[6].wrapping_add(g); st[7] = st[7].wrapping_add(h);
    };

    for slice in vals {
        for &byte in *slice {
            block[block_len] = byte;
            block_len += 1;
            total_len += 1;
            if block_len == 64 {
                compress(&mut state, &block);
                block_len = 0;
            }
        }
    }

    block[block_len] = 0x80;
    block_len += 1;
    if block_len > 56 {
        while block_len < 64 {
            block[block_len] = 0;
            block_len += 1;
        }
        compress(&mut state, &block);
        block_len = 0;
    }
    while block_len < 56 {
        block[block_len] = 0;
        block_len += 1;
    }
    let bit_len = (total_len * 8).to_be_bytes();
    block[56..64].copy_from_slice(&bit_len);
    compress(&mut state, &block);

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&state[i].to_be_bytes());
    }
    HashBytes(out)
}

/// Compute WOTS+ parameter counts (L1, L2) for w in {4, 16, 256}.
pub fn wots_lengths(w: u16) -> Option<(u16, u16)> {
    match w {
        4 => Some((128, 5)),
        16 => Some((64, 3)),
        256 => Some((32, 2)),
        _ => None,
    }
}

/// Extract the base-w digit for chain index `idx` from message digest + WOTS+ checksum.
pub fn base_w_digit(message_hash: &[u8; 32], w: u16, idx: u16) -> Option<u16> {
    let (l1, l2) = wots_lengths(w)?;
    let log_w: u16 = match w {
        4 => 2,
        16 => 4,
        256 => 8,
        _ => return None,
    };

    if idx < l1 {
        let digits_per_byte = 8 / log_w;
        let byte_idx = (idx / digits_per_byte) as usize;
        let sub_idx = idx % digits_per_byte;
        let shift = 8 - log_w * (sub_idx + 1);
        let mask = w - 1;
        return Some(((message_hash[byte_idx] as u16) >> shift) & mask);
    }

    let csum_idx = idx - l1;
    if csum_idx >= l2 {
        return None;
    }

    // Standard WOTS+ checksum: csum = sum_{i=0}^{l1-1} (w - 1 - d_i)
    let mut csum: u32 = 0;
    for i in 0..l1 {
        let digits_per_byte = 8 / log_w;
        let b_idx = (i / digits_per_byte) as usize;
        let sub = i % digits_per_byte;
        let sh = 8 - log_w * (sub + 1);
        let d = ((message_hash[b_idx] as u16) >> sh) & (w - 1);
        csum += (w - 1 - d) as u32;
    }

    // Big-endian base-w digits across l2 positions
    let rem_pos = (l2 - 1 - csum_idx) as u32;
    let shift_bits = rem_pos * (log_w as u32);
    Some(((csum >> shift_bits) as u16) & (w - 1))
}

/// Domain-separated SHA-256 chain step matching Python/C++ reference bit-for-bit:
/// F(pub_seed, chain_idx, step_idx, node) = SHA256(pub_seed || chain_idx_be2 || step_idx_be2 || node)
pub fn wots_chain_step(
    pub_seed: &[u8; 32],
    chain_idx: u16,
    step_idx: u16,
    node: &[u8; 32],
) -> [u8; 32] {
    let c_be = chain_idx.to_be_bytes();
    let s_be = step_idx.to_be_bytes();
    hashv(&[pub_seed, &c_be, &s_be, node]).to_bytes()
}

/// Advance a WOTS+ signature element from its signed digit `d` up to `(w - 1)` to recover its pk chain end.
pub fn recover_wots_chain_end(
    pub_seed: &[u8; 32],
    w: u16,
    chain_idx: u16,
    digit: u16,
    sig_node: &[u8; 32],
) -> [u8; 32] {
    let mut cur = *sig_node;
    let mut step = digit;
    while step < (w - 1) {
        cur = wots_chain_step(pub_seed, chain_idx, step, &cur);
        step += 1;
    }
    cur
}

/// Fold a slice of recovered 32-byte pk chain endpoints into a rolling hash accumulator.
pub fn fold_pk_accumulator(prev_acc: &[u8; 32], pk_end: &[u8; 32], chain_idx: u16) -> [u8; 32] {
    let idx_be = chain_idx.to_be_bytes();
    hashv(&[prev_acc, &idx_be, pk_end]).to_bytes()
}

/// Binary Merkle root verification from recovered leaf digest + sibling path.
pub fn compute_merkle_root(
    leaf_digest: &[u8; 32],
    leaf_index: u32,
    siblings: &[[u8; 32]],
) -> [u8; 32] {
    let mut cur = *leaf_digest;
    let mut idx = leaf_index;
    for sib in siblings {
        if idx & 1 == 0 {
            cur = hashv(&[b"MERKLE_NODE", &cur, sib]).to_bytes();
        } else {
            cur = hashv(&[b"MERKLE_NODE", sib, &cur]).to_bytes();
        }
        idx >>= 1;
    }
    cur
}
