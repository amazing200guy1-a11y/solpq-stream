use anchor_lang::solana_program::hash::hashv;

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
