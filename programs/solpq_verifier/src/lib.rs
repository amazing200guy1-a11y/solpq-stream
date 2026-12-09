use anchor_lang::prelude::*;
use anchor_lang::solana_program::hash::hashv;
use anchor_lang::system_program;

pub mod wots_math;
use wots_math::{
    base_w_digit, compute_merkle_root, fold_pk_accumulator, recover_wots_chain_end, wots_lengths,
};

declare_id!("SPQStrm111111111111111111111111111111111111");

#[program]
pub mod solpq_verifier {
    use super::*;

    /// Pre-register a post-quantum Merkle recovery root (aligned with Solana's PQ recovery roadmap)
    /// and fund the protected Vault PDA.
    pub fn initialize_pq_vault(
        ctx: Context<InitializePqVault>,
        vault_id: u64,
        merkle_root: [u8; 32],
        pub_seed: [u8; 32],
        tree_height: u8,
        winternitz_w: u16,
        deposit_lamports: u64,
        classical_daily_cap_lamports: u64,
    ) -> Result<()> {
        require!(
            wots_lengths(winternitz_w).is_some(),
            SolPqError::InvalidWinternitzBase
        );
        require!(
            (2..=16).contains(&tree_height),
            SolPqError::InvalidTreeHeight
        );

        let clock = Clock::get()?;
        let vault_acct = &mut ctx.accounts.pq_vault;
        vault_acct.owner = ctx.accounts.owner.key();
        vault_acct.vault_id = vault_id;
        vault_acct.merkle_root = merkle_root;
        vault_acct.pub_seed = pub_seed;
        vault_acct.tree_height = tree_height;
        vault_acct.winternitz_w = winternitz_w;
        vault_acct.classical_daily_cap_lamports = classical_daily_cap_lamports;
        vault_acct.classical_spent_today = 0;
        vault_acct.classical_window_start_ts = clock.unix_timestamp;
        vault_acct.frozen_by_pq = false;
        vault_acct.used_leaf_bitmap = [0u8; 128]; // Tracks 1,024 WOTS+ one-time leaves anti-replay
        vault_acct.bump = ctx.bumps.pq_vault;
        vault_acct.vault_sol_bump = ctx.bumps.vault_sol;

        if deposit_lamports > 0 {
            let cpi_ctx = CpiContext::new(
                ctx.accounts.system_program.to_account_info(),
                system_program::Transfer {
                    from: ctx.accounts.owner.to_account_info(),
                    to: ctx.accounts.vault_sol.to_account_info(),
                },
            );
            system_program::transfer(cpi_ctx, deposit_lamports)?;
        }

        Ok(())
    }

    /// Open a Verification Buffer PDA with anti-hijack on-chain recovery digest binding:
    /// message_hash = SHA256("SOLPQ_RECOVER" || pq_vault || leaf_index || recipient || payout_lamports)
    pub fn begin_pq_stream(
        ctx: Context<BeginPqStream>,
        session_id: u64,
        leaf_index: u32,
        recipient: Pubkey,
        payout_lamports: u64,
    ) -> Result<()> {
        let pq_vault = &ctx.accounts.pq_vault;
        let max_leaves = 1u32 << pq_vault.tree_height;
        require!(leaf_index < max_leaves, SolPqError::LeafOutOfBounds);

        // Enforce one-time WOTS+ key anti-replay
        let byte_idx = (leaf_index / 8) as usize;
        let bit_idx = (leaf_index % 8) as u8;
        if byte_idx < pq_vault.used_leaf_bitmap.len() {
            require!(
                (pq_vault.used_leaf_bitmap[byte_idx] & (1 << bit_idx)) == 0,
                SolPqError::WotsLeafAlreadySpent
            );
        }

        let vault_key = pq_vault.key();
        let bound_digest = hashv(&[
            b"SOLPQ_RECOVER",
            vault_key.as_ref(),
            &leaf_index.to_le_bytes(),
            recipient.as_ref(),
            &payout_lamports.to_le_bytes(),
        ])
        .to_bytes();

        let buf = &mut ctx.accounts.stream_buffer;
        buf.pq_vault = vault_key;
        buf.relayer = ctx.accounts.relayer.key();
        buf.session_id = session_id;
        buf.message_hash = bound_digest;
        buf.leaf_index = leaf_index;
        buf.recipient = recipient;
        buf.payout_lamports = payout_lamports;
        buf.next_chain_idx = 0;
        buf.rolling_pk_acc = hashv(&[b"WOTS_ACC_INIT", &pq_vault.pub_seed]).to_bytes();
        buf.finalized = false;
        buf.bump = ctx.bumps.stream_buffer;

        Ok(())
    }

    /// Incrementally verify a chunk of WOTS+ chains (<= 900B packet, <= 180k CU)
    /// and advance the rolling public-key commitment inside the StreamBuffer PDA.
    pub fn verify_wots_chunk(
        ctx: Context<VerifyWotsChunk>,
        start_chain: u16,
        chain_sigs: Vec<[u8; 32]>,
    ) -> Result<()> {
        let pq_vault = &ctx.accounts.pq_vault;
        let buf = &mut ctx.accounts.stream_buffer;
        require!(!buf.finalized, SolPqError::SessionAlreadyFinalized);
        require!(!chain_sigs.is_empty(), SolPqError::EmptyChunk);
        require!(
            start_chain == buf.next_chain_idx,
            SolPqError::OutOfOrderChunk
        );

        let (l1, l2) = wots_lengths(pq_vault.winternitz_w).ok_or(SolPqError::InvalidWinternitzBase)?;
        let total_chains = l1 + l2;
        let end_chain = start_chain
            .checked_add(chain_sigs.len() as u16)
            .ok_or(SolPqError::ArithmeticOverflow)?;
        require!(end_chain <= total_chains, SolPqError::ChainIndexOverflow);

        let mut acc = buf.rolling_pk_acc;
        for (offset, sig_node) in chain_sigs.iter().enumerate() {
            let chain_idx = start_chain + offset as u16;
            let digit = base_w_digit(&buf.message_hash, pq_vault.winternitz_w, chain_idx)
                .ok_or(SolPqError::InvalidDigit)?;
            let pk_end = recover_wots_chain_end(
                &pq_vault.pub_seed,
                pq_vault.winternitz_w,
                chain_idx,
                digit,
                sig_node,
            );
            acc = fold_pk_accumulator(&acc, &pk_end, chain_idx);
        }

        buf.rolling_pk_acc = acc;
        buf.next_chain_idx = end_chain;
        Ok(())
    }

    /// Verify Binary Merkle inclusion proof once all WOTS+ chains are streamed,
    /// burn the one-time leaf bitmask, and release the guarded SOL recovery payout.
    pub fn finalize_and_unlock(
        ctx: Context<FinalizeAndUnlock>,
        merkle_siblings: Vec<[u8; 32]>,
    ) -> Result<()> {
        let pq_vault = &mut ctx.accounts.pq_vault;
        let buf = &mut ctx.accounts.stream_buffer;

        require!(!buf.finalized, SolPqError::SessionAlreadyFinalized);
        let (l1, l2) = wots_lengths(pq_vault.winternitz_w).ok_or(SolPqError::InvalidWinternitzBase)?;
        require!(
            buf.next_chain_idx == l1 + l2,
            SolPqError::IncompleteWotsStream
        );
        require!(
            merkle_siblings.len() == pq_vault.tree_height as usize,
            SolPqError::InvalidMerkleProofLength
        );

        // Bind leaf digest to pub_seed + rolling WOTS+ accumulator
        let leaf_digest = hashv(&[b"WOTS_LEAF", &pq_vault.pub_seed, &buf.rolling_pk_acc]).to_bytes();
        let computed_root = compute_merkle_root(&leaf_digest, buf.leaf_index, &merkle_siblings);
        require!(
            computed_root == pq_vault.merkle_root,
            SolPqError::MerkleRootMismatch
        );

        // Burn leaf anti-replay bitmask
        let byte_idx = (buf.leaf_index / 8) as usize;
        let bit_idx = (buf.leaf_index % 8) as u8;
        if byte_idx < pq_vault.used_leaf_bitmap.len() {
            require!(
                (pq_vault.used_leaf_bitmap[byte_idx] & (1 << bit_idx)) == 0,
                SolPqError::WotsLeafAlreadySpent
            );
            pq_vault.used_leaf_bitmap[byte_idx] |= 1 << bit_idx;
        }

        buf.finalized = true;

        if buf.payout_lamports > 0 {
            let vault_key = pq_vault.key();
            let signer_seeds: &[&[u8]] = &[
                b"pq_vault_sol",
                vault_key.as_ref(),
                &[pq_vault.vault_sol_bump],
            ];
            let signer_slice = &[signer_seeds];
            let cpi_ctx = CpiContext::new_with_signer(
                ctx.accounts.system_program.to_account_info(),
                system_program::Transfer {
                    from: ctx.accounts.vault_sol.to_account_info(),
                    to: ctx.accounts.recipient.to_account_info(),
                },
                signer_slice,
            );
            system_program::transfer(cpi_ctx, buf.payout_lamports)?;
        }

        Ok(())
    }

    /// CRESCO-style Hybrid Classical Guardrail: fast 1-TX Ed25519 spend inside daily cap.
    /// Any drain above the daily cap (e.g., compromised/quantum-cracked Ed25519 key) is REFUSED
    /// and requires a full 3-TX WOTS+ Post-Quantum Stream.
    pub fn classical_spend(ctx: Context<ClassicalSpend>, amount_lamports: u64) -> Result<()> {
        let vault_acct = &mut ctx.accounts.pq_vault;
        require!(
            !vault_acct.frozen_by_pq,
            SolPqError::VaultFrozenByPostQuantum
        );

        let now = Clock::get()?.unix_timestamp;
        if now - vault_acct.classical_window_start_ts >= 86_400 {
            vault_acct.classical_window_start_ts = now;
            vault_acct.classical_spent_today = 0;
        }

        let new_spent = vault_acct
            .classical_spent_today
            .checked_add(amount_lamports)
            .ok_or(SolPqError::ArithmeticOverflow)?;
        require!(
            new_spent <= vault_acct.classical_daily_cap_lamports,
            SolPqError::ClassicalCapExceededRequiresPq
        );
        vault_acct.classical_spent_today = new_spent;

        if amount_lamports > 0 {
            let vault_key = vault_acct.key();
            let signer_seeds: &[&[u8]] = &[
                b"pq_vault_sol",
                vault_key.as_ref(),
                &[vault_acct.vault_sol_bump],
            ];
            let signer_slice = &[signer_seeds];
            let cpi_ctx = CpiContext::new_with_signer(
                ctx.accounts.system_program.to_account_info(),
                system_program::Transfer {
                    from: ctx.accounts.vault_sol.to_account_info(),
                    to: ctx.accounts.recipient.to_account_info(),
                },
                signer_slice,
            );
            system_program::transfer(cpi_ctx, amount_lamports)?;
        }

        Ok(())
    }

    /// Reclaim rent from any completed or interrupted StreamBuffer PDA without touching vault funds.
    pub fn close_pq_stream(_ctx: Context<ClosePqStream>) -> Result<()> {
        Ok(())
    }
}

#[derive(Accounts)]
pub struct ClassicalSpend<'info> {
    #[account(mut, has_one = owner)]
    pub pq_vault: Account<'info, PqVault>,

    #[account(
        mut,
        seeds = [b"pq_vault_sol", pq_vault.key().as_ref()],
        bump = pq_vault.vault_sol_bump
    )]
    pub vault_sol: SystemAccount<'info>,

    pub owner: Signer<'info>,

    /// CHECK: Recipient SOL wallet for daily capped transfer.
    #[account(mut)]
    pub recipient: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(vault_id: u64)]
pub struct InitializePqVault<'info> {
    #[account(
        init,
        payer = owner,
        space = 8 + PqVault::INIT_SPACE,
        seeds = [b"pq_vault", owner.key().as_ref(), &vault_id.to_le_bytes()],
        bump
    )]
    pub pq_vault: Account<'info, PqVault>,

    #[account(
        mut,
        seeds = [b"pq_vault_sol", pq_vault.key().as_ref()],
        bump
    )]
    pub vault_sol: SystemAccount<'info>,

    #[account(mut)]
    pub owner: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
#[instruction(session_id: u64)]
pub struct BeginPqStream<'info> {
    pub pq_vault: Account<'info, PqVault>,

    #[account(
        init,
        payer = relayer,
        space = 8 + StreamBuffer::INIT_SPACE,
        seeds = [b"pq_stream", pq_vault.key().as_ref(), &session_id.to_le_bytes()],
        bump
    )]
    pub stream_buffer: Account<'info, StreamBuffer>,

    #[account(mut)]
    pub relayer: Signer<'info>,
    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct VerifyWotsChunk<'info> {
    pub pq_vault: Account<'info, PqVault>,

    #[account(
        mut,
        has_one = pq_vault,
        has_one = relayer,
    )]
    pub stream_buffer: Account<'info, StreamBuffer>,

    pub relayer: Signer<'info>,
}

#[derive(Accounts)]
pub struct FinalizeAndUnlock<'info> {
    #[account(mut)]
    pub pq_vault: Account<'info, PqVault>,

    #[account(
        mut,
        seeds = [b"pq_vault_sol", pq_vault.key().as_ref()],
        bump = pq_vault.vault_sol_bump
    )]
    pub vault_sol: SystemAccount<'info>,

    #[account(
        mut,
        has_one = pq_vault,
    )]
    pub stream_buffer: Account<'info, StreamBuffer>,

    /// CHECK: Verified against `stream_buffer.recipient` constraint.
    #[account(mut, address = stream_buffer.recipient)]
    pub recipient: UncheckedAccount<'info>,

    pub system_program: Program<'info, System>,
}

#[derive(Accounts)]
pub struct ClosePqStream<'info> {
    #[account(
        mut,
        has_one = relayer,
        close = relayer
    )]
    pub stream_buffer: Account<'info, StreamBuffer>,

    #[account(mut)]
    pub relayer: Signer<'info>,
}

#[account]
#[derive(InitSpace)]
pub struct PqVault {
    pub owner: Pubkey,
    pub vault_id: u64,
    pub merkle_root: [u8; 32],
    pub pub_seed: [u8; 32],
    pub tree_height: u8,
    pub winternitz_w: u16,
    pub classical_daily_cap_lamports: u64,
    pub classical_spent_today: u64,
    pub classical_window_start_ts: i64,
    pub frozen_by_pq: bool,
    pub used_leaf_bitmap: [u8; 128],
    pub bump: u8,
    pub vault_sol_bump: u8,
}

#[account]
#[derive(InitSpace)]
pub struct StreamBuffer {
    pub pq_vault: Pubkey,
    pub relayer: Pubkey,
    pub session_id: u64,
    pub message_hash: [u8; 32],
    pub leaf_index: u32,
    pub recipient: Pubkey,
    pub payout_lamports: u64,
    pub next_chain_idx: u16,
    pub rolling_pk_acc: [u8; 32],
    pub finalized: bool,
    pub bump: u8,
}

#[error_code]
pub enum SolPqError {
    #[msg("Winternitz base w must be 4, 16, or 256.")]
    InvalidWinternitzBase,
    #[msg("Merkle tree height must be between 2 and 16.")]
    InvalidTreeHeight,
    #[msg("Leaf index exceeds Merkle tree capacity.")]
    LeafOutOfBounds,
    #[msg("This WOTS+ one-time leaf has already been spent.")]
    WotsLeafAlreadySpent,
    #[msg("Verification stream session is already finalized.")]
    SessionAlreadyFinalized,
    #[msg("Chunk must contain at least one WOTS+ chain.")]
    EmptyChunk,
    #[msg("Chunk received out of sequence order.")]
    OutOfOrderChunk,
    #[msg("Arithmetic overflow.")]
    ArithmeticOverflow,
    #[msg("Chunk chains exceed total WOTS+ chains.")]
    ChainIndexOverflow,
    #[msg("Invalid base-w digest index.")]
    InvalidDigit,
    #[msg("Not all WOTS+ chains have been verified yet.")]
    IncompleteWotsStream,
    #[msg("Merkle proof length does not match vault tree height.")]
    InvalidMerkleProofLength,
    #[msg("Computed Merkle root does not match quantum vault public key.")]
    MerkleRootMismatch,
    #[msg("Vault is frozen by Post-Quantum authorization; use WOTS+ stream to recover.")]
    VaultFrozenByPostQuantum,
    #[msg("Amount exceeds classical daily cap. Post-Quantum WOTS+ stream required (CRESCO guardrail).")]
    ClassicalCapExceededRequiresPq,
}
