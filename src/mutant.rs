//! Fault-injection mutants used by integration discriminator tests under
//! `--features mutants`.

use std::cell::Cell;

pub const MUTANT_ENV_VAR: &str = "WAL_FRAME_COMPILER_MUTANT";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Mutant {
    IeeeCrc32Poly,
    UnmaskedCrc,
    PadAtLeftoverSeven,
    SkipCrcVerify,
    SkipAtomicRewind,
    PermissiveInteriorCorrupt,
    InvertEofBeforeBlockBounds,
    SkipTrailerZeroCheck,
    SkipLogicalDecode,
    IgnoreRecoveryMode,
    UntrustedPrealloc,
    SkipRustKeywordCheck,
    SkipDecodedFieldCap,
    SkipEncodeSegmentCapAndStream,
    SkipStreamingCorruptionError,
    SkipLsnContinuityCheck,
    SkipManifestCrcCheck,
    SkipRepairRefuseCorrupt,
}

impl Mutant {
    pub fn from_str_id(s: &str) -> Option<Self> {
        match s {
            "ieee-crc32-poly" => Some(Self::IeeeCrc32Poly),
            "unmasked-crc" => Some(Self::UnmaskedCrc),
            "pad-at-leftover-seven" => Some(Self::PadAtLeftoverSeven),
            "skip-crc-verify" => Some(Self::SkipCrcVerify),
            "skip-atomic-rewind" => Some(Self::SkipAtomicRewind),
            "permissive-interior-corrupt" => Some(Self::PermissiveInteriorCorrupt),
            "invert-eof-before-block-bounds" => Some(Self::InvertEofBeforeBlockBounds),
            "skip-trailer-zero-check" => Some(Self::SkipTrailerZeroCheck),
            "skip-logical-decode" => Some(Self::SkipLogicalDecode),
            "ignore-recovery-mode" => Some(Self::IgnoreRecoveryMode),
            "untrusted-prealloc" => Some(Self::UntrustedPrealloc),
            "skip-rust-keyword-check" => Some(Self::SkipRustKeywordCheck),
            "skip-decoded-field-cap" => Some(Self::SkipDecodedFieldCap),
            "skip-encode-segment-cap-and-stream" => Some(Self::SkipEncodeSegmentCapAndStream),
            "skip-streaming-corruption-error" => Some(Self::SkipStreamingCorruptionError),
            "skip-lsn-continuity-check" => Some(Self::SkipLsnContinuityCheck),
            "skip-manifest-crc-check" => Some(Self::SkipManifestCrcCheck),
            "skip-repair-refuse-corrupt" => Some(Self::SkipRepairRefuseCorrupt),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::IeeeCrc32Poly => "ieee-crc32-poly",
            Self::UnmaskedCrc => "unmasked-crc",
            Self::PadAtLeftoverSeven => "pad-at-leftover-seven",
            Self::SkipCrcVerify => "skip-crc-verify",
            Self::SkipAtomicRewind => "skip-atomic-rewind",
            Self::PermissiveInteriorCorrupt => "permissive-interior-corrupt",
            Self::InvertEofBeforeBlockBounds => "invert-eof-before-block-bounds",
            Self::SkipTrailerZeroCheck => "skip-trailer-zero-check",
            Self::SkipLogicalDecode => "skip-logical-decode",
            Self::IgnoreRecoveryMode => "ignore-recovery-mode",
            Self::UntrustedPrealloc => "untrusted-prealloc",
            Self::SkipRustKeywordCheck => "skip-rust-keyword-check",
            Self::SkipDecodedFieldCap => "skip-decoded-field-cap",
            Self::SkipEncodeSegmentCapAndStream => "skip-encode-segment-cap-and-stream",
            Self::SkipStreamingCorruptionError => "skip-streaming-corruption-error",
            Self::SkipLsnContinuityCheck => "skip-lsn-continuity-check",
            Self::SkipManifestCrcCheck => "skip-manifest-crc-check",
            Self::SkipRepairRefuseCorrupt => "skip-repair-refuse-corrupt",
        }
    }
}

thread_local! {
    static THREAD_MUTANT: Cell<Option<Mutant>> = const { Cell::new(None) };
}

struct MutantGuard(Option<Mutant>);

impl Drop for MutantGuard {
    fn drop(&mut self) {
        THREAD_MUTANT.with(|cell| cell.set(self.0));
    }
}

pub fn active() -> Option<Mutant> {
    if let Some(m) = THREAD_MUTANT.with(Cell::get) {
        return Some(m);
    }
    let val = std::env::var_os(MUTANT_ENV_VAR)?;
    let s = val.to_str()?;
    Mutant::from_str_id(s)
}

pub fn is_active(m: Mutant) -> bool {
    active() == Some(m)
}

pub fn with_mutant<F, R>(m: Mutant, f: F) -> R
where
    F: FnOnce() -> R,
{
    let prev = THREAD_MUTANT.with(|cell| cell.replace(Some(m)));
    let _guard = MutantGuard(prev);
    f()
}
