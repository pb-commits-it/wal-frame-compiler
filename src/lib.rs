#![forbid(unsafe_code)]

pub mod codec;
pub mod codegen;
pub mod crc32c;
pub mod diagnostics;
pub mod error;
pub mod fault_inject;
pub mod framing;
pub mod json_io;
#[cfg(feature = "mutants")]
pub mod mutant;
pub mod recovery;
pub mod schema;
pub mod segment_set;
pub mod streaming;
