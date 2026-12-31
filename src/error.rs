use std::fmt;

use crate::recovery::{RecoveryClassification, StopReason};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    // CLI errors (exit 2)
    ECliUsage,
    ECliInvalidArg,
    ECliDuplicateStdin,

    // I/O and resource cap errors (exit 2)
    EIoInvalidPath,
    EIoRead,
    EIoWrite,
    EIoUnsafeOutputPath,
    EIoUnsafeInputPath,
    EIoSegmentTooLarge,
    EIoTooManyRecords,
    EIoTooManyFields,

    // Segmented WAL operational & manifest errors (exit 2, 10, 11)
    ESegLocked,
    ESegInvalidName,
    ESegTooManySegments,
    ESegLsnNotFound,
    ESegFinalCorruptTail,
    ESegFinalCorruptInterior,
    ESegGap,
    ESegOverlap,
    ESegNonFinalFault,
    ESegLsnOverflow,
    ESegManifestCorrupt,
    ESegManifestMismatch,
    ESegChangedSinceOpen,

    // Schema validation errors (exit 3)
    ESchemaTooLarge,
    ESchemaInvalidUtf8,
    ESchemaNulByte,
    ESchemaTooManyLines,
    ESchemaSyntax,
    ESchemaReservedIdent,
    ESchemaDuplicateHeader,
    ESchemaMissingName,
    ESchemaMissingVersion,
    ESchemaInvalidVersion,
    ESchemaInvalidBlockSize,
    ESchemaInvalidMaxRecord,
    ESchemaInvalidMaxSegment,
    ESchemaNoRecords,
    ESchemaTooManyRecords,
    ESchemaDuplicateRecordName,
    ESchemaInvalidTag,
    ESchemaDuplicateTag,
    ESchemaTooManyFields,
    ESchemaDuplicateFieldName,
    ESchemaInvalidFieldBound,
    ESchemaRecordExceedsMax,
    ESchemaRecordExceedsSegment,

    // Torn-tail stop codes (exit 4)
    TornPartialTrailerEof,
    TornHeaderEof,
    TornZeroTailEof,
    TornPayloadEof,
    TornTailCrcMismatch,
    TornFragmentChainEof,

    // Encode input errors (exit 5)
    EInputLineTooLarge,
    EInputJsonSyntax,
    EInputSchemaMismatch,
    EInputSegmentFull,

    // Framing corruption errors (exit 10 / 11)
    EFrameNonzeroTrailer,
    EFrameZeroType,
    EFrameUnknownType,
    EFrameLengthExceedsBlock,
    EFrameCrcMismatch,
    EFrameBadSequence,
    EFrameRecordTooLarge,

    // Logical canonical codec errors (exit 5 in encode, 10 / 11 in recover)
    ECodecTruncated,
    ECodecVersionMismatch,
    ECodecUnknownTag,
    ECodecReservedFlags,
    ECodecInvalidBool,
    ECodecFieldTooLarge,
    ECodecInvalidUtf8,
    ECodecTrailingBytes,
    ECodecRecordTooLarge,
}

impl ErrorCode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ECliUsage => "E_CLI_USAGE",
            Self::ECliInvalidArg => "E_CLI_INVALID_ARG",
            Self::ECliDuplicateStdin => "E_CLI_DUPLICATE_STDIN",
            Self::EIoInvalidPath => "E_IO_INVALID_PATH",
            Self::EIoRead => "E_IO_READ",
            Self::EIoWrite => "E_IO_WRITE",
            Self::EIoUnsafeOutputPath => "E_IO_UNSAFE_OUTPUT_PATH",
            Self::EIoUnsafeInputPath => "E_IO_UNSAFE_INPUT_PATH",
            Self::EIoSegmentTooLarge => "E_IO_SEGMENT_TOO_LARGE",
            Self::EIoTooManyRecords => "E_IO_TOO_MANY_RECORDS",
            Self::EIoTooManyFields => "E_IO_TOO_MANY_FIELDS",
            Self::ESegLocked => "E_SEG_LOCKED",
            Self::ESegInvalidName => "E_SEG_INVALID_NAME",
            Self::ESegTooManySegments => "E_SEG_TOO_MANY_SEGMENTS",
            Self::ESegLsnNotFound => "E_SEG_LSN_NOT_FOUND",
            Self::ESegFinalCorruptTail => "E_SEG_FINAL_CORRUPT_TAIL",
            Self::ESegFinalCorruptInterior => "E_SEG_FINAL_CORRUPT_INTERIOR",
            Self::ESegGap => "E_SEG_GAP",
            Self::ESegOverlap => "E_SEG_OVERLAP",
            Self::ESegNonFinalFault => "E_SEG_NON_FINAL_FAULT",
            Self::ESegLsnOverflow => "E_SEG_LSN_OVERFLOW",
            Self::ESegManifestCorrupt => "E_SEG_MANIFEST_CORRUPT",
            Self::ESegManifestMismatch => "E_SEG_MANIFEST_MISMATCH",
            Self::ESegChangedSinceOpen => "E_SEG_CHANGED_SINCE_OPEN",
            Self::ESchemaTooLarge => "E_SCHEMA_TOO_LARGE",
            Self::ESchemaInvalidUtf8 => "E_SCHEMA_INVALID_UTF8",
            Self::ESchemaNulByte => "E_SCHEMA_NUL_BYTE",
            Self::ESchemaTooManyLines => "E_SCHEMA_TOO_MANY_LINES",
            Self::ESchemaSyntax => "E_SCHEMA_SYNTAX",
            Self::ESchemaReservedIdent => "E_SCHEMA_RESERVED_IDENT",
            Self::ESchemaDuplicateHeader => "E_SCHEMA_DUPLICATE_HEADER",
            Self::ESchemaMissingName => "E_SCHEMA_MISSING_NAME",
            Self::ESchemaMissingVersion => "E_SCHEMA_MISSING_VERSION",
            Self::ESchemaInvalidVersion => "E_SCHEMA_INVALID_VERSION",
            Self::ESchemaInvalidBlockSize => "E_SCHEMA_INVALID_BLOCK_SIZE",
            Self::ESchemaInvalidMaxRecord => "E_SCHEMA_INVALID_MAX_RECORD",
            Self::ESchemaInvalidMaxSegment => "E_SCHEMA_INVALID_MAX_SEGMENT",
            Self::ESchemaNoRecords => "E_SCHEMA_NO_RECORDS",
            Self::ESchemaTooManyRecords => "E_SCHEMA_TOO_MANY_RECORDS",
            Self::ESchemaDuplicateRecordName => "E_SCHEMA_DUPLICATE_RECORD_NAME",
            Self::ESchemaInvalidTag => "E_SCHEMA_INVALID_TAG",
            Self::ESchemaDuplicateTag => "E_SCHEMA_DUPLICATE_TAG",
            Self::ESchemaTooManyFields => "E_SCHEMA_TOO_MANY_FIELDS",
            Self::ESchemaDuplicateFieldName => "E_SCHEMA_DUPLICATE_FIELD_NAME",
            Self::ESchemaInvalidFieldBound => "E_SCHEMA_INVALID_FIELD_BOUND",
            Self::ESchemaRecordExceedsMax => "E_SCHEMA_RECORD_EXCEEDS_MAX",
            Self::ESchemaRecordExceedsSegment => "E_SCHEMA_RECORD_EXCEEDS_SEGMENT",
            Self::TornPartialTrailerEof => "TORN_PARTIAL_TRAILER_EOF",
            Self::TornHeaderEof => "TORN_HEADER_EOF",
            Self::TornZeroTailEof => "TORN_ZERO_TAIL_EOF",
            Self::TornPayloadEof => "TORN_PAYLOAD_EOF",
            Self::TornTailCrcMismatch => "TORN_TAIL_CRC_MISMATCH",
            Self::TornFragmentChainEof => "TORN_FRAGMENT_CHAIN_EOF",
            Self::EInputLineTooLarge => "E_INPUT_LINE_TOO_LARGE",
            Self::EInputJsonSyntax => "E_INPUT_JSON_SYNTAX",
            Self::EInputSchemaMismatch => "E_INPUT_SCHEMA_MISMATCH",
            Self::EInputSegmentFull => "E_INPUT_SEGMENT_FULL",
            Self::EFrameNonzeroTrailer => "E_FRAME_NONZERO_TRAILER",
            Self::EFrameZeroType => "E_FRAME_ZERO_TYPE",
            Self::EFrameUnknownType => "E_FRAME_UNKNOWN_TYPE",
            Self::EFrameLengthExceedsBlock => "E_FRAME_LENGTH_EXCEEDS_BLOCK",
            Self::EFrameCrcMismatch => "E_FRAME_CRC_MISMATCH",
            Self::EFrameBadSequence => "E_FRAME_BAD_SEQUENCE",
            Self::EFrameRecordTooLarge => "E_FRAME_RECORD_TOO_LARGE",
            Self::ECodecTruncated => "E_CODEC_TRUNCATED",
            Self::ECodecVersionMismatch => "E_CODEC_VERSION_MISMATCH",
            Self::ECodecUnknownTag => "E_CODEC_UNKNOWN_TAG",
            Self::ECodecReservedFlags => "E_CODEC_RESERVED_FLAGS",
            Self::ECodecInvalidBool => "E_CODEC_INVALID_BOOL",
            Self::ECodecFieldTooLarge => "E_CODEC_FIELD_TOO_LARGE",
            Self::ECodecInvalidUtf8 => "E_CODEC_INVALID_UTF8",
            Self::ECodecTrailingBytes => "E_CODEC_TRAILING_BYTES",
            Self::ECodecRecordTooLarge => "E_CODEC_RECORD_TOO_LARGE",
        }
    }

    pub const fn exit_code(self) -> u8 {
        match self {
            Self::ECliUsage
            | Self::ECliInvalidArg
            | Self::ECliDuplicateStdin
            | Self::EIoInvalidPath
            | Self::EIoRead
            | Self::EIoWrite
            | Self::EIoUnsafeOutputPath
            | Self::EIoUnsafeInputPath
            | Self::EIoSegmentTooLarge
            | Self::EIoTooManyRecords
            | Self::EIoTooManyFields
            | Self::ESegLocked
            | Self::ESegInvalidName
            | Self::ESegTooManySegments
            | Self::ESegLsnNotFound => 2,
            Self::ESchemaTooLarge
            | Self::ESchemaInvalidUtf8
            | Self::ESchemaNulByte
            | Self::ESchemaTooManyLines
            | Self::ESchemaSyntax
            | Self::ESchemaReservedIdent
            | Self::ESchemaDuplicateHeader
            | Self::ESchemaMissingName
            | Self::ESchemaMissingVersion
            | Self::ESchemaInvalidVersion
            | Self::ESchemaInvalidBlockSize
            | Self::ESchemaInvalidMaxRecord
            | Self::ESchemaInvalidMaxSegment
            | Self::ESchemaNoRecords
            | Self::ESchemaTooManyRecords
            | Self::ESchemaDuplicateRecordName
            | Self::ESchemaInvalidTag
            | Self::ESchemaDuplicateTag
            | Self::ESchemaTooManyFields
            | Self::ESchemaDuplicateFieldName
            | Self::ESchemaInvalidFieldBound
            | Self::ESchemaRecordExceedsMax
            | Self::ESchemaRecordExceedsSegment => 3,
            Self::TornPartialTrailerEof
            | Self::TornHeaderEof
            | Self::TornZeroTailEof
            | Self::TornPayloadEof
            | Self::TornTailCrcMismatch
            | Self::TornFragmentChainEof => 4,
            Self::EInputLineTooLarge
            | Self::EInputJsonSyntax
            | Self::EInputSchemaMismatch
            | Self::EInputSegmentFull
            | Self::ECodecTruncated
            | Self::ECodecVersionMismatch
            | Self::ECodecUnknownTag
            | Self::ECodecReservedFlags
            | Self::ECodecInvalidBool
            | Self::ECodecFieldTooLarge
            | Self::ECodecInvalidUtf8
            | Self::ECodecTrailingBytes
            | Self::ECodecRecordTooLarge => 5,
            Self::EFrameNonzeroTrailer
            | Self::EFrameZeroType
            | Self::EFrameUnknownType
            | Self::EFrameLengthExceedsBlock
            | Self::EFrameCrcMismatch
            | Self::EFrameBadSequence
            | Self::EFrameRecordTooLarge
            | Self::ESegFinalCorruptTail => 10,
            Self::ESegFinalCorruptInterior
            | Self::ESegGap
            | Self::ESegOverlap
            | Self::ESegNonFinalFault
            | Self::ESegLsnOverflow
            | Self::ESegManifestCorrupt
            | Self::ESegManifestMismatch
            | Self::ESegChangedSinceOpen => 11,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalError {
    pub code: ErrorCode,
    pub detail: String,
    pub classification: Option<RecoveryClassification>,
    pub stop_reason: Option<Box<StopReason>>,
    pub records_recovered: Option<usize>,
    pub clean_prefix_bytes: Option<usize>,
}

impl WalError {
    pub fn new(code: ErrorCode, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
            classification: None,
            stop_reason: None,
            records_recovered: None,
            clean_prefix_bytes: None,
        }
    }

    pub fn corruption(
        classification: RecoveryClassification,
        stop_reason: StopReason,
        records_recovered: usize,
        clean_prefix_bytes: usize,
    ) -> Self {
        Self {
            code: stop_reason.code,
            detail: stop_reason.detail.clone(),
            classification: Some(classification),
            stop_reason: Some(Box::new(stop_reason)),
            records_recovered: Some(records_recovered),
            clean_prefix_bytes: Some(clean_prefix_bytes),
        }
    }

    pub fn limit_exceeded(
        code: ErrorCode,
        offset: usize,
        block_size: usize,
        records_recovered: usize,
        clean_prefix_bytes: usize,
        detail: impl Into<String>,
    ) -> Self {
        let detail = detail.into();
        let stop_reason = StopReason {
            code,
            offset,
            block: offset / block_size,
            block_offset: offset % block_size,
            detail: detail.clone(),
            stored_masked_crc: None,
            expected_masked_crc: None,
            expected_raw_crc: None,
        };
        Self {
            code,
            detail,
            classification: None,
            stop_reason: Some(Box::new(stop_reason)),
            records_recovered: Some(records_recovered),
            clean_prefix_bytes: Some(clean_prefix_bytes),
        }
    }
}

impl fmt::Display for WalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] {}", self.code, self.detail)
    }
}

impl std::error::Error for WalError {}
