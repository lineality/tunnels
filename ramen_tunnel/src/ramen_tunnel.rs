//! # Ramen OTP-UDP Core Module (`ramen_tunnel.rs`)
//!
//! File: `src/ramen_tunnel.rs`
//!
//! (Regarding this module, not including the TUI module)
//! Reusable, zero-dependency (Rust standard library only), `#![forbid(unsafe_code)]`
//! core for the Ramen OTP-UDP text tunnel:
//! - Part 1: Protocol constants & compile-time layout assertions.
//! - Part 2: Single 2-byte fieldless `RamenError` enum (`RMN-<code>`).
//! - Part 3: Enforced, complement-rechecked custom types (private fields).
//! - Part 4: Zero-heap TOML line scanner (with duplicate-key detection) & config I/O
//!   using plain-English keys (`peer_N_send_pad`, `peer_N_receive_pad`).
//! - Part 5: 128-byte hierarchical OTP padset generator & asymmetric line I/O.
//! - Part 6: Pure-Rust RFC 8439 Poly1305, 118-byte OTP-UDP codec, circular
//!   12-bit timestamp filter, and commutative Pearson rolling fingerprint.
//! - Part 7: Per-peer session state machine (64-slot confirmation ring, 8-slot
//!   delay escrow, traffic-light status, two-party reset handshake).
//! - Part 8: Unit test suite (`cargo test`).
//!
//! Note: The TUI Front-End DOES use 3rd Party crates (currently)
//! And raw-terminal requires 'unsafe' c or asm interaction in some way

/*
TODO:

1. Make sure packets are checked for sized thoroughly (and dropped if wrong)

2. Look for a safe way to reduce disk use in pad structure... if posible

3. Better (if less) use of info bar

4. Other menu features
- ff/lines style help-menu

5. Test more users on more devices

6. Gradually reove 3rd party libraries where possible...
(e.g. vanilla-rust raw-terminal exists)

*/

use std::fs::{self, File, OpenOptions, ReadDir};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

// =============================================================================
// PART 1: CONSTANTS & COMPILE-TIME CONSISTENCY CHECKS
// =============================================================================

/// Exact size of every OTP pad line file (`96 B XOR + 32 B Poly1305`).
pub const RAMEN_PAD_LINE_SIZE: usize = 128;
/// Bytes from each pad line used as the one-time XOR pad.
pub const RAMEN_PAD_XOR_LEN: usize = 96;
/// Byte offset where the 32-byte one-time Poly1305 key starts inside a pad line.
pub const RAMEN_PAD_MAC_KEY_OFFSET: usize = 96;
/// Length of a one-time Poly1305 key (`16 B r || 16 B s`).
pub const RAMEN_PAD_MAC_KEY_LEN: usize = 32;

/// Exact fixed size of every Ramen OTP-UDP datagram on the wire.
pub const RAMEN_PACKET_SIZE: usize = 118;

/// Byte offset of the 4-byte big-endian OTP pad index in the 118-byte wire frame.
pub const RAMEN_HEADER_INDEX_OFFSET: usize = 0;
/// Length in bytes of the 4-byte OTP pad index field (`nest0, pad, page, line`).
pub const RAMEN_HEADER_INDEX_LEN: usize = 4;
/// Byte offset of the 2-byte packed `(sender_id << 12) | timestamp_mod_4096` header field.
pub const RAMEN_HEADER_SENDER_TIME_OFFSET: usize = 4;
/// Length in bytes of the packed sender-ID and 12-bit circular timestamp field.
pub const RAMEN_HEADER_SENDER_TIME_LEN: usize = 2;
/// Total unencrypted (but Poly1305-authenticated) wire header length in bytes.
pub const RAMEN_HEADER_LEN: usize = 6;
/// Byte offset where the 96-byte OTP-XOR-encrypted packet body starts on the wire.
pub const RAMEN_ENCRYPTED_BODY_OFFSET: usize = 6;
/// Length in bytes of the OTP-XOR-encrypted body (`confirm/action + rolling + 94 B payload`).
pub const RAMEN_ENCRYPTED_BODY_LEN: usize = 96;
/// Wire byte offset of the encrypted confirmation-index/reset-action control byte.
pub const RAMEN_CONFIRM_ACTION_OFFSET: usize = 6;
/// Wire byte offset of the encrypted 1-byte commutative Pearson rolling check-byte.
pub const RAMEN_ROLLING_CHECK_OFFSET: usize = 7;
/// Wire byte offset where the encrypted zero-padded UTF-8 payload begins.
pub const RAMEN_PAYLOAD_OFFSET: usize = 8;

/// Offset of the confirm/action control byte relative to the decrypted 96-byte body slice.
const RAMEN_BODY_CONFIRM_ACTION_INDEX: usize =
    RAMEN_CONFIRM_ACTION_OFFSET - RAMEN_ENCRYPTED_BODY_OFFSET;
/// Offset of the rolling check-byte relative to the decrypted 96-byte body slice.
const RAMEN_BODY_ROLLING_CHECK_INDEX: usize =
    RAMEN_ROLLING_CHECK_OFFSET - RAMEN_ENCRYPTED_BODY_OFFSET;
/// Offset of the 94-byte payload relative to the decrypted 96-byte body slice.
const RAMEN_BODY_PAYLOAD_INDEX: usize = RAMEN_PAYLOAD_OFFSET - RAMEN_ENCRYPTED_BODY_OFFSET;

/// Maximum UTF-8 bytes per packet (31 full 3-byte Japanese chars = 93 B + 1, or 94 ASCII).
pub const RAMEN_PAYLOAD_LEN: usize = 94;
pub const RAMEN_MAC_COVERED_LEN: usize = 102;
pub const RAMEN_TAG_OFFSET: usize = 102;
pub const RAMEN_TAG_LEN: usize = 16;

const RAMEN_SENDER_ID_BIT_SHIFT: u32 = 12;
const RAMEN_TIMESTAMP_12BIT_MASK: u16 = 0x0FFF;
pub const RAMEN_TIMESTAMP_MODULUS_SECS: u64 = 4096;
pub const RAMEN_TIMESTAMP_WINDOW_SECS: u16 = 30;
pub const RAMEN_COLLABORATOR_ID_MIN: u8 = 1;
pub const RAMEN_COLLABORATOR_ID_MAX: u8 = 15;
pub const RAMEN_MAX_PEERS: usize = 8;
pub const RAMEN_MAX_OUT_OF_ORDER_LOOKBACK: u32 = 8;
pub const RAMEN_ESCROW_CAPACITY: usize = 8;
pub const RAMEN_ESCROW_TIMEOUT_MILLIS: u64 = 2_000;
pub const RAMEN_CONFIRMATION_RING_SLOTS: usize = 64;
const RAMEN_INDEX_LOW6_MASK: u8 = 0x3F;
const RAMEN_RESET_ACTION_MASK: u8 = 0x03;
const RAMEN_MAX_SYNCHRONOUS_PRUNE_STEPS: u32 = 64;

const RAMEN_ENTROPY_SOURCE_PATH: &str = "/dev/urandom";
pub const RAMEN_DEFAULT_CONFIG_FILE_NAME: &str = "ramen.toml";
pub const RAMEN_ERROR_LOG_FILE_NAME: &str = "ramen_error.log";
pub const RAMEN_PROFILES_DIR_NAME: &str = "profiles";
pub const RAMEN_LOCAL_USERS_DIR_NAME: &str = "local_users";
pub const RAMEN_REMOTE_COLLAB_DIR_NAME: &str = "remote_collab";
pub const RAMEN_SHARE_DIR_NAME: &str = "share";
pub const RAMEN_ABSOLUTE_PATH_MAX_BYTES: usize = 256;
pub const RAMEN_LINE_FILE_PATH_MAX_BYTES: usize = RAMEN_ABSOLUTE_PATH_MAX_BYTES + 48;
const RAMEN_PROFILE_WALK_MAX_DEPTH: usize = 4;
const RAMEN_PROFILE_WALK_MAX_STEPS: usize = 2_048;
const RAMEN_SHARE_MAX_DIR_DEPTH: usize = 16;
/// Strictly a loop-iteration upper bound (not a memory allocation) for wiping
/// `<profile_dir>/share/` on boot. Sized so multi-pad profiles across up to
/// `RAMEN_MAX_PEERS` (8) collaborators never exhaust the loop guard (`RMN-172`).
const RAMEN_SHARE_CLEANUP_MAX_OPERATIONS: usize = 100_000_000;
const RAMEN_SHARE_MAX_FILE_BYTES: u64 = 16_777_216;

/// Number of 128-byte OTP lines packed into one `page_NNN` binary file (`0..=255`).
pub const RAMEN_PAD_LINES_PER_PAGE: u64 = 256;
/// Number of 128-byte OTP lines in one `page_NNN` binary file as `usize` for bounded loops.
pub const RAMEN_PAD_LINES_PER_PAGE_USIZE: usize = 256;
/// Exact byte size of a freshly generated full `page_NNN` binary file (`256 * 128 = 32,768 B = 32 KiB`).
/// Aligns cleanly to 4 KiB (8 blocks), 8 KiB, 16 KiB, and 32 KiB filesystem block sizes.
pub const RAMEN_PAD_PAGE_FILE_MAX_BYTES: u64 = 32_768;
/// Number of 128-byte lines buffered per stack I/O chunk when generating or wiping a page file (`4 KiB`).
const RAMEN_PAGE_IO_CHUNK_LINES: usize = 32;
/// Byte size of one stack I/O chunk (`32 * 128 = 4,096 B`).
const RAMEN_PAGE_IO_CHUNK_BYTES: usize = RAMEN_PAD_LINE_SIZE * RAMEN_PAGE_IO_CHUNK_LINES;
/// Number of 4 KiB I/O chunks written to construct one full 32 KiB `page_NNN` file.
const RAMEN_PAGE_IO_CHUNKS_PER_PAGE: usize = 8;
/// Number of OTP pad lines in one full pad (`256` `page_NNN` files = `65,536` lines = `8 MiB`).
pub const RAMEN_PAD_LINES_PER_PAD: u64 = 65_536;
/// Number of OTP pad lines in one full `padnest_0` (`256` pads = `16,777,216` lines = `2 GiB`).
pub const RAMEN_PAD_LINES_PER_NEST0: u64 = 16_777_216;
/// Maximum lines addressable by the 4-byte `[nest0, pad, page, line]` index (`256^4`).
pub const RAMEN_PAD_MAX_TOTAL_LINES: u64 = 4_294_967_296;
/// Typical filesystem block size (4 KiB) used to verify exact page-file block alignment.
pub const RAMEN_PAD_TYPICAL_FS_BLOCK_BYTES: u64 = 4_096;
/// Soft warning threshold in lines per peer (`1` full pad = `256` page files = `65,536` lines).
/// Above this threshold, `--setup` defaults confirmation to `"no"` and warns about disk/transfer size.
pub const RAMEN_SETUP_WARN_THRESHOLD_LINES: u64 = RAMEN_PAD_LINES_PER_PAD;
/// Practical upper bound in lines per peer for one `--setup` run (`16` full pads =
/// `4,096` page files = `1,048,576` lines = `128 MiB` per copy, or `256 MiB` while `share/` exists).
pub const RAMEN_SETUP_MAX_LINES_PER_PEER: u64 = 1_048_576;

pub const RAMEN_IDENTITY_NAME_MAX_BYTES: usize = 32;
pub const RAMEN_DISPLAY_NAME_MAX_BYTES: usize = 48;
const RAMEN_TOML_KEY_MAX_BYTES: usize = 48;
const RAMEN_TOML_READ_CHUNK_BYTES: usize = 512;
const RAMEN_TOML_MAX_BYTES_SCANNED: u64 = 1_048_576;
const RAMEN_TOML_MAX_LOOP_ITERATIONS: u64 = 1_048_592;
pub const RAMEN_ERROR_CODE_MAX_DIGITS: usize = 5;
pub const RAMEN_EXIT_STATUS_FAILURE: i32 = 1;
const RAMEN_DECIMAL_DIGITS: [u8; 10] = *b"0123456789";

pub const RAMEN_SOCKET_RECV_BUFFER_BYTES: usize = 256;
pub const RAMEN_SOCKET_SEND_MAX_ATTEMPTS: u32 = 3;
pub const RAMEN_SOCKET_SEND_BACKOFF_MILLIS: u64 = 5;

/// Default TUI color palette RGB values (overridable per profile in `ramen.toml`).
/// - `RAMEN_DEFAULT_TUI_INFO_RGB`:    info-bar foreground text (`tui_info_rgb`).
/// - `RAMEN_DEFAULT_TUI_INFO_BG_RGB`: info-bar background fill (`tui_info_bg_rgb`).
/// - `RAMEN_DEFAULT_TUI_TEXT_RGB`:    settled main vertical lane text (`tui_text_rgb`).
/// - `RAMEN_DEFAULT_TUI_INPUT_RGB`:   bottom text-input bar (`tui_input_rgb`).
pub const RAMEN_DEFAULT_TUI_INFO_RGB: (u8, u8, u8) = (28, 130, 42);
pub const RAMEN_DEFAULT_TUI_INFO_BG_RGB: (u8, u8, u8) = (24, 8, 80); // 2-2-4, and Noodles.
pub const RAMEN_DEFAULT_TUI_TEXT_RGB: (u8, u8, u8) = (45, 180, 40); // Green Background text
pub const RAMEN_DEFAULT_TUI_INPUT_RGB: (u8, u8, u8) = (195, 130, 60);

/// Compile-time bijective Pearson permutation table (`gcd(167, 256) == 1`).
/// Runs strictly at compile time (never at runtime); used only for the 1-byte
/// commutative rolling check-byte fingerprint.
#[allow(
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
const fn build_ramen_pearson_table() -> [u8; 256] {
    let mut table: [u8; 256] = [0u8; 256];
    let mut index: usize = 0;
    while index < 256 {
        let mixed: usize = (index * 167 + 13) & 0xFF;
        table[index] = mixed as u8;
        index += 1;
    }
    table
}

const RAMEN_PEARSON_TABLE: [u8; 256] = build_ramen_pearson_table();

const _: () = {
    assert!(RAMEN_PAD_XOR_LEN + RAMEN_PAD_MAC_KEY_LEN == RAMEN_PAD_LINE_SIZE);
    assert!(RAMEN_PAD_MAC_KEY_OFFSET == RAMEN_PAD_XOR_LEN);

    assert!(RAMEN_HEADER_INDEX_OFFSET == 0);
    assert!(RAMEN_HEADER_SENDER_TIME_OFFSET == RAMEN_HEADER_INDEX_LEN);
    assert!(RAMEN_HEADER_LEN == RAMEN_HEADER_INDEX_LEN + RAMEN_HEADER_SENDER_TIME_LEN);
    assert!(RAMEN_ENCRYPTED_BODY_OFFSET == RAMEN_HEADER_LEN);
    assert!(RAMEN_CONFIRM_ACTION_OFFSET == RAMEN_ENCRYPTED_BODY_OFFSET);
    assert!(RAMEN_ROLLING_CHECK_OFFSET == RAMEN_CONFIRM_ACTION_OFFSET + 1);
    assert!(RAMEN_PAYLOAD_OFFSET == RAMEN_ROLLING_CHECK_OFFSET + 1);

    assert!(RAMEN_ENCRYPTED_BODY_LEN == RAMEN_PAD_XOR_LEN);
    assert!(RAMEN_PAYLOAD_LEN + 2 == RAMEN_ENCRYPTED_BODY_LEN);
    assert!(RAMEN_MAC_COVERED_LEN == RAMEN_HEADER_LEN + RAMEN_ENCRYPTED_BODY_LEN);
    assert!(RAMEN_TAG_OFFSET == RAMEN_MAC_COVERED_LEN);
    assert!(RAMEN_PACKET_SIZE == RAMEN_TAG_OFFSET + RAMEN_TAG_LEN);
    assert!(RAMEN_SOCKET_RECV_BUFFER_BYTES > RAMEN_PACKET_SIZE);
    assert!(RAMEN_TIMESTAMP_MODULUS_SECS == 4096);
    assert!(RAMEN_CONFIRMATION_RING_SLOTS == 64);
    assert!(RAMEN_ABSOLUTE_PATH_MAX_BYTES + 48 <= RAMEN_LINE_FILE_PATH_MAX_BYTES);
    assert!(RAMEN_TOML_MAX_LOOP_ITERATIONS == RAMEN_TOML_MAX_BYTES_SCANNED + 16);
    assert!(RAMEN_DISPLAY_NAME_MAX_BYTES >= RAMEN_IDENTITY_NAME_MAX_BYTES);
    assert!(RAMEN_PAD_LINES_PER_PAGE == 256);
    assert!(RAMEN_PAD_LINES_PER_PAGE_USIZE == 256);
    assert!(RAMEN_PAD_PAGE_FILE_MAX_BYTES == RAMEN_PAD_LINES_PER_PAGE * 128);
    assert!(RAMEN_PAD_PAGE_FILE_MAX_BYTES.is_multiple_of(RAMEN_PAD_TYPICAL_FS_BLOCK_BYTES));
    assert!(RAMEN_PAGE_IO_CHUNK_BYTES == 4_096);
    assert!(RAMEN_PAGE_IO_CHUNK_BYTES * RAMEN_PAGE_IO_CHUNKS_PER_PAGE == 32_768);
    assert!(RAMEN_PAD_LINES_PER_PAD == RAMEN_PAD_LINES_PER_PAGE * 256);
    assert!(RAMEN_PAD_LINES_PER_NEST0 == RAMEN_PAD_LINES_PER_PAD * 256);
    assert!(RAMEN_PAD_MAX_TOTAL_LINES == RAMEN_PAD_LINES_PER_NEST0 * 256);
    assert!(RAMEN_SETUP_WARN_THRESHOLD_LINES <= RAMEN_SETUP_MAX_LINES_PER_PEER);
    assert!(RAMEN_SETUP_MAX_LINES_PER_PEER <= RAMEN_PAD_MAX_TOTAL_LINES);
};

// =============================================================================
// PART 2: SINGLE PROJECT-WIDE ERROR ENUM (`RamenError`, `RMN-<code>`)
// =============================================================================

/// Single 2-byte fieldless error code enum for `ramen_tunnel` (`RMN-<code>`).
///
/// Append-only permanent discriminants; zero heap; `Debug`/`Display` compiled
/// only in test/debug builds; exhaustive retryability in `is_ramen_error_retryable`.
///
/// Code blocks:
/// - `1..=29`:    UDP socket & network I/O
/// - `30..=59`:   Packet framing, timestamp, Poly1305 & payload validation
/// - `60..=89`:   OS entropy & system clock
/// - `100..=129`: Config value validation
/// - `130..=159`: TOML scanner & config file I/O (143 = duplicate key)
/// - `160..=199`: OTP padset filesystem operations
/// - `200..=239`: Session state machine, escrow & reset
/// - `300..=339`: TUI / raw terminal / threads / setup prompts
/// - `400..=449`: Internal invariants (should-not-happen checks)
#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
#[repr(u16)]
pub enum RamenError {
    SocketBindFailed = 1,
    SocketCloneFailed = 2,
    SocketReadFailed = 3,
    SocketWriteFailed = 4,
    SocketSendIncomplete = 5,
    SocketSetTimeoutFailed = 6,

    PacketWrongLength = 30,
    PacketUnknownSenderId = 31,
    PacketTimestampOutsideWindow = 32,
    PacketIndexOlderThanLookback = 33,
    PacketPoly1305AuthFailed = 34,
    PacketPayloadInvalidUtf8 = 35,
    PacketPayloadNonZeroAfterPadding = 36,
    PacketPayloadTooLong = 37,
    PacketPayloadContainsNulByte = 38,
    PacketResetActionInvalid = 39,
    PacketPayloadContainsControlChar = 40,

    EntropySourceOpenFailed = 60,
    EntropySourceReadFailed = 61,
    ClockBeforeUnixEpoch = 62,

    ConfigInvalidPort = 100,
    ConfigInvalidIpChar = 101,
    ConfigIpv4OctetEmpty = 102,
    ConfigIpv4OctetLeadingZero = 103,
    ConfigIpv4OctetOutOfRange = 104,
    ConfigIpv4WrongOctetCount = 105,
    ConfigIdentityNameEmpty = 106,
    ConfigIdentityNameInvalidChar = 107,
    ConfigIdentityNameTooLong = 108,
    ConfigPathTooLong = 109,
    ConfigPathNotAbsolute = 110,
    ConfigCollaboratorIdInvalid = 111,
    ConfigPeerCountInvalid = 112,
    ConfigDuplicateCollaboratorId = 113,
    ConfigTxAndRxPadPathsIdentical = 114,
    ConfigExePathFailed = 115,
    ConfigInvalidUtf8Value = 116,
    ConfigCliArgumentInvalid = 117,
    ConfigPathInvalidComponent = 118,
    ProfileNotFound = 119,
    ProfileAlreadyExists = 120,
    ProfileDirectoryReadFailed = 121,
    ProfileSelectionInvalid = 122,
    ConfigPeerIpCannotBeUnspecified = 123,
    ConfigIpTypeInvalid = 124,
    ConfigIpv6InvalidFormat = 125,
    ConfigMixedIpFamiliesNotAllowed = 126,
    ConfigDisplayNameInvalid = 127,
    ConfigColorRgbInvalid = 128,

    TomlEmptyKey = 130,
    TomlOutputBufferZeroSized = 131,
    TomlFileOpenFailed = 132,
    TomlFileReadFailed = 133,
    TomlFieldNotFound = 134,
    TomlValueExceedsOutputBuffer = 135,
    TomlValueUnterminatedAtEof = 136,
    TomlSafetyBudgetExhausted = 137,
    TomlScannedValueCorrupt = 138,
    TomlQuotedValueContainsLineBreak = 139,
    TomlUnexpectedTextAfterValue = 140,
    TomlReadCountExceedsChunk = 141,
    TomlScannerCounterOverflow = 142,
    TomlDuplicateKeyDetected = 143,
    TomlFileWriteFailed = 144,

    PadDirectoryCreateFailed = 160,
    PadLineFileCreateFailed = 161,
    PadDirectoryReadFailed = 162,
    PadExhausted = 163,
    PadLineNotFound = 164,
    PadLineReadFailed = 165,
    PadLineWrongByteLength = 166,
    PadLineSecureDeleteFailed = 167,
    PadLinePathBuildFailed = 168,

    #[allow(dead_code)]
    PadCopyFailed = 169,
    PadLineSymlinkRejected = 170,
    PadShareSymlinkDetected = 171,
    PadShareCleanupFailed = 172,
    PadSizeSpecInvalid = 173,
    PadSizeExceedsSetupLimit = 174,

    #[allow(dead_code)]
    SessionEscrowFull = 200,
    #[allow(dead_code)]
    SessionPadIndexOverflow = 201,
    SessionPeerSlotNotFound = 202,

    TuiTerminalInitFailed = 300,
    #[allow(dead_code)]
    TuiTerminalRestoreFailed = 301, // not constructed in production-release
    TuiRenderFrameFailed = 302,
    TuiEventPollFailed = 303,
    ThreadSpawnFailed = 304,
    #[allow(dead_code)]
    ChannelSendFailed = 305,
    SetupStdinReadFailed = 306,
    SetupStdoutWriteFailed = 307,
    ErrorLogWriteFailed = 308,
    SetupPadSizeRetryBudgetExhausted = 309,

    InternalErrorCodeRenderFailed = 400,
    InternalPortIntegrityFailed = 401,
    InternalIpv4IntegrityFailed = 402,
    InternalIdentityNameIntegrityFailed = 403,
    InternalAbsolutePathIntegrityFailed = 404,
    InternalCollaboratorIdIntegrityFailed = 405,
    InternalPadIndexIntegrityFailed = 406,
    InternalPeerRosterIntegrityFailed = 407,
    InternalPeerRosterFull = 408,
    InternalTomlKeyBuildFailed = 409,
    InternalPoly1305ArithmeticFailed = 410,
    InternalIpAddressIntegrityFailed = 411,
    InternalDisplayNameIntegrityFailed = 412,
    InternalColorRgbIntegrityFailed = 413,
    InternalPadSizeSpecIntegrityFailed = 414,
}

impl RamenError {
    /// Returns the permanent numeric error code (`u16`). Zero heap.
    pub const fn ramen_error_code(self) -> u16 {
        self as u16
    }

    /// Exhaustive per-code retryability policy (no wildcard arm).
    pub const fn is_ramen_error_retryable(self) -> bool {
        match self {
            RamenError::SocketReadFailed
            | RamenError::SocketWriteFailed
            | RamenError::SocketSendIncomplete
            | RamenError::TuiEventPollFailed => true,

            RamenError::SocketBindFailed
            | RamenError::SocketCloneFailed
            | RamenError::SocketSetTimeoutFailed
            | RamenError::PacketWrongLength
            | RamenError::PacketUnknownSenderId
            | RamenError::PacketTimestampOutsideWindow
            | RamenError::PacketIndexOlderThanLookback
            | RamenError::PacketPoly1305AuthFailed
            | RamenError::PacketPayloadInvalidUtf8
            | RamenError::PacketPayloadNonZeroAfterPadding
            | RamenError::PacketPayloadTooLong
            | RamenError::PacketPayloadContainsNulByte
            | RamenError::PacketResetActionInvalid
            | RamenError::PacketPayloadContainsControlChar
            | RamenError::EntropySourceOpenFailed
            | RamenError::EntropySourceReadFailed
            | RamenError::ClockBeforeUnixEpoch
            | RamenError::ConfigInvalidPort
            | RamenError::ConfigInvalidIpChar
            | RamenError::ConfigIpv4OctetEmpty
            | RamenError::ConfigIpv4OctetLeadingZero
            | RamenError::ConfigIpv4OctetOutOfRange
            | RamenError::ConfigIpv4WrongOctetCount
            | RamenError::ConfigIdentityNameEmpty
            | RamenError::ConfigIdentityNameInvalidChar
            | RamenError::ConfigIdentityNameTooLong
            | RamenError::ConfigPathTooLong
            | RamenError::ConfigPathNotAbsolute
            | RamenError::ConfigCollaboratorIdInvalid
            | RamenError::ConfigPeerCountInvalid
            | RamenError::ConfigDuplicateCollaboratorId
            | RamenError::ConfigTxAndRxPadPathsIdentical
            | RamenError::ConfigExePathFailed
            | RamenError::ConfigInvalidUtf8Value
            | RamenError::ConfigCliArgumentInvalid
            | RamenError::ConfigPathInvalidComponent
            | RamenError::ProfileNotFound
            | RamenError::ProfileAlreadyExists
            | RamenError::ProfileDirectoryReadFailed
            | RamenError::ProfileSelectionInvalid
            | RamenError::ConfigPeerIpCannotBeUnspecified
            | RamenError::ConfigIpTypeInvalid
            | RamenError::ConfigIpv6InvalidFormat
            | RamenError::ConfigMixedIpFamiliesNotAllowed
            | RamenError::ConfigDisplayNameInvalid
            | RamenError::ConfigColorRgbInvalid
            | RamenError::TomlEmptyKey
            | RamenError::TomlOutputBufferZeroSized
            | RamenError::TomlFileOpenFailed
            | RamenError::TomlFileReadFailed
            | RamenError::TomlFieldNotFound
            | RamenError::TomlValueExceedsOutputBuffer
            | RamenError::TomlValueUnterminatedAtEof
            | RamenError::TomlSafetyBudgetExhausted
            | RamenError::TomlScannedValueCorrupt
            | RamenError::TomlQuotedValueContainsLineBreak
            | RamenError::TomlUnexpectedTextAfterValue
            | RamenError::TomlReadCountExceedsChunk
            | RamenError::TomlScannerCounterOverflow
            | RamenError::TomlDuplicateKeyDetected
            | RamenError::TomlFileWriteFailed
            | RamenError::PadDirectoryCreateFailed
            | RamenError::PadLineFileCreateFailed
            | RamenError::PadDirectoryReadFailed
            | RamenError::PadExhausted
            | RamenError::PadLineNotFound
            | RamenError::PadLineReadFailed
            | RamenError::PadLineWrongByteLength
            | RamenError::PadLineSecureDeleteFailed
            | RamenError::PadLinePathBuildFailed
            | RamenError::PadCopyFailed
            | RamenError::PadLineSymlinkRejected
            | RamenError::PadShareSymlinkDetected
            | RamenError::PadShareCleanupFailed
            | RamenError::PadSizeSpecInvalid
            | RamenError::PadSizeExceedsSetupLimit
            | RamenError::SessionEscrowFull
            | RamenError::SessionPadIndexOverflow
            | RamenError::SessionPeerSlotNotFound
            | RamenError::TuiTerminalInitFailed
            | RamenError::TuiTerminalRestoreFailed
            | RamenError::TuiRenderFrameFailed
            | RamenError::ThreadSpawnFailed
            | RamenError::ChannelSendFailed
            | RamenError::SetupStdinReadFailed
            | RamenError::SetupStdoutWriteFailed
            | RamenError::ErrorLogWriteFailed
            | RamenError::SetupPadSizeRetryBudgetExhausted
            | RamenError::InternalErrorCodeRenderFailed
            | RamenError::InternalPortIntegrityFailed
            | RamenError::InternalIpv4IntegrityFailed
            | RamenError::InternalIdentityNameIntegrityFailed
            | RamenError::InternalAbsolutePathIntegrityFailed
            | RamenError::InternalCollaboratorIdIntegrityFailed
            | RamenError::InternalPadIndexIntegrityFailed
            | RamenError::InternalPeerRosterIntegrityFailed
            | RamenError::InternalPeerRosterFull
            | RamenError::InternalTomlKeyBuildFailed
            | RamenError::InternalPoly1305ArithmeticFailed
            | RamenError::InternalIpAddressIntegrityFailed
            | RamenError::InternalDisplayNameIntegrityFailed
            | RamenError::InternalColorRgbIntegrityFailed
            | RamenError::InternalPadSizeSpecIntegrityFailed => false,
        }
    }

    /// Renders this error's numeric code as decimal ASCII in a 5-byte stack buffer.
    pub fn render_ramen_error_code_decimal(
        self,
        digit_buffer: &mut [u8; RAMEN_ERROR_CODE_MAX_DIGITS],
    ) -> Result<&str, RamenError> {
        let mut remaining_value: u16 = self.ramen_error_code();
        let mut write_start_index: usize = RAMEN_ERROR_CODE_MAX_DIGITS;

        for _slot in 0..RAMEN_ERROR_CODE_MAX_DIGITS {
            let digit: u16 = match remaining_value.checked_rem(10) {
                Some(d) => d,
                None => return Err(RamenError::InternalErrorCodeRenderFailed),
            };
            remaining_value = match remaining_value.checked_div(10) {
                Some(q) => q,
                None => return Err(RamenError::InternalErrorCodeRenderFailed),
            };
            write_start_index = match write_start_index.checked_sub(1) {
                Some(next_idx) => next_idx,
                None => return Err(RamenError::InternalErrorCodeRenderFailed),
            };
            let ascii_digit: u8 = match RAMEN_DECIMAL_DIGITS.get(usize::from(digit)) {
                Some(&b) => b,
                None => return Err(RamenError::InternalErrorCodeRenderFailed),
            };
            match digit_buffer.get_mut(write_start_index) {
                Some(slot) => *slot = ascii_digit,
                None => return Err(RamenError::InternalErrorCodeRenderFailed),
            }
            if remaining_value == 0 {
                break;
            }
        }

        let digit_slice: &[u8] = match digit_buffer.get(write_start_index..) {
            Some(bytes) => bytes,
            None => return Err(RamenError::InternalErrorCodeRenderFailed),
        };
        std::str::from_utf8(digit_slice).map_err(|_| RamenError::InternalErrorCodeRenderFailed)
    }
}

#[cfg(debug_assertions)]
impl std::fmt::Display for RamenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "RMN-{}: {:?}", self.ramen_error_code(), self)
    }
}

/// Returns `true` if `ch` is a non-printable control character or terminal-spoofing
/// format character that must be blocked across raw keyboard input, wire payloads,
/// display names, and vertical lane rendering.
///
/// ## Project Context
/// Ramen renders directly to a raw terminal (currently via `ratatui`/`crossterm`,
/// and eventually a vanilla-Rust raw terminal). Unfiltered C0 (`U+0000..=U+001F`,
/// including Escape `0x1B`, Bell, Backspace, Tab, Carriage Return, and Line Feed),
/// Delete (`U+007F`), and 8-bit C1 (`U+0080..=U+009F`, including `0x9B` CSI and
/// `0x9D` OSC) characters can be interpreted as live terminal commands. Unicode
/// bidirectional overrides, line/paragraph separators, and byte-order marks can
/// visually spoof or scramble terminal cells. Standard printable ASCII, Japanese
/// Hiragana, Katakana, Kanji, punctuation, and full-width space (`'　'`) all return
/// `false`.
pub fn is_ramen_forbidden_terminal_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

// =============================================================================
// PART 3: ENFORCED CUSTOM TYPES (Private Fields + Complement Rechecks)
// =============================================================================

mod ramen_validated_types {
    use super::{
        RAMEN_ABSOLUTE_PATH_MAX_BYTES, RAMEN_COLLABORATOR_ID_MAX, RAMEN_COLLABORATOR_ID_MIN,
        RAMEN_DEFAULT_TUI_INFO_BG_RGB, RAMEN_DEFAULT_TUI_INFO_RGB, RAMEN_DEFAULT_TUI_INPUT_RGB,
        RAMEN_DEFAULT_TUI_TEXT_RGB, RAMEN_DISPLAY_NAME_MAX_BYTES, RAMEN_IDENTITY_NAME_MAX_BYTES,
        RAMEN_INDEX_LOW6_MASK, RAMEN_MAX_PEERS, RAMEN_PAD_LINE_SIZE, RAMEN_PAD_LINES_PER_NEST0,
        RAMEN_PAD_LINES_PER_PAD, RAMEN_PAD_LINES_PER_PAGE, RAMEN_PAD_PAGE_FILE_MAX_BYTES,
        RAMEN_SETUP_MAX_LINES_PER_PEER, RamenError, is_ramen_forbidden_terminal_char,
    };

    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    /// Uniform IP protocol family selected for a `ramen.toml` profile (`ipv4` or `ipv6`).
    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    #[repr(u8)]
    pub enum RamenIpProtocolFamily {
        Ipv4 = 4,
        Ipv6 = 6,
    }

    impl RamenIpProtocolFamily {
        /// Parses the `ip_type` field value (`"ipv4"` or `"ipv6"`) from `ramen.toml`.
        pub fn parse_ip_type_text(ip_type_text: &str) -> Result<RamenIpProtocolFamily, RamenError> {
            match ip_type_text {
                "ipv4" => Ok(RamenIpProtocolFamily::Ipv4),
                "ipv6" => Ok(RamenIpProtocolFamily::Ipv6),
                _ => Err(RamenError::ConfigIpTypeInvalid),
            }
        }

        /// Returns the canonical `ramen.toml` string value (`"ipv4"` or `"ipv6"`).
        pub const fn read_ip_type_toml_str(self) -> &'static str {
            match self {
                RamenIpProtocolFamily::Ipv4 => "ipv4",
                RamenIpProtocolFamily::Ipv6 => "ipv6",
            }
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct RamenCollaboratorId {
        collaborator_id_byte: u8,
        collaborator_id_complement: u8,
    }

    impl RamenCollaboratorId {
        pub fn parse_collaborator_id_u8(raw_id: u8) -> Result<RamenCollaboratorId, RamenError> {
            if !(RAMEN_COLLABORATOR_ID_MIN..=RAMEN_COLLABORATOR_ID_MAX).contains(&raw_id) {
                #[cfg(debug_assertions)]
                eprintln!(
                    "RMN-{}: parse_collaborator_id_u8: {} out of 1..=15",
                    RamenError::ConfigCollaboratorIdInvalid.ramen_error_code(),
                    raw_id
                );
                return Err(RamenError::ConfigCollaboratorIdInvalid);
            }
            Ok(RamenCollaboratorId {
                collaborator_id_byte: raw_id,
                collaborator_id_complement: !raw_id,
            })
        }

        pub fn parse_collaborator_id_decimal_text(
            id_text: &str,
        ) -> Result<RamenCollaboratorId, RamenError> {
            let bytes: &[u8] = id_text.as_bytes();
            if bytes.is_empty() || (bytes.len() > 1 && bytes.first() == Some(&b'0')) {
                return Err(RamenError::ConfigCollaboratorIdInvalid);
            }
            let mut acc: u16 = 0;
            for &b in bytes.iter() {
                let d: u16 = match char::from(b)
                    .to_digit(10)
                    .and_then(|v| u16::try_from(v).ok())
                {
                    Some(digit) => digit,
                    None => return Err(RamenError::ConfigCollaboratorIdInvalid),
                };
                acc = match acc.checked_mul(10).and_then(|s| s.checked_add(d)) {
                    Some(next) if next <= u16::from(RAMEN_COLLABORATOR_ID_MAX) => next,
                    _ => return Err(RamenError::ConfigCollaboratorIdInvalid),
                };
            }
            let id_byte: u8 =
                u8::try_from(acc).map_err(|_| RamenError::ConfigCollaboratorIdInvalid)?;
            Self::parse_collaborator_id_u8(id_byte)
        }

        pub fn recheck_collaborator_id_integrity(&self) -> Result<(), RamenError> {
            let intact: bool = (self.collaborator_id_byte == !self.collaborator_id_complement)
                && (RAMEN_COLLABORATOR_ID_MIN..=RAMEN_COLLABORATOR_ID_MAX)
                    .contains(&self.collaborator_id_byte);
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "RMN-{}: recheck_collaborator_id_integrity failed",
                RamenError::InternalCollaboratorIdIntegrityFailed.ramen_error_code()
            );
            if !intact {
                return Err(RamenError::InternalCollaboratorIdIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_collaborator_id_u8(&self) -> Result<u8, RamenError> {
            self.recheck_collaborator_id_integrity()?;
            Ok(self.collaborator_id_byte)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct RamenUdpPort {
        udp_port_value: u16,
        udp_port_complement: u16,
    }

    impl RamenUdpPort {
        pub fn parse_udp_port_decimal_text(port_text: &str) -> Result<RamenUdpPort, RamenError> {
            let bytes: &[u8] = port_text.as_bytes();
            if bytes.is_empty() || (bytes.len() > 1 && bytes.first() == Some(&b'0')) {
                return Err(RamenError::ConfigInvalidPort);
            }
            let mut acc: u32 = 0;
            for &b in bytes.iter() {
                let d: u32 = match char::from(b).to_digit(10) {
                    Some(digit) => digit,
                    None => return Err(RamenError::ConfigInvalidPort),
                };
                acc = match acc.checked_mul(10).and_then(|s| s.checked_add(d)) {
                    Some(next) if next <= u32::from(u16::MAX) => next,
                    _ => return Err(RamenError::ConfigInvalidPort),
                };
            }
            let port_u16: u16 = match u16::try_from(acc) {
                Ok(v) if v != 0 => v,
                _ => return Err(RamenError::ConfigInvalidPort),
            };
            Ok(RamenUdpPort {
                udp_port_value: port_u16,
                udp_port_complement: !port_u16,
            })
        }

        pub fn recheck_udp_port_integrity(&self) -> Result<(), RamenError> {
            let intact: bool =
                (self.udp_port_value == !self.udp_port_complement) && (self.udp_port_value != 0);
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "RMN-{}: recheck_udp_port_integrity failed",
                RamenError::InternalPortIntegrityFailed.ramen_error_code()
            );
            if !intact {
                return Err(RamenError::InternalPortIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_udp_port_u16(&self) -> Result<u16, RamenError> {
            self.recheck_udp_port_integrity()?;
            Ok(self.udp_port_value)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct RamenIpv4Address {
        ipv4_bits_be: u32,
        ipv4_bits_be_complement: u32,
    }

    impl RamenIpv4Address {
        pub fn parse_ipv4_dotted_quad_text(
            address_text: &str,
        ) -> Result<RamenIpv4Address, RamenError> {
            let mut octets: [u8; 4] = [0u8; 4];
            let mut completed_count: usize = 0;
            let mut current_val: u32 = 0;
            let mut current_digits: usize = 0;

            for &b in address_text.as_bytes().iter() {
                if b == b'.' {
                    if current_digits == 0 {
                        return Err(RamenError::ConfigIpv4OctetEmpty);
                    }
                    let slot: &mut u8 = match octets.get_mut(completed_count) {
                        Some(s) => s,
                        None => return Err(RamenError::ConfigIpv4WrongOctetCount),
                    };
                    *slot = u8::try_from(current_val)
                        .map_err(|_| RamenError::ConfigIpv4OctetOutOfRange)?;
                    completed_count = match completed_count.checked_add(1) {
                        Some(next) if next < 4 => next,
                        _ => return Err(RamenError::ConfigIpv4WrongOctetCount),
                    };
                    current_val = 0;
                    current_digits = 0;
                    continue;
                }
                let digit: u32 = match char::from(b).to_digit(10) {
                    Some(d) => d,
                    None => return Err(RamenError::ConfigInvalidIpChar),
                };
                if current_digits == 1 && current_val == 0 {
                    return Err(RamenError::ConfigIpv4OctetLeadingZero);
                }
                if current_digits >= 3 {
                    return Err(RamenError::ConfigIpv4OctetOutOfRange);
                }
                current_val = match current_val
                    .checked_mul(10)
                    .and_then(|s| s.checked_add(digit))
                {
                    Some(v) if v <= u32::from(u8::MAX) => v,
                    _ => return Err(RamenError::ConfigIpv4OctetOutOfRange),
                };
                current_digits = match current_digits.checked_add(1) {
                    Some(next) => next,
                    None => return Err(RamenError::ConfigIpv4OctetOutOfRange),
                };
            }

            if current_digits == 0 {
                return Err(RamenError::ConfigIpv4OctetEmpty);
            }
            let last_slot: &mut u8 = match octets.get_mut(completed_count) {
                Some(s) => s,
                None => return Err(RamenError::ConfigIpv4WrongOctetCount),
            };
            *last_slot =
                u8::try_from(current_val).map_err(|_| RamenError::ConfigIpv4OctetOutOfRange)?;
            let total: usize = match completed_count.checked_add(1) {
                Some(t) => t,
                None => return Err(RamenError::ConfigIpv4WrongOctetCount),
            };
            if total != 4 {
                return Err(RamenError::ConfigIpv4WrongOctetCount);
            }
            let bits: u32 = u32::from_be_bytes(octets);
            Ok(RamenIpv4Address {
                ipv4_bits_be: bits,
                ipv4_bits_be_complement: !bits,
            })
        }

        pub fn recheck_ipv4_address_integrity(&self) -> Result<(), RamenError> {
            let intact: bool = self.ipv4_bits_be == !self.ipv4_bits_be_complement;
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "RMN-{}: recheck_ipv4_address_integrity failed",
                RamenError::InternalIpv4IntegrityFailed.ramen_error_code()
            );
            if !intact {
                return Err(RamenError::InternalIpv4IntegrityFailed);
            }
            Ok(())
        }

        pub fn read_ipv4_addr(&self) -> Result<Ipv4Addr, RamenError> {
            self.recheck_ipv4_address_integrity()?;
            Ok(Ipv4Addr::from(self.ipv4_bits_be))
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct RamenIdentityName {
        name_bytes: [u8; RAMEN_IDENTITY_NAME_MAX_BYTES],
        name_bytes_complement: [u8; RAMEN_IDENTITY_NAME_MAX_BYTES],
        name_len: usize,
        name_len_complement: usize,
    }

    impl RamenIdentityName {
        pub fn parse_identity_name_text(name_text: &str) -> Result<RamenIdentityName, RamenError> {
            let bytes: &[u8] = name_text.as_bytes();
            if bytes.is_empty() {
                return Err(RamenError::ConfigIdentityNameEmpty);
            }
            if bytes.len() > RAMEN_IDENTITY_NAME_MAX_BYTES {
                return Err(RamenError::ConfigIdentityNameTooLong);
            }
            if !bytes
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return Err(RamenError::ConfigIdentityNameInvalidChar);
            }
            let mut name_bytes = [0u8; RAMEN_IDENTITY_NAME_MAX_BYTES];
            for (dst, &src) in name_bytes.iter_mut().zip(bytes.iter()) {
                *dst = src;
            }
            let mut name_bytes_complement = [0u8; RAMEN_IDENTITY_NAME_MAX_BYTES];
            for (cmp_slot, &b) in name_bytes_complement.iter_mut().zip(name_bytes.iter()) {
                *cmp_slot = !b;
            }
            let name_len: usize = bytes.len();
            Ok(RamenIdentityName {
                name_bytes,
                name_bytes_complement,
                name_len,
                name_len_complement: !name_len,
            })
        }

        pub fn recheck_identity_name_integrity(&self) -> Result<(), RamenError> {
            let len_ok: bool = (self.name_len == !self.name_len_complement)
                && (1..=RAMEN_IDENTITY_NAME_MAX_BYTES).contains(&self.name_len);
            let cmp_ok: bool = self
                .name_bytes
                .iter()
                .zip(self.name_bytes_complement.iter())
                .all(|(&b, &c)| b == !c);
            let content_ok: bool = self.name_bytes.iter().enumerate().all(|(idx, &b)| {
                if idx < self.name_len {
                    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
                } else {
                    b == 0
                }
            });
            let intact: bool = len_ok && cmp_ok && content_ok;
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "RMN-{}: recheck_identity_name_integrity failed",
                RamenError::InternalIdentityNameIntegrityFailed.ramen_error_code()
            );
            if !intact {
                return Err(RamenError::InternalIdentityNameIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_identity_name_str(&self) -> Result<&str, RamenError> {
            self.recheck_identity_name_integrity()?;
            let slice: &[u8] = match self.name_bytes.get(..self.name_len) {
                Some(s) => s,
                None => return Err(RamenError::InternalIdentityNameIntegrityFailed),
            };
            std::str::from_utf8(slice).map_err(|_| RamenError::InternalIdentityNameIntegrityFailed)
        }
    }

    /// Complement-rechecked UTF-8 TUI display name (supports Kanji, Kana, and ASCII).
    ///
    /// Separate from `RamenIdentityName` (strict ASCII `[A-Za-z0-9_-]`) so pad
    /// directory paths stay filesystem-safe while TUI lanes can display UTF-8 names.
    /// Rejects empty strings, lengths above `RAMEN_DISPLAY_NAME_MAX_BYTES`, control
    /// characters (blocking terminal escape injection), and ASCII double quotes.
    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct RamenDisplayName {
        display_bytes: [u8; RAMEN_DISPLAY_NAME_MAX_BYTES],
        display_bytes_complement: [u8; RAMEN_DISPLAY_NAME_MAX_BYTES],
        display_len: usize,
        display_len_complement: usize,
    }

    impl RamenDisplayName {
        pub fn parse_display_name_text(name_text: &str) -> Result<RamenDisplayName, RamenError> {
            let trimmed: &str = name_text.trim();
            let bytes: &[u8] = trimmed.as_bytes();
            if bytes.is_empty()
                || bytes.len() > RAMEN_DISPLAY_NAME_MAX_BYTES
                || trimmed
                    .chars()
                    .any(|ch| is_ramen_forbidden_terminal_char(ch) || ch == '"')
            {
                #[cfg(debug_assertions)]
                eprintln!(
                    "RMN-{}: parse_display_name_text rejected display name",
                    RamenError::ConfigDisplayNameInvalid.ramen_error_code()
                );
                return Err(RamenError::ConfigDisplayNameInvalid);
            }
            let mut display_bytes = [0u8; RAMEN_DISPLAY_NAME_MAX_BYTES];
            for (dst, &src) in display_bytes.iter_mut().zip(bytes.iter()) {
                *dst = src;
            }
            let mut display_bytes_complement = [0u8; RAMEN_DISPLAY_NAME_MAX_BYTES];
            for (cmp_slot, &b) in display_bytes_complement
                .iter_mut()
                .zip(display_bytes.iter())
            {
                *cmp_slot = !b;
            }
            let display_len: usize = bytes.len();
            Ok(RamenDisplayName {
                display_bytes,
                display_bytes_complement,
                display_len,
                display_len_complement: !display_len,
            })
        }

        pub fn from_identity_name(
            identity: &RamenIdentityName,
        ) -> Result<RamenDisplayName, RamenError> {
            Self::parse_display_name_text(identity.read_identity_name_str()?)
        }

        pub fn recheck_display_name_integrity(&self) -> Result<(), RamenError> {
            let len_ok: bool = (self.display_len == !self.display_len_complement)
                && (1..=RAMEN_DISPLAY_NAME_MAX_BYTES).contains(&self.display_len);
            let cmp_ok: bool = self
                .display_bytes
                .iter()
                .zip(self.display_bytes_complement.iter())
                .all(|(&b, &c)| b == !c);
            let tail_ok: bool = self
                .display_bytes
                .iter()
                .skip(self.display_len)
                .all(|&b| b == 0);
            let content_ok: bool = match self.display_bytes.get(..self.display_len) {
                Some(active) => match std::str::from_utf8(active) {
                    Ok(s) => s
                        .chars()
                        .all(|ch| !is_ramen_forbidden_terminal_char(ch) && ch != '"'),
                    Err(_) => false,
                },
                None => false,
            };
            let intact: bool = len_ok && cmp_ok && tail_ok && content_ok;
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "RMN-{}: recheck_display_name_integrity failed",
                RamenError::InternalDisplayNameIntegrityFailed.ramen_error_code()
            );
            if !intact {
                return Err(RamenError::InternalDisplayNameIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_display_name_str(&self) -> Result<&str, RamenError> {
            self.recheck_display_name_integrity()?;
            let slice: &[u8] = match self.display_bytes.get(..self.display_len) {
                Some(s) => s,
                None => return Err(RamenError::InternalDisplayNameIntegrityFailed),
            };
            std::str::from_utf8(slice).map_err(|_| RamenError::InternalDisplayNameIntegrityFailed)
        }
    }

    /// Complement-rechecked 24-bit RGB color configured in `ramen.toml` (`"R,G,B"`).
    ///
    /// Stored strictly as raw `u8` fields alongside their bitwise complements so
    /// post-construction corruption is detected on every accessor read (`RMN-413`).
    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct RamenRgbColor {
        red_channel: u8,
        green_channel: u8,
        blue_channel: u8,
        red_channel_complement: u8,
        green_channel_complement: u8,
        blue_channel_complement: u8,
    }

    impl RamenRgbColor {
        pub const fn from_rgb_channels(
            red_channel: u8,
            green_channel: u8,
            blue_channel: u8,
        ) -> RamenRgbColor {
            RamenRgbColor {
                red_channel,
                green_channel,
                blue_channel,
                red_channel_complement: !red_channel,
                green_channel_complement: !green_channel,
                blue_channel_complement: !blue_channel,
            }
        }

        /// Parses a decimal `"R,G,B"` triplet (each component `0..=255`, no leading zeros
        /// on multi-digit numbers; optional spaces around commas allowed).
        pub fn parse_rgb_triplet_text(rgb_text: &str) -> Result<RamenRgbColor, RamenError> {
            let mut channels: [u8; 3] = [0u8; 3];
            let mut count: usize = 0;

            for part in rgb_text.split(',') {
                let bytes: &[u8] = part.trim().as_bytes();
                if bytes.is_empty() || (bytes.len() > 1 && bytes.first() == Some(&b'0')) {
                    #[cfg(debug_assertions)]
                    eprintln!(
                        "RMN-{}: parse_rgb_triplet_text invalid channel in {:?}",
                        RamenError::ConfigColorRgbInvalid.ramen_error_code(),
                        rgb_text
                    );
                    return Err(RamenError::ConfigColorRgbInvalid);
                }
                let mut acc: u16 = 0;
                for &b in bytes.iter() {
                    let digit: u16 = match char::from(b)
                        .to_digit(10)
                        .and_then(|v| u16::try_from(v).ok())
                    {
                        Some(d) => d,
                        None => return Err(RamenError::ConfigColorRgbInvalid),
                    };
                    acc = match acc.checked_mul(10).and_then(|s| s.checked_add(digit)) {
                        Some(next) if next <= u16::from(u8::MAX) => next,
                        _ => return Err(RamenError::ConfigColorRgbInvalid),
                    };
                }
                let slot: &mut u8 = match channels.get_mut(count) {
                    Some(s) => s,
                    None => return Err(RamenError::ConfigColorRgbInvalid),
                };
                *slot = u8::try_from(acc).map_err(|_| RamenError::ConfigColorRgbInvalid)?;
                count = match count.checked_add(1) {
                    Some(next) => next,
                    None => return Err(RamenError::ConfigColorRgbInvalid),
                };
            }

            if count != 3 {
                #[cfg(debug_assertions)]
                eprintln!(
                    "RMN-{}: parse_rgb_triplet_text expected 3 channels in {:?}",
                    RamenError::ConfigColorRgbInvalid.ramen_error_code(),
                    rgb_text
                );
                return Err(RamenError::ConfigColorRgbInvalid);
            }
            let [r, g, b] = channels;
            Ok(Self::from_rgb_channels(r, g, b))
        }

        pub fn recheck_rgb_color_integrity(&self) -> Result<(), RamenError> {
            let intact: bool = (self.red_channel == !self.red_channel_complement)
                && (self.green_channel == !self.green_channel_complement)
                && (self.blue_channel == !self.blue_channel_complement);
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "RMN-{}: recheck_rgb_color_integrity failed",
                RamenError::InternalColorRgbIntegrityFailed.ramen_error_code()
            );
            if !intact {
                return Err(RamenError::InternalColorRgbIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_rgb_channels(&self) -> Result<(u8, u8, u8), RamenError> {
            self.recheck_rgb_color_integrity()?;
            Ok((self.red_channel, self.green_channel, self.blue_channel))
        }
    }

    /// Validated TUI color palette loaded from `ramen.toml` (with balanced defaults).
    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct RamenTuiColorPalette {
        info_bar_fg_rgb: RamenRgbColor,
        info_bar_bg_rgb: RamenRgbColor,
        lane_text_settled_rgb: RamenRgbColor,
        input_bar_fg_rgb: RamenRgbColor,
    }

    // Adjust color, brightness, defaults here
    impl RamenTuiColorPalette {
        /// Default palette: muted green-on-black info bar, brighter settled lane text,
        /// and muted warm orange input prompt.
        pub const fn default_ramen_tui_palette() -> RamenTuiColorPalette {
            RamenTuiColorPalette {
                info_bar_fg_rgb: RamenRgbColor::from_rgb_channels(
                    RAMEN_DEFAULT_TUI_INFO_RGB.0,
                    RAMEN_DEFAULT_TUI_INFO_RGB.1,
                    RAMEN_DEFAULT_TUI_INFO_RGB.2,
                ),
                info_bar_bg_rgb: RamenRgbColor::from_rgb_channels(
                    RAMEN_DEFAULT_TUI_INFO_BG_RGB.0,
                    RAMEN_DEFAULT_TUI_INFO_BG_RGB.1,
                    RAMEN_DEFAULT_TUI_INFO_BG_RGB.2,
                ),
                lane_text_settled_rgb: RamenRgbColor::from_rgb_channels(
                    RAMEN_DEFAULT_TUI_TEXT_RGB.0,
                    RAMEN_DEFAULT_TUI_TEXT_RGB.1,
                    RAMEN_DEFAULT_TUI_TEXT_RGB.2,
                ),
                input_bar_fg_rgb: RamenRgbColor::from_rgb_channels(
                    RAMEN_DEFAULT_TUI_INPUT_RGB.0,
                    RAMEN_DEFAULT_TUI_INPUT_RGB.1,
                    RAMEN_DEFAULT_TUI_INPUT_RGB.2,
                ),
            }
        }

        pub fn assemble_validated_tui_palette(
            info_bar_fg_rgb: RamenRgbColor,
            info_bar_bg_rgb: RamenRgbColor,
            lane_text_settled_rgb: RamenRgbColor,
            input_bar_fg_rgb: RamenRgbColor,
        ) -> Result<RamenTuiColorPalette, RamenError> {
            info_bar_fg_rgb.recheck_rgb_color_integrity()?;
            info_bar_bg_rgb.recheck_rgb_color_integrity()?;
            lane_text_settled_rgb.recheck_rgb_color_integrity()?;
            input_bar_fg_rgb.recheck_rgb_color_integrity()?;
            Ok(RamenTuiColorPalette {
                info_bar_fg_rgb,
                info_bar_bg_rgb,
                lane_text_settled_rgb,
                input_bar_fg_rgb,
            })
        }

        pub fn read_info_bar_fg_rgb(&self) -> Result<RamenRgbColor, RamenError> {
            self.info_bar_fg_rgb.recheck_rgb_color_integrity()?;
            Ok(self.info_bar_fg_rgb)
        }

        pub fn read_info_bar_bg_rgb(&self) -> Result<RamenRgbColor, RamenError> {
            self.info_bar_bg_rgb.recheck_rgb_color_integrity()?;
            Ok(self.info_bar_bg_rgb)
        }

        pub fn read_lane_text_settled_rgb(&self) -> Result<RamenRgbColor, RamenError> {
            self.lane_text_settled_rgb.recheck_rgb_color_integrity()?;
            Ok(self.lane_text_settled_rgb)
        }

        pub fn read_input_bar_fg_rgb(&self) -> Result<RamenRgbColor, RamenError> {
            self.input_bar_fg_rgb.recheck_rgb_color_integrity()?;
            Ok(self.input_bar_fg_rgb)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Clone, PartialEq, Eq)]
    pub struct RamenAbsolutePath {
        path_bytes: [u8; RAMEN_ABSOLUTE_PATH_MAX_BYTES],
        path_bytes_complement: [u8; RAMEN_ABSOLUTE_PATH_MAX_BYTES],
        path_len: usize,
        path_len_complement: usize,
    }

    fn absolute_path_bytes_have_forbidden_content(bytes: &[u8]) -> bool {
        if bytes.iter().any(|&b| b == 0x00 || b == b'\r' || b == b'\n') {
            return true;
        }
        for segment in bytes.split(|&b| b == b'/') {
            if segment == b".." {
                return true;
            }
        }
        false
    }

    impl RamenAbsolutePath {
        pub fn parse_absolute_path_text(path_text: &str) -> Result<RamenAbsolutePath, RamenError> {
            let bytes: &[u8] = path_text.as_bytes();
            if bytes.len() > RAMEN_ABSOLUTE_PATH_MAX_BYTES {
                return Err(RamenError::ConfigPathTooLong);
            }
            if bytes.first() != Some(&b'/') {
                return Err(RamenError::ConfigPathNotAbsolute);
            }
            if absolute_path_bytes_have_forbidden_content(bytes) {
                return Err(RamenError::ConfigPathInvalidComponent);
            }
            let mut path_bytes = [0u8; RAMEN_ABSOLUTE_PATH_MAX_BYTES];
            for (dst, &src) in path_bytes.iter_mut().zip(bytes.iter()) {
                *dst = src;
            }
            let mut path_bytes_complement = [0u8; RAMEN_ABSOLUTE_PATH_MAX_BYTES];
            for (cmp_slot, &b) in path_bytes_complement.iter_mut().zip(path_bytes.iter()) {
                *cmp_slot = !b;
            }
            let path_len: usize = bytes.len();
            Ok(RamenAbsolutePath {
                path_bytes,
                path_bytes_complement,
                path_len,
                path_len_complement: !path_len,
            })
        }

        pub fn recheck_absolute_path_integrity(&self) -> Result<(), RamenError> {
            let len_ok: bool = (self.path_len == !self.path_len_complement)
                && (1..=RAMEN_ABSOLUTE_PATH_MAX_BYTES).contains(&self.path_len);
            let cmp_ok: bool = self
                .path_bytes
                .iter()
                .zip(self.path_bytes_complement.iter())
                .all(|(&b, &c)| b == !c);
            let slash_ok: bool = self.path_bytes.first() == Some(&b'/');
            let tail_ok: bool = self.path_bytes.iter().skip(self.path_len).all(|&b| b == 0);
            let content_ok: bool = match self.path_bytes.get(..self.path_len) {
                Some(active) => !absolute_path_bytes_have_forbidden_content(active),
                None => false,
            };
            let intact: bool = len_ok && cmp_ok && slash_ok && tail_ok && content_ok;
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "RMN-{}: recheck_absolute_path_integrity failed",
                RamenError::InternalAbsolutePathIntegrityFailed.ramen_error_code()
            );
            if !intact {
                return Err(RamenError::InternalAbsolutePathIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_absolute_path_str(&self) -> Result<&str, RamenError> {
            self.recheck_absolute_path_integrity()?;
            let slice: &[u8] = match self.path_bytes.get(..self.path_len) {
                Some(s) => s,
                None => return Err(RamenError::InternalAbsolutePathIntegrityFailed),
            };
            std::str::from_utf8(slice).map_err(|_| RamenError::InternalAbsolutePathIntegrityFailed)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct RamenPadLineIndex {
        pad_index_bytes: [u8; 4],
        pad_index_bytes_complement: [u8; 4],
    }

    impl RamenPadLineIndex {
        pub fn from_pad_index_bytes(index_bytes: [u8; 4]) -> RamenPadLineIndex {
            RamenPadLineIndex {
                pad_index_bytes: index_bytes,
                pad_index_bytes_complement: [
                    !index_bytes[0],
                    !index_bytes[1],
                    !index_bytes[2],
                    !index_bytes[3],
                ],
            }
        }

        pub fn from_pad_index_u32(sequence_number: u32) -> RamenPadLineIndex {
            Self::from_pad_index_bytes(sequence_number.to_be_bytes())
        }

        pub fn recheck_pad_index_integrity(&self) -> Result<(), RamenError> {
            let intact: bool = self
                .pad_index_bytes
                .iter()
                .zip(self.pad_index_bytes_complement.iter())
                .all(|(&b, &c)| b == !c);
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "RMN-{}: recheck_pad_index_integrity failed",
                RamenError::InternalPadIndexIntegrityFailed.ramen_error_code()
            );
            if !intact {
                return Err(RamenError::InternalPadIndexIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_pad_index_bytes(&self) -> Result<[u8; 4], RamenError> {
            self.recheck_pad_index_integrity()?;
            Ok(self.pad_index_bytes)
        }

        pub fn read_pad_index_u32(&self) -> Result<u32, RamenError> {
            let bytes: [u8; 4] = self.read_pad_index_bytes()?;
            Ok(u32::from_be_bytes(bytes))
        }

        pub fn read_pad_index_low6(&self) -> Result<u8, RamenError> {
            let bytes: [u8; 4] = self.read_pad_index_bytes()?;
            Ok(bytes[3] & RAMEN_INDEX_LOW6_MASK)
        }
    }

    /// Complement-rechecked contiguous whole-page OTP padset size specification for `--setup`.
    ///
    /// ## Project Context
    /// Under the Bottom's Up page-file protocol, each `page_NNN` binary file stores
    /// 256 contiguous 128-byte OTP lines (`32 KiB`, matching 8 x 4 KiB disk blocks)
    /// in reverse slot order (`slot = 255 - line`) so total file length serves as a
    /// standardized proxy for remaining lines. Enforcing whole-page granularity
    /// (`total_lines % 256 == 0`, within `256..=RAMEN_SETUP_MAX_LINES_PER_PEER`)
    /// eliminates partial-page offset ambiguity and prevents accidental disk or
    /// inode exhaustion. Stored strictly as raw `u64` + bitwise complement so
    /// post-construction corruption is caught on every read (`RMN-414`).
    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct RamenPadSizeSpec {
        total_lines_u64: u64,
        total_lines_u64_complement: u64,
    }

    impl RamenPadSizeSpec {
        /// Sums additive whole-page hierarchy counts (`nest0`, `pads`, `pages`)
        /// into a validated contiguous padset size (`256..=RAMEN_SETUP_MAX_LINES_PER_PEER`).
        pub fn assemble_pad_size_from_hierarchy_counts(
            nest0_count: u64,
            pad_count: u64,
            page_count: u64,
        ) -> Result<RamenPadSizeSpec, RamenError> {
            let nest0_lines: u64 = match nest0_count.checked_mul(RAMEN_PAD_LINES_PER_NEST0) {
                Some(v) => v,
                None => {
                    #[cfg(debug_assertions)]
                    eprintln!(
                        "RMN-{}: assemble_pad_size_from_hierarchy_counts: nest0_count {} overflowed",
                        RamenError::PadSizeExceedsSetupLimit.ramen_error_code(),
                        nest0_count
                    );
                    return Err(RamenError::PadSizeExceedsSetupLimit);
                }
            };
            let pad_lines: u64 = match pad_count.checked_mul(RAMEN_PAD_LINES_PER_PAD) {
                Some(v) => v,
                None => {
                    #[cfg(debug_assertions)]
                    eprintln!(
                        "RMN-{}: assemble_pad_size_from_hierarchy_counts: pad_count {} overflowed",
                        RamenError::PadSizeExceedsSetupLimit.ramen_error_code(),
                        pad_count
                    );
                    return Err(RamenError::PadSizeExceedsSetupLimit);
                }
            };
            let page_lines: u64 = match page_count.checked_mul(RAMEN_PAD_LINES_PER_PAGE) {
                Some(v) => v,
                None => {
                    #[cfg(debug_assertions)]
                    eprintln!(
                        "RMN-{}: assemble_pad_size_from_hierarchy_counts: page_count {} overflowed",
                        RamenError::PadSizeExceedsSetupLimit.ramen_error_code(),
                        page_count
                    );
                    return Err(RamenError::PadSizeExceedsSetupLimit);
                }
            };

            let total_lines_u64: u64 = match nest0_lines
                .checked_add(pad_lines)
                .and_then(|s| s.checked_add(page_lines))
            {
                Some(total) => total,
                None => {
                    #[cfg(debug_assertions)]
                    eprintln!(
                        "RMN-{}: assemble_pad_size_from_hierarchy_counts: total sum overflowed",
                        RamenError::PadSizeExceedsSetupLimit.ramen_error_code()
                    );
                    return Err(RamenError::PadSizeExceedsSetupLimit);
                }
            };

            if total_lines_u64 == 0 {
                #[cfg(debug_assertions)]
                eprintln!(
                    "RMN-{}: assemble_pad_size_from_hierarchy_counts: total_lines == 0",
                    RamenError::PadSizeSpecInvalid.ramen_error_code()
                );
                return Err(RamenError::PadSizeSpecInvalid);
            }

            if total_lines_u64 > RAMEN_SETUP_MAX_LINES_PER_PEER {
                #[cfg(debug_assertions)]
                eprintln!(
                    "RMN-{}: assemble_pad_size_from_hierarchy_counts: {} exceeds setup limit {}",
                    RamenError::PadSizeExceedsSetupLimit.ramen_error_code(),
                    total_lines_u64,
                    RAMEN_SETUP_MAX_LINES_PER_PEER
                );
                return Err(RamenError::PadSizeExceedsSetupLimit);
            }

            Ok(RamenPadSizeSpec {
                total_lines_u64,
                total_lines_u64_complement: !total_lines_u64,
            })
        }

        pub fn recheck_pad_size_spec_integrity(&self) -> Result<(), RamenError> {
            let multiple_of_page: bool =
                self.total_lines_u64.checked_rem(RAMEN_PAD_LINES_PER_PAGE) == Some(0);
            let intact: bool = (self.total_lines_u64 == !self.total_lines_u64_complement)
                && multiple_of_page
                && (RAMEN_PAD_LINES_PER_PAGE..=RAMEN_SETUP_MAX_LINES_PER_PEER)
                    .contains(&self.total_lines_u64);
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "RMN-{}: recheck_pad_size_spec_integrity failed",
                RamenError::InternalPadSizeSpecIntegrityFailed.ramen_error_code()
            );
            if !intact {
                return Err(RamenError::InternalPadSizeSpecIntegrityFailed);
            }
            Ok(())
        }

        /// Returns the validated total number of contiguous OTP lines (packets).
        pub fn read_pad_size_total_lines(&self) -> Result<u64, RamenError> {
            self.recheck_pad_size_spec_integrity()?;
            Ok(self.total_lines_u64)
        }

        /// Returns the validated total number of 32 KiB `page_NNN` files for one copy.
        pub fn read_pad_size_total_pages(&self) -> Result<u64, RamenError> {
            self.recheck_pad_size_spec_integrity()?;
            self.total_lines_u64
                .checked_div(RAMEN_PAD_LINES_PER_PAGE)
                .ok_or(RamenError::InternalPadSizeSpecIntegrityFailed)
        }

        /// Returns the inclusive final `RamenPadLineIndex` (`total_lines - 1`) for
        /// contiguous generation from `0..=last_index`. Its `line` byte is always `255`.
        pub fn read_pad_size_last_inclusive_index(&self) -> Result<RamenPadLineIndex, RamenError> {
            self.recheck_pad_size_spec_integrity()?;
            let last_u64: u64 = self
                .total_lines_u64
                .checked_sub(1)
                .ok_or(RamenError::InternalPadSizeSpecIntegrityFailed)?;
            let last_u32: u32 = u32::try_from(last_u64)
                .map_err(|_| RamenError::InternalPadSizeSpecIntegrityFailed)?;
            Ok(RamenPadLineIndex::from_pad_index_u32(last_u32))
        }

        /// Returns total `page_NNN` files written during `--setup` (local send pad + `share/` copy).
        pub fn read_pad_size_total_files_with_share_copy(&self) -> Result<u64, RamenError> {
            self.read_pad_size_total_pages()?
                .checked_mul(2)
                .ok_or(RamenError::InternalPadSizeSpecIntegrityFailed)
        }

        /// Returns logical cryptographic data size in bytes for one copy (`lines * 128 B`).
        pub fn read_pad_size_logical_bytes_single_copy(&self) -> Result<u64, RamenError> {
            self.recheck_pad_size_spec_integrity()?;
            let line_size_u64: u64 = u64::try_from(RAMEN_PAD_LINE_SIZE)
                .map_err(|_| RamenError::InternalPadSizeSpecIntegrityFailed)?;
            self.total_lines_u64
                .checked_mul(line_size_u64)
                .ok_or(RamenError::InternalPadSizeSpecIntegrityFailed)
        }

        /// Returns logical cryptographic data size in bytes for both copies (local + `share/`).
        pub fn read_pad_size_logical_bytes_with_share_copy(&self) -> Result<u64, RamenError> {
            self.read_pad_size_logical_bytes_single_copy()?
                .checked_mul(2)
                .ok_or(RamenError::InternalPadSizeSpecIntegrityFailed)
        }

        /// Returns estimated on-disk data-block usage in bytes for one copy.
        /// Because each 32 KiB `page_NNN` file aligns exactly to 4 KiB blocks (8 blocks/page),
        /// on-disk data usage matches the raw key size (`pages * 32,768 B`).
        pub fn read_pad_size_typical_disk_bytes_single_copy(&self) -> Result<u64, RamenError> {
            self.read_pad_size_total_pages()?
                .checked_mul(RAMEN_PAD_PAGE_FILE_MAX_BYTES)
                .ok_or(RamenError::InternalPadSizeSpecIntegrityFailed)
        }

        /// Returns estimated on-disk data-block usage in bytes for both copies (local + `share/`)
        /// prior to first-boot `share/` cleanup.
        pub fn read_pad_size_typical_disk_bytes_with_share_copy(&self) -> Result<u64, RamenError> {
            self.read_pad_size_typical_disk_bytes_single_copy()?
                .checked_mul(2)
                .ok_or(RamenError::InternalPadSizeSpecIntegrityFailed)
        }
    }

    /// Complement-rechecked IP address supporting both IPv4 and IPv6.
    ///
    /// Stored strictly as raw integer/byte-array fields (never as an `enum` or `IpAddr`)
    /// so post-construction bitflips remain detectable inside `recheck_ip_address_integrity`.
    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct RamenIpAddress {
        ip_family_byte: u8,
        ip_family_byte_complement: u8,
        ip_octets: [u8; 16],
        ip_octets_complement: [u8; 16],
    }

    impl RamenIpAddress {
        /// Parses a strict dotted-quad IPv4 address into a validated `RamenIpAddress`.
        pub fn parse_ipv4_dotted_quad_text(
            address_text: &str,
        ) -> Result<RamenIpAddress, RamenError> {
            let v4 = RamenIpv4Address::parse_ipv4_dotted_quad_text(address_text)?;
            let octets4: [u8; 4] = v4.read_ipv4_addr()?.octets();
            let mut ip_octets: [u8; 16] = [0u8; 16];
            for (dst, &src) in ip_octets.iter_mut().zip(octets4.iter()) {
                *dst = src;
            }
            let mut ip_octets_complement: [u8; 16] = [0u8; 16];
            for (cmp_slot, &b) in ip_octets_complement.iter_mut().zip(ip_octets.iter()) {
                *cmp_slot = !b;
            }
            Ok(RamenIpAddress {
                ip_family_byte: 4,
                ip_family_byte_complement: !4u8,
                ip_octets,
                ip_octets_complement,
            })
        }

        /// Parses a standard RFC 4291 / RFC 5952 IPv6 address (no brackets or `%zone` ID)
        /// into a validated `RamenIpAddress`.
        pub fn parse_ipv6_text(address_text: &str) -> Result<RamenIpAddress, RamenError> {
            let bytes: &[u8] = address_text.as_bytes();
            if bytes.is_empty() || bytes.len() > 45 {
                return Err(RamenError::ConfigIpv6InvalidFormat);
            }
            if !bytes
                .iter()
                .all(|&b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
            {
                return Err(RamenError::ConfigIpv6InvalidFormat);
            }
            let parsed_v6: Ipv6Addr = address_text
                .parse::<Ipv6Addr>()
                .map_err(|_| RamenError::ConfigIpv6InvalidFormat)?;
            let ip_octets: [u8; 16] = parsed_v6.octets();
            let mut ip_octets_complement: [u8; 16] = [0u8; 16];
            for (cmp_slot, &b) in ip_octets_complement.iter_mut().zip(ip_octets.iter()) {
                *cmp_slot = !b;
            }
            Ok(RamenIpAddress {
                ip_family_byte: 6,
                ip_family_byte_complement: !6u8,
                ip_octets,
                ip_octets_complement,
            })
        }

        /// Parses an IP address according to the profile's uniform `RamenIpProtocolFamily`.
        pub fn parse_ip_text_for_family(
            ip_family: RamenIpProtocolFamily,
            address_text: &str,
        ) -> Result<RamenIpAddress, RamenError> {
            match ip_family {
                RamenIpProtocolFamily::Ipv4 => Self::parse_ipv4_dotted_quad_text(address_text),
                RamenIpProtocolFamily::Ipv6 => Self::parse_ipv6_text(address_text),
            }
        }

        pub fn recheck_ip_address_integrity(&self) -> Result<(), RamenError> {
            let family_ok: bool = (self.ip_family_byte == !self.ip_family_byte_complement)
                && (self.ip_family_byte == 4 || self.ip_family_byte == 6);
            let octets_ok: bool = self
                .ip_octets
                .iter()
                .zip(self.ip_octets_complement.iter())
                .all(|(&b, &c)| b == !c);
            let v4_tail_ok: bool = if self.ip_family_byte == 4 {
                self.ip_octets.iter().skip(4).all(|&b| b == 0)
            } else {
                true
            };
            let intact: bool = family_ok && octets_ok && v4_tail_ok;
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "RMN-{}: recheck_ip_address_integrity failed",
                RamenError::InternalIpAddressIntegrityFailed.ramen_error_code()
            );
            if !intact {
                return Err(RamenError::InternalIpAddressIntegrityFailed);
            }
            Ok(())
        }

        pub fn read_ip_protocol_family(&self) -> Result<RamenIpProtocolFamily, RamenError> {
            self.recheck_ip_address_integrity()?;
            match self.ip_family_byte {
                4 => Ok(RamenIpProtocolFamily::Ipv4),
                6 => Ok(RamenIpProtocolFamily::Ipv6),
                _ => Err(RamenError::InternalIpAddressIntegrityFailed),
            }
        }

        pub fn read_ip_addr(&self) -> Result<IpAddr, RamenError> {
            self.recheck_ip_address_integrity()?;
            match self.ip_family_byte {
                4 => {
                    let [b0, b1, b2, b3, ..] = self.ip_octets;
                    Ok(IpAddr::V4(Ipv4Addr::new(b0, b1, b2, b3)))
                }
                6 => Ok(IpAddr::V6(Ipv6Addr::from(self.ip_octets))),
                _ => Err(RamenError::InternalIpAddressIntegrityFailed),
            }
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Copy, Clone, PartialEq, Eq)]
    pub struct RamenEndpoint {
        endpoint_ip: RamenIpAddress,
        endpoint_port: RamenUdpPort,
    }

    impl RamenEndpoint {
        pub fn assemble_validated_endpoint(
            endpoint_ip: RamenIpAddress,
            endpoint_port: RamenUdpPort,
        ) -> Result<RamenEndpoint, RamenError> {
            endpoint_ip.recheck_ip_address_integrity()?;
            endpoint_port.recheck_udp_port_integrity()?;
            Ok(RamenEndpoint {
                endpoint_ip,
                endpoint_port,
            })
        }

        pub fn read_endpoint_ip_family(&self) -> Result<RamenIpProtocolFamily, RamenError> {
            self.endpoint_ip.read_ip_protocol_family()
        }

        pub fn read_endpoint_socket_addr(&self) -> Result<SocketAddr, RamenError> {
            let ip: IpAddr = self.endpoint_ip.read_ip_addr()?;
            let port: u16 = self.endpoint_port.read_udp_port_u16()?;
            Ok(SocketAddr::new(ip, port))
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Clone, PartialEq, Eq)]
    pub struct RamenPeerConfigRecord {
        peer_name: RamenIdentityName,
        peer_display_name: RamenDisplayName,
        peer_collaborator_id: RamenCollaboratorId,
        peer_endpoint: RamenEndpoint,
        peer_send_pad_root: RamenAbsolutePath,
        peer_receive_pad_root: RamenAbsolutePath,
    }

    impl RamenPeerConfigRecord {
        /// Assembles and validates one remote collaborator's configuration record for
        /// the Ramen Internet OTP-UDP tunnel.
        ///
        /// Project-context invariants enforced here:
        /// - A remote collaborator's destination IP cannot be unspecified (`0.0.0.0` or
        ///   `::`); wildcard addresses are valid only for `local_self_endpoint`.
        /// - The outbound send pad directory and inbound receive pad directory must be
        ///   strictly distinct paths so two directions never draw from the same OTP keystream.
        pub fn assemble_validated_peer_record(
            peer_name: RamenIdentityName,
            peer_display_name: RamenDisplayName,
            peer_collaborator_id: RamenCollaboratorId,
            peer_endpoint: RamenEndpoint,
            peer_send_pad_root: RamenAbsolutePath,
            peer_receive_pad_root: RamenAbsolutePath,
        ) -> Result<RamenPeerConfigRecord, RamenError> {
            peer_name.recheck_identity_name_integrity()?;
            peer_display_name.recheck_display_name_integrity()?;
            peer_collaborator_id.recheck_collaborator_id_integrity()?;
            let peer_addr = peer_endpoint.read_endpoint_socket_addr()?;
            if peer_addr.ip().is_unspecified() {
                #[cfg(debug_assertions)]
                eprintln!(
                    "RMN-{}: remote collaborator IP cannot be unspecified (0.0.0.0 or ::)",
                    RamenError::ConfigPeerIpCannotBeUnspecified.ramen_error_code()
                );
                return Err(RamenError::ConfigPeerIpCannotBeUnspecified);
            }
            if peer_send_pad_root.read_absolute_path_str()?
                == peer_receive_pad_root.read_absolute_path_str()?
            {
                return Err(RamenError::ConfigTxAndRxPadPathsIdentical);
            }
            Ok(RamenPeerConfigRecord {
                peer_name,
                peer_display_name,
                peer_collaborator_id,
                peer_endpoint,
                peer_send_pad_root,
                peer_receive_pad_root,
            })
        }

        pub fn borrow_peer_name(&self) -> &RamenIdentityName {
            &self.peer_name
        }

        pub fn borrow_peer_display_name(&self) -> &RamenDisplayName {
            &self.peer_display_name
        }

        pub fn read_peer_collaborator_id(&self) -> Result<RamenCollaboratorId, RamenError> {
            self.peer_collaborator_id
                .recheck_collaborator_id_integrity()?;
            Ok(self.peer_collaborator_id)
        }

        pub fn borrow_peer_endpoint(&self) -> &RamenEndpoint {
            &self.peer_endpoint
        }

        /// Borrows this peer's outbound SEND pad directory (`<self>_to_<peer>_pad`).
        pub fn borrow_peer_tx_pad_root(&self) -> &RamenAbsolutePath {
            &self.peer_send_pad_root
        }

        /// Borrows this peer's inbound RECEIVE pad directory (`<peer>_to_<self>_pad`).
        pub fn borrow_peer_rx_pad_root(&self) -> &RamenAbsolutePath {
            &self.peer_receive_pad_root
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Clone)]
    pub struct RamenPeerRoster {
        peer_slots: [Option<RamenPeerConfigRecord>; RAMEN_MAX_PEERS],
        peer_count: usize,
        peer_count_complement: usize,
    }

    impl RamenPeerRoster {
        pub fn create_empty_ramen_peer_roster() -> RamenPeerRoster {
            RamenPeerRoster {
                peer_slots: [const { None }; RAMEN_MAX_PEERS],
                peer_count: 0,
                peer_count_complement: !0usize,
            }
        }

        pub fn recheck_peer_roster_integrity(&self) -> Result<(), RamenError> {
            let count_ok: bool = (self.peer_count == !self.peer_count_complement)
                && self.peer_count <= RAMEN_MAX_PEERS;
            let slots_ok: bool = self
                .peer_slots
                .iter()
                .enumerate()
                .all(|(idx, slot)| (idx < self.peer_count) == slot.is_some());
            let intact: bool = count_ok && slots_ok;
            #[cfg(all(debug_assertions, not(test)))]
            debug_assert!(
                intact,
                "RMN-{}: recheck_peer_roster_integrity failed",
                RamenError::InternalPeerRosterIntegrityFailed.ramen_error_code()
            );
            if !intact {
                return Err(RamenError::InternalPeerRosterIntegrityFailed);
            }
            Ok(())
        }

        pub fn append_ramen_peer_record(
            &mut self,
            new_peer: RamenPeerConfigRecord,
        ) -> Result<(), RamenError> {
            self.recheck_peer_roster_integrity()?;
            let new_id: u8 = new_peer
                .read_peer_collaborator_id()?
                .read_collaborator_id_u8()?;
            for existing in self.peer_slots.iter().flatten() {
                if existing
                    .read_peer_collaborator_id()?
                    .read_collaborator_id_u8()?
                    == new_id
                {
                    return Err(RamenError::ConfigDuplicateCollaboratorId);
                }
            }
            let next_count: usize = match self.peer_count.checked_add(1) {
                Some(n) => n,
                None => return Err(RamenError::InternalPeerRosterFull),
            };
            let target_slot: &mut Option<RamenPeerConfigRecord> =
                match self.peer_slots.get_mut(self.peer_count) {
                    Some(slot) => slot,
                    None => return Err(RamenError::InternalPeerRosterFull),
                };
            *target_slot = Some(new_peer);
            self.peer_count = next_count;
            self.peer_count_complement = !next_count;
            Ok(())
        }

        pub fn read_ramen_peer_count(&self) -> Result<usize, RamenError> {
            self.recheck_peer_roster_integrity()?;
            Ok(self.peer_count)
        }

        pub fn borrow_peer_record_at_slot(
            &self,
            slot_index: usize,
        ) -> Result<&RamenPeerConfigRecord, RamenError> {
            self.recheck_peer_roster_integrity()?;
            match self.peer_slots.get(slot_index).and_then(|s| s.as_ref()) {
                Some(peer) => Ok(peer),
                None => Err(RamenError::SessionPeerSlotNotFound),
            }
        }

        pub fn find_peer_slot_by_collaborator_id(
            &self,
            sender_id: RamenCollaboratorId,
        ) -> Result<usize, RamenError> {
            self.recheck_peer_roster_integrity()?;
            let target_u8: u8 = sender_id.read_collaborator_id_u8()?;
            for (slot_index, slot) in self.peer_slots.iter().enumerate() {
                if let Some(peer) = slot
                    && peer
                        .read_peer_collaborator_id()?
                        .read_collaborator_id_u8()?
                        == target_u8
                {
                    return Ok(slot_index);
                }
            }
            Err(RamenError::PacketUnknownSenderId)
        }
    }

    #[cfg_attr(any(test, debug_assertions), derive(Debug))]
    #[derive(Clone)]
    pub struct RamenAppConfig {
        local_self_name: RamenIdentityName,
        local_self_display_name: RamenDisplayName,
        local_self_id: RamenCollaboratorId,
        local_self_endpoint: RamenEndpoint,
        tui_color_palette: RamenTuiColorPalette,
        remote_peer_roster: RamenPeerRoster,
    }

    impl RamenAppConfig {
        /// Assembles and validates the complete profile configuration, enforcing
        /// a uniform IP protocol family (all IPv6 or all IPv4) across the local
        /// endpoint and every configured collaborator.
        pub fn assemble_validated_app_config(
            local_self_name: RamenIdentityName,
            local_self_display_name: RamenDisplayName,
            local_self_id: RamenCollaboratorId,
            local_self_endpoint: RamenEndpoint,
            tui_color_palette: RamenTuiColorPalette,
            remote_peer_roster: RamenPeerRoster,
        ) -> Result<RamenAppConfig, RamenError> {
            local_self_name.recheck_identity_name_integrity()?;
            local_self_display_name.recheck_display_name_integrity()?;
            let _info_rgb = tui_color_palette.read_info_bar_fg_rgb()?;
            let _info_bg_rgb = tui_color_palette.read_info_bar_bg_rgb()?;
            let _text_rgb = tui_color_palette.read_lane_text_settled_rgb()?;
            let _input_rgb = tui_color_palette.read_input_bar_fg_rgb()?;
            let self_id_u8: u8 = local_self_id.read_collaborator_id_u8()?;
            let _addr = local_self_endpoint.read_endpoint_socket_addr()?;
            let local_family = local_self_endpoint.read_endpoint_ip_family()?;
            let peer_count: usize = remote_peer_roster.read_ramen_peer_count()?;
            if peer_count == 0 {
                return Err(RamenError::ConfigPeerCountInvalid);
            }
            for slot_index in 0..peer_count {
                let peer = remote_peer_roster.borrow_peer_record_at_slot(slot_index)?;
                if peer
                    .read_peer_collaborator_id()?
                    .read_collaborator_id_u8()?
                    == self_id_u8
                {
                    return Err(RamenError::ConfigDuplicateCollaboratorId);
                }
                if peer.borrow_peer_endpoint().read_endpoint_ip_family()? != local_family {
                    return Err(RamenError::ConfigMixedIpFamiliesNotAllowed);
                }
            }
            Ok(RamenAppConfig {
                local_self_name,
                local_self_display_name,
                local_self_id,
                local_self_endpoint,
                tui_color_palette,
                remote_peer_roster,
            })
        }

        pub fn borrow_local_self_name(&self) -> &RamenIdentityName {
            &self.local_self_name
        }

        pub fn borrow_local_self_display_name(&self) -> &RamenDisplayName {
            &self.local_self_display_name
        }

        pub fn read_local_self_id(&self) -> Result<RamenCollaboratorId, RamenError> {
            self.local_self_id.recheck_collaborator_id_integrity()?;
            Ok(self.local_self_id)
        }

        pub fn borrow_local_self_endpoint(&self) -> &RamenEndpoint {
            &self.local_self_endpoint
        }

        pub fn read_local_ip_protocol_family(&self) -> Result<RamenIpProtocolFamily, RamenError> {
            self.local_self_endpoint.read_endpoint_ip_family()
        }

        pub fn read_tui_color_palette(&self) -> Result<RamenTuiColorPalette, RamenError> {
            let info_c = self.tui_color_palette.read_info_bar_fg_rgb()?;
            let info_bg_c = self.tui_color_palette.read_info_bar_bg_rgb()?;
            let text_c = self.tui_color_palette.read_lane_text_settled_rgb()?;
            let input_c = self.tui_color_palette.read_input_bar_fg_rgb()?;
            RamenTuiColorPalette::assemble_validated_tui_palette(info_c, info_bg_c, text_c, input_c)
        }

        pub fn borrow_remote_peer_roster(&self) -> &RamenPeerRoster {
            &self.remote_peer_roster
        }
    }

    #[cfg(test)]
    #[allow(clippy::unwrap_used, clippy::indexing_slicing)]
    mod ramen_validated_types_corruption_tests {
        use super::*;

        #[test]
        fn rmn_read_collaborator_id_u8_catches_corrupt_complement_with_code_405() {
            let corrupt = RamenCollaboratorId {
                collaborator_id_byte: 3,
                collaborator_id_complement: 0,
            };
            let err = corrupt.read_collaborator_id_u8().unwrap_err();
            assert_eq!(err, RamenError::InternalCollaboratorIdIntegrityFailed);
            assert_eq!(err.ramen_error_code(), 405);
        }

        #[test]
        fn rmn_read_udp_port_u16_catches_zero_port_with_code_401() {
            let corrupt = RamenUdpPort {
                udp_port_value: 0,
                udp_port_complement: !0u16,
            };
            let err = corrupt.read_udp_port_u16().unwrap_err();
            assert_eq!(err, RamenError::InternalPortIntegrityFailed);
            assert_eq!(err.ramen_error_code(), 401);
        }

        #[test]
        fn rmn_read_ipv4_addr_catches_bitflip_with_code_402() {
            let valid = RamenIpv4Address::parse_ipv4_dotted_quad_text("127.0.0.1").unwrap();
            let corrupt = RamenIpv4Address {
                ipv4_bits_be: valid.ipv4_bits_be ^ 0x0000_0001,
                ipv4_bits_be_complement: valid.ipv4_bits_be_complement,
            };
            let err = corrupt.read_ipv4_addr().unwrap_err();
            assert_eq!(err, RamenError::InternalIpv4IntegrityFailed);
            assert_eq!(err.ramen_error_code(), 402);
        }

        #[test]
        fn rmn_read_ip_addr_catches_ipv6_bitflip_with_code_411() {
            let mut corrupt = RamenIpAddress::parse_ipv6_text("2001:db8::1").unwrap();
            corrupt.ip_octets[15] ^= 0x01;
            let err = corrupt.read_ip_addr().unwrap_err();
            assert_eq!(err, RamenError::InternalIpAddressIntegrityFailed);
            assert_eq!(err.ramen_error_code(), 411);
        }

        #[test]
        fn rmn_read_pad_index_bytes_catches_bitflip_with_code_406() {
            let mut corrupt = RamenPadLineIndex::from_pad_index_bytes([0, 0, 1, 2]);
            corrupt.pad_index_bytes[3] ^= 0x04;
            let err = corrupt.read_pad_index_bytes().unwrap_err();
            assert_eq!(err, RamenError::InternalPadIndexIntegrityFailed);
            assert_eq!(err.ramen_error_code(), 406);
        }

        #[test]
        fn rmn_read_identity_name_str_catches_corrupt_complement_with_code_403() {
            let mut corrupt = RamenIdentityName::parse_identity_name_text("alice").unwrap();
            corrupt.name_bytes[0] ^= 0x01;
            let err = corrupt.read_identity_name_str().unwrap_err();
            assert_eq!(err, RamenError::InternalIdentityNameIntegrityFailed);
            assert_eq!(err.ramen_error_code(), 403);
        }

        #[test]
        fn rmn_read_absolute_path_str_catches_corrupt_complement_with_code_404() {
            let mut corrupt = RamenAbsolutePath::parse_absolute_path_text("/tmp/ramen").unwrap();
            corrupt.path_len = 2;
            let err = corrupt.read_absolute_path_str().unwrap_err();
            assert_eq!(err, RamenError::InternalAbsolutePathIntegrityFailed);
            assert_eq!(err.ramen_error_code(), 404);
        }

        #[test]
        fn rmn_read_peer_roster_catches_corrupt_count_with_code_407() {
            let mut corrupt = RamenPeerRoster::create_empty_ramen_peer_roster();
            corrupt.peer_count = 3;
            let err = corrupt.read_ramen_peer_count().unwrap_err();
            assert_eq!(err, RamenError::InternalPeerRosterIntegrityFailed);
            assert_eq!(err.ramen_error_code(), 407);
        }

        #[test]
        fn rmn_read_display_name_str_catches_corrupt_complement_with_code_412() {
            let mut corrupt = RamenDisplayName::parse_display_name_text("麺").unwrap();
            corrupt.display_bytes[0] ^= 0x01;
            let err = corrupt.read_display_name_str().unwrap_err();
            assert_eq!(err, RamenError::InternalDisplayNameIntegrityFailed);
            assert_eq!(err.ramen_error_code(), 412);
        }

        #[test]
        fn rmn_read_rgb_channels_catches_corrupt_complement_with_code_413() {
            let mut corrupt = RamenRgbColor::from_rgb_channels(80, 215, 95);
            corrupt.green_channel ^= 0x01;
            let err = corrupt.read_rgb_channels().unwrap_err();
            assert_eq!(err, RamenError::InternalColorRgbIntegrityFailed);
            assert_eq!(err.ramen_error_code(), 413);
        }

        #[test]
        fn rmn_read_pad_size_spec_catches_corrupt_complement_with_code_414() {
            let mut corrupt =
                RamenPadSizeSpec::assemble_pad_size_from_hierarchy_counts(0, 0, 1).unwrap();
            corrupt.total_lines_u64 ^= 0x01;
            let err = corrupt.read_pad_size_total_lines().unwrap_err();
            assert_eq!(err, RamenError::InternalPadSizeSpecIntegrityFailed);
            assert_eq!(err.ramen_error_code(), 414);

            // Also verify non-page-multiple corruption is rejected even if complement matches.
            let non_multiple = RamenPadSizeSpec {
                total_lines_u64: 100,
                total_lines_u64_complement: !100u64,
            };
            let err_mult = non_multiple.read_pad_size_total_lines().unwrap_err();
            assert_eq!(err_mult, RamenError::InternalPadSizeSpecIntegrityFailed);
            assert_eq!(err_mult.ramen_error_code(), 414);
        }
    }
}

pub use ramen_validated_types::{
    RamenAbsolutePath, RamenAppConfig, RamenCollaboratorId, RamenDisplayName, RamenEndpoint,
    RamenIdentityName, RamenIpAddress, RamenIpProtocolFamily, RamenPadLineIndex, RamenPadSizeSpec,
    RamenPeerConfigRecord, RamenPeerRoster, RamenRgbColor, RamenTuiColorPalette, RamenUdpPort,
};

// =============================================================================
// PART 4: ZERO-HEAP TOML SCANNER (WITH DUPLICATE-KEY CHECK) & CONFIG LOADER
// =============================================================================

fn append_stack_bytes_checked(
    destination_buffer: &mut [u8],
    write_cursor: usize,
    source_bytes: &[u8],
    overflow_error: RamenError,
) -> Result<usize, RamenError> {
    let end_cursor: usize = match write_cursor.checked_add(source_bytes.len()) {
        Some(end) => end,
        None => return Err(overflow_error),
    };
    let window: &mut [u8] = match destination_buffer.get_mut(write_cursor..end_cursor) {
        Some(w) => w,
        None => return Err(overflow_error),
    };
    for (dst, &src) in window.iter_mut().zip(source_bytes.iter()) {
        *dst = src;
    }
    Ok(end_cursor)
}

mod ramen_toml_scanner {
    use super::{
        RAMEN_TOML_MAX_BYTES_SCANNED, RAMEN_TOML_MAX_LOOP_ITERATIONS, RAMEN_TOML_READ_CHUNK_BYTES,
        RamenAbsolutePath, RamenError,
    };
    use std::fs::File;
    use std::io::{ErrorKind, Read};

    #[derive(Copy, Clone, PartialEq, Eq)]
    enum RamenTomlScanState {
        AtLineStart,
        MatchingKey { matched_count: usize },
        AwaitingEquals,
        AwaitingValueStart,
        CopyingUnquotedValue,
        CopyingQuotedValue,
        AfterValue,
        SkippingToEndOfLine,
    }

    pub struct ScannedTomlFieldValue<const BUF_LEN: usize> {
        value_bytes: [u8; BUF_LEN],
        value_len: usize,
    }

    impl<const BUF_LEN: usize> ScannedTomlFieldValue<BUF_LEN> {
        pub fn read_scanned_toml_str(&self) -> Result<&str, RamenError> {
            let len_ok: bool = self.value_len <= BUF_LEN;
            let tail_ok: bool = self
                .value_bytes
                .iter()
                .skip(self.value_len)
                .all(|&b| b == 0);
            if !len_ok || !tail_ok {
                return Err(RamenError::TomlScannedValueCorrupt);
            }
            let slice: &[u8] = match self.value_bytes.get(..self.value_len) {
                Some(s) => s,
                None => return Err(RamenError::TomlScannedValueCorrupt),
            };
            std::str::from_utf8(slice).map_err(|_| RamenError::ConfigInvalidUtf8Value)
        }
    }

    /// Internal zero-heap streaming TOML scanner for `ramen.toml`.
    ///
    /// Scans the entire file up to `RAMEN_TOML_MAX_BYTES_SCANNED` so duplicate key
    /// definitions (`RMN-143`) are always detected even after the first match.
    /// When `key_is_required` is `false`, an absent key returns `Ok(None)` quietly
    /// without emitting a false-alarm debug `RMN-134` diagnostic (used for optional
    /// pad-path overrides in self-contained movable profiles).
    fn scan_toml_field_internal_no_heap<const BUF_LEN: usize>(
        config_path: &RamenAbsolutePath,
        target_key: &str,
        key_is_required: bool,
    ) -> Result<Option<ScannedTomlFieldValue<BUF_LEN>>, RamenError> {
        if BUF_LEN == 0 {
            return Err(RamenError::TomlOutputBufferZeroSized);
        }
        let key_bytes: &[u8] = target_key.as_bytes();
        if key_bytes.is_empty() {
            return Err(RamenError::TomlEmptyKey);
        }

        let path_str: &str = config_path.read_absolute_path_str()?;
        let mut file: File = match File::open(path_str) {
            Ok(f) => f,
            Err(_open_detail) => {
                #[cfg(debug_assertions)]
                eprintln!(
                    "RMN-{}: open config failed: {:?}",
                    RamenError::TomlFileOpenFailed.ramen_error_code(),
                    _open_detail.kind()
                );
                return Err(RamenError::TomlFileOpenFailed);
            }
        };

        let mut chunk_buf = [0u8; RAMEN_TOML_READ_CHUNK_BYTES];
        let mut out_buf = [0u8; BUF_LEN];
        let mut out_len: usize = 0;
        let mut found_first: bool = false;
        let mut state = RamenTomlScanState::AtLineStart;
        let mut total_bytes_scanned: u64 = 0;

        for _read_iter in 0..RAMEN_TOML_MAX_LOOP_ITERATIONS {
            let bytes_read: usize = match file.read(&mut chunk_buf) {
                Ok(n) => n,
                Err(io_err) => {
                    if io_err.kind() == ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(RamenError::TomlFileReadFailed);
                }
            };

            if bytes_read == 0 {
                return match state {
                    RamenTomlScanState::CopyingQuotedValue => {
                        Err(RamenError::TomlValueUnterminatedAtEof)
                    }
                    RamenTomlScanState::CopyingUnquotedValue
                    | RamenTomlScanState::AfterValue
                    | RamenTomlScanState::AwaitingValueStart => Ok(Some(ScannedTomlFieldValue {
                        value_bytes: out_buf,
                        value_len: out_len,
                    })),
                    RamenTomlScanState::AtLineStart
                    | RamenTomlScanState::MatchingKey { .. }
                    | RamenTomlScanState::AwaitingEquals
                    | RamenTomlScanState::SkippingToEndOfLine => {
                        if found_first {
                            Ok(Some(ScannedTomlFieldValue {
                                value_bytes: out_buf,
                                value_len: out_len,
                            }))
                        } else if key_is_required {
                            #[cfg(debug_assertions)]
                            eprintln!(
                                "RMN-{}: required key {:?} not found",
                                RamenError::TomlFieldNotFound.ramen_error_code(),
                                target_key
                            );
                            Err(RamenError::TomlFieldNotFound)
                        } else {
                            Ok(None)
                        }
                    }
                };
            }

            let read_u64: u64 =
                u64::try_from(bytes_read).map_err(|_| RamenError::TomlSafetyBudgetExhausted)?;
            total_bytes_scanned = match total_bytes_scanned.checked_add(read_u64) {
                Some(total) if total <= RAMEN_TOML_MAX_BYTES_SCANNED => total,
                _ => return Err(RamenError::TomlSafetyBudgetExhausted),
            };

            let chunk_slice: &[u8] = match chunk_buf.get(..bytes_read) {
                Some(s) => s,
                None => return Err(RamenError::TomlReadCountExceedsChunk),
            };

            for &byte in chunk_slice.iter() {
                let mut store_byte: bool = false;
                match state {
                    RamenTomlScanState::AtLineStart => match byte {
                        b' ' | b'\t' | b'\r' | b'\n' => {}
                        b'#' => state = RamenTomlScanState::SkippingToEndOfLine,
                        first => {
                            if key_bytes.first() == Some(&first) {
                                state = if key_bytes.len() == 1 {
                                    RamenTomlScanState::AwaitingEquals
                                } else {
                                    RamenTomlScanState::MatchingKey { matched_count: 1 }
                                };
                            } else {
                                state = RamenTomlScanState::SkippingToEndOfLine;
                            }
                        }
                    },
                    RamenTomlScanState::MatchingKey { matched_count } => {
                        match key_bytes.get(matched_count) {
                            Some(&expected) if byte == expected => {
                                let next_matched: usize = match matched_count.checked_add(1) {
                                    Some(n) => n,
                                    None => return Err(RamenError::TomlScannerCounterOverflow),
                                };
                                state = if next_matched == key_bytes.len() {
                                    RamenTomlScanState::AwaitingEquals
                                } else {
                                    RamenTomlScanState::MatchingKey {
                                        matched_count: next_matched,
                                    }
                                };
                            }
                            _ => {
                                state = if byte == b'\n' {
                                    RamenTomlScanState::AtLineStart
                                } else {
                                    RamenTomlScanState::SkippingToEndOfLine
                                };
                            }
                        }
                    }
                    RamenTomlScanState::AwaitingEquals => match byte {
                        b' ' | b'\t' => {}
                        b'=' => {
                            if found_first {
                                #[cfg(debug_assertions)]
                                eprintln!(
                                    "RMN-{}: duplicate key {:?}",
                                    RamenError::TomlDuplicateKeyDetected.ramen_error_code(),
                                    target_key
                                );
                                return Err(RamenError::TomlDuplicateKeyDetected);
                            }
                            state = RamenTomlScanState::AwaitingValueStart;
                        }
                        b'\n' => state = RamenTomlScanState::AtLineStart,
                        _ => state = RamenTomlScanState::SkippingToEndOfLine,
                    },
                    RamenTomlScanState::AwaitingValueStart => match byte {
                        b' ' | b'\t' => {}
                        b'"' => state = RamenTomlScanState::CopyingQuotedValue,
                        b'\n' => {
                            found_first = true;
                            state = RamenTomlScanState::AtLineStart;
                        }
                        b'\r' | b'#' => {
                            found_first = true;
                            state = RamenTomlScanState::SkippingToEndOfLine;
                        }
                        _ => {
                            store_byte = true;
                            state = RamenTomlScanState::CopyingUnquotedValue;
                        }
                    },
                    RamenTomlScanState::CopyingUnquotedValue => match byte {
                        b'\n' => {
                            found_first = true;
                            state = RamenTomlScanState::AtLineStart;
                        }
                        b'\r' | b'#' => {
                            found_first = true;
                            state = RamenTomlScanState::SkippingToEndOfLine;
                        }
                        b' ' | b'\t' => state = RamenTomlScanState::AfterValue,
                        _ => store_byte = true,
                    },
                    RamenTomlScanState::CopyingQuotedValue => match byte {
                        b'"' => state = RamenTomlScanState::AfterValue,
                        b'\n' | b'\r' => return Err(RamenError::TomlQuotedValueContainsLineBreak),
                        _ => store_byte = true,
                    },
                    RamenTomlScanState::AfterValue => match byte {
                        b' ' | b'\t' => {}
                        b'\n' => {
                            found_first = true;
                            state = RamenTomlScanState::AtLineStart;
                        }
                        b'\r' | b'#' => {
                            found_first = true;
                            state = RamenTomlScanState::SkippingToEndOfLine;
                        }
                        _ => return Err(RamenError::TomlUnexpectedTextAfterValue),
                    },
                    RamenTomlScanState::SkippingToEndOfLine => {
                        if byte == b'\n' {
                            state = RamenTomlScanState::AtLineStart;
                        }
                    }
                }

                if store_byte {
                    match out_buf.get_mut(out_len) {
                        Some(slot) => *slot = byte,
                        None => return Err(RamenError::TomlValueExceedsOutputBuffer),
                    }
                    out_len = match out_len.checked_add(1) {
                        Some(next) => next,
                        None => return Err(RamenError::TomlValueExceedsOutputBuffer),
                    };
                }
            }
        }

        Err(RamenError::TomlSafetyBudgetExhausted)
    }

    /// Scans `config_path` to EOF for a required `target_key`, returning
    /// `Err(RamenError::TomlFieldNotFound)` if absent and
    /// `Err(RamenError::TomlDuplicateKeyDetected)` if defined more than once.
    pub fn scan_unique_toml_field_no_heap<const BUF_LEN: usize>(
        config_path: &RamenAbsolutePath,
        target_key: &str,
    ) -> Result<ScannedTomlFieldValue<BUF_LEN>, RamenError> {
        match scan_toml_field_internal_no_heap(config_path, target_key, true)? {
            Some(value) => Ok(value),
            None => Err(RamenError::TomlFieldNotFound),
        }
    }

    /// Scans `config_path` to EOF for an optional override key (such as
    /// `peer_N_send_pad` or `peer_N_receive_pad`). Returns `Ok(None)` silently
    /// when absent while still enforcing syntax validity and duplicate-key rejection.
    pub fn scan_optional_unique_toml_field_no_heap<const BUF_LEN: usize>(
        config_path: &RamenAbsolutePath,
        target_key: &str,
    ) -> Result<Option<ScannedTomlFieldValue<BUF_LEN>>, RamenError> {
        scan_toml_field_internal_no_heap(config_path, target_key, false)
    }
}

use ramen_toml_scanner::{
    ScannedTomlFieldValue, scan_optional_unique_toml_field_no_heap, scan_unique_toml_field_no_heap,
};

/// Joins an absolute base path and ordered relative segments into a validated
/// `RamenAbsolutePath` without heap allocation.
fn join_absolute_path_segments_no_heap(
    base_path_str: &str,
    segments: &[&str],
) -> Result<RamenAbsolutePath, RamenError> {
    let trimmed_base: &str = if base_path_str == "/" {
        "/"
    } else {
        base_path_str.trim_end_matches('/')
    };
    let base_bytes: &[u8] = trimmed_base.as_bytes();
    if base_bytes.first() != Some(&b'/') {
        return Err(RamenError::ConfigPathNotAbsolute);
    }

    let mut path_buf = [0u8; RAMEN_ABSOLUTE_PATH_MAX_BYTES];
    let mut cursor: usize =
        append_stack_bytes_checked(&mut path_buf, 0, base_bytes, RamenError::ConfigPathTooLong)?;

    for &segment in segments.iter() {
        if segment.is_empty() {
            continue;
        }
        let needs_slash: bool =
            cursor == 0 || path_buf.get(cursor.saturating_sub(1)) != Some(&b'/');
        if needs_slash {
            cursor = append_stack_bytes_checked(
                &mut path_buf,
                cursor,
                b"/",
                RamenError::ConfigPathTooLong,
            )?;
        }
        cursor = append_stack_bytes_checked(
            &mut path_buf,
            cursor,
            segment.as_bytes(),
            RamenError::ConfigPathTooLong,
        )?;
    }

    let joined_str: &str = path_buf
        .get(..cursor)
        .and_then(|s| std::str::from_utf8(s).ok())
        .ok_or(RamenError::ConfigInvalidUtf8Value)?;
    RamenAbsolutePath::parse_absolute_path_text(joined_str)
}

/// Joins `<name_a>_to_<name_b>_pad` into a fixed stack buffer (zero heap).
fn build_directional_pad_folder_name<'a>(
    sender_name: &str,
    receiver_name: &str,
    name_buf: &'a mut [u8; RAMEN_IDENTITY_NAME_MAX_BYTES * 2 + 8],
) -> Result<&'a str, RamenError> {
    let c = append_stack_bytes_checked(
        name_buf,
        0,
        sender_name.as_bytes(),
        RamenError::ConfigPathTooLong,
    )?;
    let c = append_stack_bytes_checked(name_buf, c, b"_to_", RamenError::ConfigPathTooLong)?;
    let c = append_stack_bytes_checked(
        name_buf,
        c,
        receiver_name.as_bytes(),
        RamenError::ConfigPathTooLong,
    )?;
    let c = append_stack_bytes_checked(name_buf, c, b"_pad", RamenError::ConfigPathTooLong)?;
    name_buf
        .get(..c)
        .and_then(|s| std::str::from_utf8(s).ok())
        .ok_or(RamenError::ConfigInvalidUtf8Value)
}

/// Resolves the parent directory of the running executable as `RamenAbsolutePath`.
pub fn resolve_executable_parent_directory() -> Result<RamenAbsolutePath, RamenError> {
    let exe_path = std::env::current_exe().map_err(|_| RamenError::ConfigExePathFailed)?;
    let parent_str: &str = exe_path
        .parent()
        .and_then(|p| p.to_str())
        .ok_or(RamenError::ConfigExePathFailed)?;
    RamenAbsolutePath::parse_absolute_path_text(parent_str)
}

/// Resolves the current working directory as `RamenAbsolutePath`.
pub fn resolve_current_working_directory() -> Result<RamenAbsolutePath, RamenError> {
    let cwd_path = std::env::current_dir().map_err(|_| RamenError::ConfigExePathFailed)?;
    let cwd_str: &str = cwd_path.to_str().ok_or(RamenError::ConfigExePathFailed)?;
    RamenAbsolutePath::parse_absolute_path_text(cwd_str)
}

/// Builds the absolute path `<profile_dir>/ramen.toml` for a self-contained
/// local-user profile.
///
/// Project context: every Ramen local-user profile keeps its configuration file
/// (`ramen.toml`) alongside its directional One-Time Pad trees so a user can move
/// an entire profile directory across machines or into `<executable_dir>/profiles/local_users/`
/// without breaking pad resolution.
pub fn build_profile_config_toml_path(
    profile_dir: &RamenAbsolutePath,
) -> Result<RamenAbsolutePath, RamenError> {
    join_absolute_path_segments_no_heap(
        profile_dir.read_absolute_path_str()?,
        &[RAMEN_DEFAULT_CONFIG_FILE_NAME],
    )
}

/// Builds the canonical outbound SEND pad directory path:
/// `<profile_dir>/<self_name>_to_<peer_name>_pad`.
///
/// Project context: in Ramen's asymmetric OTP-UDP protocol, the local user burns
/// each 128-byte pad line in this directory immediately before transmitting an
/// Internet UDP datagram to `peer_name`. Keeping send and receive directories
/// strictly separated prevents catastrophic OTP keystream reuse.
pub fn build_canonical_send_pad_path(
    profile_dir: &RamenAbsolutePath,
    self_name: &RamenIdentityName,
    peer_name: &RamenIdentityName,
) -> Result<RamenAbsolutePath, RamenError> {
    let mut folder_buf = [0u8; RAMEN_IDENTITY_NAME_MAX_BYTES * 2 + 8];
    let folder = build_directional_pad_folder_name(
        self_name.read_identity_name_str()?,
        peer_name.read_identity_name_str()?,
        &mut folder_buf,
    )?;
    join_absolute_path_segments_no_heap(profile_dir.read_absolute_path_str()?, &[folder])
}

/// Builds the canonical inbound RECEIVE pad directory path:
/// `<profile_dir>/remote_collab/<peer_name>/<peer_name>_to_<self_name>_pad`.
///
/// Project context: this directory holds the pad lines generated by `peer_name`
/// and delivered out-of-band before launching the Internet UDP tunnel. Each line
/// is read non-destructively for Poly1305 authentication and securely zero-wiped
/// only after authentication succeeds (preventing spoofed-packet pad-exhaustion DoS).
pub fn build_canonical_receive_pad_path(
    profile_dir: &RamenAbsolutePath,
    self_name: &RamenIdentityName,
    peer_name: &RamenIdentityName,
) -> Result<RamenAbsolutePath, RamenError> {
    let peer_str = peer_name.read_identity_name_str()?;
    let mut folder_buf = [0u8; RAMEN_IDENTITY_NAME_MAX_BYTES * 2 + 8];
    let folder = build_directional_pad_folder_name(
        peer_str,
        self_name.read_identity_name_str()?,
        &mut folder_buf,
    )?;
    join_absolute_path_segments_no_heap(
        profile_dir.read_absolute_path_str()?,
        &[RAMEN_REMOTE_COLLAB_DIR_NAME, peer_str, folder],
    )
}

/// Builds the canonical out-of-band handoff copy path inside `share/`:
/// `<profile_dir>/share/<peer_name>/remote_collab/<self_name>/<self_name>_to_<peer_name>_pad`.
///
/// Project context: during `--setup`, Ramen generates a byte-identical copy of the
/// local user's outbound send pad in this directory so the user can hand it to
/// `peer_name` (whose own profile expects `remote_collab/<self_name>/...`). On boot,
/// `<profile_dir>/share/` is automatically zero-overwritten and deleted before any
/// UDP socket is bound so duplicate OTP material does not linger on disk.
pub fn build_canonical_share_pad_path(
    profile_dir: &RamenAbsolutePath,
    self_name: &RamenIdentityName,
    peer_name: &RamenIdentityName,
) -> Result<RamenAbsolutePath, RamenError> {
    let self_str = self_name.read_identity_name_str()?;
    let peer_str = peer_name.read_identity_name_str()?;
    let mut folder_buf = [0u8; RAMEN_IDENTITY_NAME_MAX_BYTES * 2 + 8];
    let folder = build_directional_pad_folder_name(self_str, peer_str, &mut folder_buf)?;
    join_absolute_path_segments_no_heap(
        profile_dir.read_absolute_path_str()?,
        &[
            RAMEN_SHARE_DIR_NAME,
            peer_str,
            RAMEN_REMOTE_COLLAB_DIR_NAME,
            self_str,
            folder,
        ],
    )
}

/// Control signal returned by the caller's visitor callback during a streaming
/// `ramen.toml` directory walk.
#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum RamenProfileWalkAction {
    ContinueWalk,
    StopWalk,
}

/// Zero-heap summary returned by `walk_profile_directories_streaming`.
///
/// Project context: replaces the former 64-slot pre-allocated profile list
/// (`~39.4 KiB`) with a single `Option<RamenAbsolutePath>` (`536 B`) plus a
/// count. When exactly one `ramen.toml` is found, the caller boots directly
/// from `borrow_first_discovered_profile_dir()` without running a second pass.
#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Clone, PartialEq, Eq)]
pub struct RamenProfileWalkSummary {
    discovered_profile_count: usize,
    first_discovered_profile_dir: Option<RamenAbsolutePath>,
}

impl RamenProfileWalkSummary {
    /// Returns the number of valid non-symlink profile directories found.
    pub fn read_walk_discovered_profile_count(&self) -> usize {
        self.discovered_profile_count
    }

    /// Borrows the first discovered profile directory, if at least one was found.
    pub fn borrow_first_discovered_profile_dir(&self) -> Option<&RamenAbsolutePath> {
        self.first_discovered_profile_dir.as_ref()
    }
}

fn should_skip_profile_walk_directory_name(dir_name: &str) -> bool {
    dir_name.starts_with('.')
        || dir_name == RAMEN_REMOTE_COLLAB_DIR_NAME
        || dir_name == RAMEN_SHARE_DIR_NAME
        || dir_name == "target"
        || dir_name.ends_with("_pad")
        || dir_name.starts_with("padnest_")
}

fn directory_contains_regular_ramen_toml(
    candidate_dir: &RamenAbsolutePath,
) -> Result<bool, RamenError> {
    let toml_path = build_profile_config_toml_path(candidate_dir)?;
    let toml_str = toml_path.read_absolute_path_str()?;
    match fs::symlink_metadata(toml_str) {
        Ok(meta) => Ok(!meta.file_type().is_symlink() && meta.file_type().is_file()),
        Err(_) => Ok(false),
    }
}

/// Bounded, iterative, symlink-safe streaming walk from `search_root` to find
/// directories containing a regular, non-symlink `ramen.toml` file.
///
/// Project context:
/// - Handles both direct profile directories (depth 0: `<search_root>/ramen.toml`)
///   and parent folders (such as `<executable_parent>/profiles` or `--user-profile <dir>`)
///   with one zero-heap traversal (~1.3 KiB traversal stack; no pre-allocated list).
/// - Once a directory contains `ramen.toml`, it is reported to `on_profile_found`
///   with a 1-based index and pruned so the walker never descends into that profile's
///   one-time pad trees, `remote_collab/`, or `share/`.
/// - Skips symlinks, hidden directories (such as `.git`), `target`, `remote_collab`,
///   `share`, `*_pad`, and `padnest_*`, and enforces strict depth
///   (`RAMEN_PROFILE_WALK_MAX_DEPTH`) and step (`RAMEN_PROFILE_WALK_MAX_STEPS`) bounds.
pub fn walk_profile_directories_streaming<F>(
    search_root: &RamenAbsolutePath,
    mut on_profile_found: F,
) -> Result<RamenProfileWalkSummary, RamenError>
where
    F: FnMut(usize, &RamenAbsolutePath) -> Result<RamenProfileWalkAction, RamenError>,
{
    struct ProfileWalkStackFrame {
        dir_entries: ReadDir,
        dir_path_bytes: [u8; RAMEN_ABSOLUTE_PATH_MAX_BYTES],
        dir_path_len: usize,
    }

    let root_str = search_root.read_absolute_path_str()?;
    match fs::symlink_metadata(root_str) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                #[cfg(debug_assertions)]
                eprintln!(
                    "RMN-{}: walk_profile_directories_streaming: search_root is not a regular directory",
                    RamenError::ProfileNotFound.ramen_error_code()
                );
                return Err(RamenError::ProfileNotFound);
            }
        }
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => {
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: walk_profile_directories_streaming: search_root not found",
                RamenError::ProfileNotFound.ramen_error_code()
            );
            return Err(RamenError::ProfileNotFound);
        }
        Err(_io_err) => {
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: walk_profile_directories_streaming: metadata failed: {:?}",
                RamenError::ProfileDirectoryReadFailed.ramen_error_code(),
                _io_err.kind()
            );
            return Err(RamenError::ProfileDirectoryReadFailed);
        }
    }

    // Depth 0: if search_root itself directly contains ramen.toml, report it and prune.
    if directory_contains_regular_ramen_toml(search_root)? {
        let _action = on_profile_found(1, search_root)?;
        return Ok(RamenProfileWalkSummary {
            discovered_profile_count: 1,
            first_discovered_profile_dir: Some(search_root.clone()),
        });
    }

    let root_rd = match fs::read_dir(root_str) {
        Ok(rd) => rd,
        Err(_io_err) => {
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: walk_profile_directories_streaming: read_dir failed: {:?}",
                RamenError::ProfileDirectoryReadFailed.ramen_error_code(),
                _io_err.kind()
            );
            return Err(RamenError::ProfileDirectoryReadFailed);
        }
    };
    let mut root_buf = [0u8; RAMEN_ABSOLUTE_PATH_MAX_BYTES];
    let root_len = append_stack_bytes_checked(
        &mut root_buf,
        0,
        root_str.as_bytes(),
        RamenError::ConfigPathTooLong,
    )?;

    let mut dir_stack: [Option<ProfileWalkStackFrame>; RAMEN_PROFILE_WALK_MAX_DEPTH] =
        [const { None }; RAMEN_PROFILE_WALK_MAX_DEPTH];
    if let Some(slot0) = dir_stack.get_mut(0) {
        *slot0 = Some(ProfileWalkStackFrame {
            dir_entries: root_rd,
            dir_path_bytes: root_buf,
            dir_path_len: root_len,
        });
    }
    let mut stack_depth: usize = 1;
    let mut discovered_count: usize = 0;
    let mut first_discovered: Option<RamenAbsolutePath> = None;

    for _step in 0..RAMEN_PROFILE_WALK_MAX_STEPS {
        if stack_depth == 0 {
            return Ok(RamenProfileWalkSummary {
                discovered_profile_count: discovered_count,
                first_discovered_profile_dir: first_discovered,
            });
        }

        let top_idx = stack_depth
            .checked_sub(1)
            .ok_or(RamenError::ProfileDirectoryReadFailed)?;
        let (next_entry_opt, parent_buf, parent_len) = {
            let frame = dir_stack
                .get_mut(top_idx)
                .and_then(|s| s.as_mut())
                .ok_or(RamenError::ProfileDirectoryReadFailed)?;
            (
                frame.dir_entries.next(),
                frame.dir_path_bytes,
                frame.dir_path_len,
            )
        };

        let Some(entry_res) = next_entry_opt else {
            if let Some(slot) = dir_stack.get_mut(top_idx) {
                *slot = None;
            }
            stack_depth = top_idx;
            continue;
        };

        let Ok(entry) = entry_res else {
            continue;
        };
        let Ok(entry_ft) = entry.file_type() else {
            continue;
        };
        if entry_ft.is_symlink() || !entry_ft.is_dir() {
            continue;
        }

        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if should_skip_profile_walk_directory_name(name_str) {
            continue;
        }

        let Some(parent_str) = parent_buf
            .get(..parent_len)
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
        else {
            continue;
        };
        let Ok(child_dir) = join_absolute_path_segments_no_heap(parent_str, &[name_str]) else {
            continue;
        };
        let Ok(child_str) = child_dir.read_absolute_path_str() else {
            continue;
        };

        // Re-verify via symlink_metadata to guard against symlink swaps.
        let Ok(child_meta) = fs::symlink_metadata(child_str) else {
            continue;
        };
        if child_meta.file_type().is_symlink() || !child_meta.file_type().is_dir() {
            continue;
        }

        if matches!(directory_contains_regular_ramen_toml(&child_dir), Ok(true)) {
            discovered_count = discovered_count
                .checked_add(1)
                .ok_or(RamenError::ProfileDirectoryReadFailed)?;
            if discovered_count == 1 {
                first_discovered = Some(child_dir.clone());
            }
            match on_profile_found(discovered_count, &child_dir)? {
                RamenProfileWalkAction::ContinueWalk => continue,
                RamenProfileWalkAction::StopWalk => {
                    return Ok(RamenProfileWalkSummary {
                        discovered_profile_count: discovered_count,
                        first_discovered_profile_dir: first_discovered,
                    });
                }
            }
        }

        if stack_depth < RAMEN_PROFILE_WALK_MAX_DEPTH {
            let Ok(child_rd) = fs::read_dir(child_str) else {
                continue;
            };
            let mut child_buf = [0u8; RAMEN_ABSOLUTE_PATH_MAX_BYTES];
            let Ok(child_len) = append_stack_bytes_checked(
                &mut child_buf,
                0,
                child_str.as_bytes(),
                RamenError::ConfigPathTooLong,
            ) else {
                continue;
            };
            if let Some(next_slot) = dir_stack.get_mut(stack_depth) {
                *next_slot = Some(ProfileWalkStackFrame {
                    dir_entries: child_rd,
                    dir_path_bytes: child_buf,
                    dir_path_len: child_len,
                });
                stack_depth = stack_depth
                    .checked_add(1)
                    .ok_or(RamenError::ProfileDirectoryReadFailed)?;
            }
        }
    }

    #[cfg(debug_assertions)]
    eprintln!(
        "RMN-{}: walk_profile_directories_streaming: step budget exhausted ({} steps)",
        RamenError::ProfileDirectoryReadFailed.ramen_error_code(),
        RAMEN_PROFILE_WALK_MAX_STEPS
    );
    Err(RamenError::ProfileDirectoryReadFailed)
}

/// Pass 2 of the two-pass streaming profile selector: walks `search_root` with the
/// exact same bounded traversal as `walk_profile_directories_streaming`, stops
/// immediately at `one_based_selection`, and returns that single `RamenAbsolutePath`.
pub fn select_nth_profile_directory_from_walk(
    search_root: &RamenAbsolutePath,
    one_based_selection: usize,
) -> Result<RamenAbsolutePath, RamenError> {
    if one_based_selection == 0 {
        #[cfg(debug_assertions)]
        eprintln!(
            "RMN-{}: select_nth_profile_directory_from_walk: selection 0 is invalid",
            RamenError::ProfileSelectionInvalid.ramen_error_code()
        );
        return Err(RamenError::ProfileSelectionInvalid);
    }

    let mut selected_profile_dir: Option<RamenAbsolutePath> = None;
    let _summary =
        walk_profile_directories_streaming(search_root, |one_based_idx, profile_dir| {
            if one_based_idx == one_based_selection {
                selected_profile_dir = Some(profile_dir.clone());
                return Ok(RamenProfileWalkAction::StopWalk);
            }
            Ok(RamenProfileWalkAction::ContinueWalk)
        })?;

    match selected_profile_dir {
        Some(dir) => Ok(dir),
        None => {
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: select_nth_profile_directory_from_walk: selection {} out of range",
                RamenError::ProfileSelectionInvalid.ramen_error_code(),
                one_based_selection
            );
            Err(RamenError::ProfileSelectionInvalid)
        }
    }
}

fn build_peer_toml_key_in_buffer<'a>(
    peer_num_1based: usize,
    suffix_bytes: &[u8],
    key_buffer: &'a mut [u8; RAMEN_TOML_KEY_MAX_BYTES],
) -> Result<&'a str, RamenError> {
    if !(1..=RAMEN_MAX_PEERS).contains(&peer_num_1based) {
        return Err(RamenError::InternalTomlKeyBuildFailed);
    }
    let digit_byte: &u8 = RAMEN_DECIMAL_DIGITS
        .get(peer_num_1based)
        .ok_or(RamenError::InternalTomlKeyBuildFailed)?;
    let c = append_stack_bytes_checked(
        key_buffer,
        0,
        b"peer_",
        RamenError::InternalTomlKeyBuildFailed,
    )?;
    let c = append_stack_bytes_checked(
        key_buffer,
        c,
        std::slice::from_ref(digit_byte),
        RamenError::InternalTomlKeyBuildFailed,
    )?;
    let c =
        append_stack_bytes_checked(key_buffer, c, b"_", RamenError::InternalTomlKeyBuildFailed)?;
    let c = append_stack_bytes_checked(
        key_buffer,
        c,
        suffix_bytes,
        RamenError::InternalTomlKeyBuildFailed,
    )?;
    key_buffer
        .get(..c)
        .and_then(|s| std::str::from_utf8(s).ok())
        .ok_or(RamenError::InternalTomlKeyBuildFailed)
}

/// Builds the default append-only error log path `<executable_parent>/ramen_error.log`.
pub fn build_default_error_log_path() -> Result<RamenAbsolutePath, RamenError> {
    let exe_parent = resolve_executable_parent_directory()?;
    join_absolute_path_segments_no_heap(
        exe_parent.read_absolute_path_str()?,
        &[RAMEN_ERROR_LOG_FILE_NAME],
    )
}

fn format_u64_decimal_no_heap(value: u64, digit_buffer: &mut [u8; 20]) -> Result<&str, RamenError> {
    let mut remaining: u64 = value;
    let mut write_start: usize = 20;
    for _slot in 0..20 {
        let digit_u64: u64 = match remaining.checked_rem(10) {
            Some(d) => d,
            None => return Err(RamenError::InternalErrorCodeRenderFailed),
        };
        remaining = match remaining.checked_div(10) {
            Some(q) => q,
            None => return Err(RamenError::InternalErrorCodeRenderFailed),
        };
        write_start = match write_start.checked_sub(1) {
            Some(idx) => idx,
            None => return Err(RamenError::InternalErrorCodeRenderFailed),
        };
        let digit_idx: usize =
            usize::try_from(digit_u64).map_err(|_| RamenError::InternalErrorCodeRenderFailed)?;
        let ascii_digit: u8 = match RAMEN_DECIMAL_DIGITS.get(digit_idx) {
            Some(&b) => b,
            None => return Err(RamenError::InternalErrorCodeRenderFailed),
        };
        match digit_buffer.get_mut(write_start) {
            Some(slot) => *slot = ascii_digit,
            None => return Err(RamenError::InternalErrorCodeRenderFailed),
        }
        if remaining == 0 {
            break;
        }
    }
    let slice: &[u8] = match digit_buffer.get(write_start..) {
        Some(s) => s,
        None => return Err(RamenError::InternalErrorCodeRenderFailed),
    };
    std::str::from_utf8(slice).map_err(|_| RamenError::InternalErrorCodeRenderFailed)
}

/// Appends one error entry to `ramen_error.log` without heap allocation.
///
/// - Production-release mode writes strictly `<unix_secs> RMN-<code>\n` (no personally
///   identifiable information, no IP addresses, no paths).
/// - Debug mode appends `_debug_context` on the same line for network troubleshooting
///   while the raw terminal screen is active.
/// - Refuses to open symlinks so a stray symlink in the executable directory cannot be
///   overwritten.
pub fn append_ramen_error_log_entry(
    log_path: &RamenAbsolutePath,
    error: RamenError,
    _debug_context: &str,
) -> Result<(), RamenError> {
    let path_str: &str = log_path.read_absolute_path_str()?;
    match fs::symlink_metadata(path_str) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(RamenError::ErrorLogWriteFailed);
            }
        }
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => {}
        Err(_) => return Err(RamenError::ErrorLogWriteFailed),
    }

    let unix_secs: u64 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut ts_buf: [u8; 20] = [0u8; 20];
    let ts_str: &str = format_u64_decimal_no_heap(unix_secs, &mut ts_buf)?;
    let mut code_buf: [u8; RAMEN_ERROR_CODE_MAX_DIGITS] = [0u8; RAMEN_ERROR_CODE_MAX_DIGITS];
    let code_str: &str = error.render_ramen_error_code_decimal(&mut code_buf)?;

    let mut line_buf: [u8; 256] = [0u8; 256];
    let mut cursor: usize = append_stack_bytes_checked(
        &mut line_buf,
        0,
        ts_str.as_bytes(),
        RamenError::ErrorLogWriteFailed,
    )?;
    cursor = append_stack_bytes_checked(
        &mut line_buf,
        cursor,
        b" RMN-",
        RamenError::ErrorLogWriteFailed,
    )?;
    cursor = append_stack_bytes_checked(
        &mut line_buf,
        cursor,
        code_str.as_bytes(),
        RamenError::ErrorLogWriteFailed,
    )?;

    #[cfg(debug_assertions)]
    if !_debug_context.is_empty()
        && let Ok(next_c) =
            append_stack_bytes_checked(&mut line_buf, cursor, b" ", RamenError::ErrorLogWriteFailed)
    {
        cursor = next_c;
        for &b in _debug_context.as_bytes().iter() {
            if cursor >= 255 {
                break;
            }
            let safe_byte: u8 = if b == b'\r' || b == b'\n' { b' ' } else { b };
            if let Some(slot) = line_buf.get_mut(cursor) {
                *slot = safe_byte;
                cursor = cursor.saturating_add(1);
            } else {
                break;
            }
        }
    }

    cursor = append_stack_bytes_checked(
        &mut line_buf,
        cursor,
        b"\n",
        RamenError::ErrorLogWriteFailed,
    )?;
    let line_slice: &[u8] = line_buf
        .get(..cursor)
        .ok_or(RamenError::ErrorLogWriteFailed)?;

    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path_str)
        .map_err(|_| RamenError::ErrorLogWriteFailed)?;
    if file.write_all(line_slice).is_err() {
        return Err(RamenError::ErrorLogWriteFailed);
    }
    Ok(())
}

/// Loads and validates `RamenAppConfig` from an absolute `ramen.toml` path.
///
/// Supports uniform `ip_type = "ipv6"` (reading `self_ip6` / `peer_N_ip6`) and
/// `ip_type = "ipv4"` (reading `self_ip4` / `peer_N_ip4`; default if `ip_type` is omitted).
///
/// Pad paths are derived canonically from the profile directory containing `ramen.toml`:
/// - Send pad:    `<profile_dir>/<self_name>_to_<peer_name>_pad`
/// - Receive pad: `<profile_dir>/remote_collab/<peer_name>/<peer_name>_to_<self_name>_pad`
///
/// If explicit `peer_N_send_pad` or `peer_N_receive_pad` keys are present in `ramen.toml`,
/// they override the derived path (while still rejecting duplicate keys).
pub fn load_ramen_app_config_from_toml(
    config_path: &RamenAbsolutePath,
) -> Result<RamenAppConfig, RamenError> {
    let profile_dir_str: &str = Path::new(config_path.read_absolute_path_str()?)
        .parent()
        .and_then(|p| p.to_str())
        .ok_or(RamenError::ConfigPathNotAbsolute)?;
    let profile_dir = RamenAbsolutePath::parse_absolute_path_text(profile_dir_str)?;

    let ip_family: RamenIpProtocolFamily =
        match scan_optional_unique_toml_field_no_heap::<16>(config_path, "ip_type")? {
            Some(raw_type) => {
                RamenIpProtocolFamily::parse_ip_type_text(raw_type.read_scanned_toml_str()?)?
            }
            None => RamenIpProtocolFamily::Ipv4,
        };
    let (self_ip_key, peer_ip_suffix): (&str, &[u8]) = match ip_family {
        RamenIpProtocolFamily::Ipv4 => ("self_ip4", b"ip4"),
        RamenIpProtocolFamily::Ipv6 => ("self_ip6", b"ip6"),
    };

    let self_name_raw: ScannedTomlFieldValue<RAMEN_IDENTITY_NAME_MAX_BYTES> =
        scan_unique_toml_field_no_heap(config_path, "self_name")?;
    let self_name =
        RamenIdentityName::parse_identity_name_text(self_name_raw.read_scanned_toml_str()?)?;

    let self_display_name: RamenDisplayName = match scan_optional_unique_toml_field_no_heap::<
        RAMEN_DISPLAY_NAME_MAX_BYTES,
    >(config_path, "self_display_name")?
    {
        Some(raw_display) => {
            RamenDisplayName::parse_display_name_text(raw_display.read_scanned_toml_str()?)?
        }
        None => RamenDisplayName::from_identity_name(&self_name)?,
    };

    let self_id_raw: ScannedTomlFieldValue<8> =
        scan_unique_toml_field_no_heap(config_path, "self_id")?;
    let self_id = RamenCollaboratorId::parse_collaborator_id_decimal_text(
        self_id_raw.read_scanned_toml_str()?,
    )?;

    let self_ip_raw: ScannedTomlFieldValue<64> =
        scan_unique_toml_field_no_heap(config_path, self_ip_key)?;
    let self_ip =
        RamenIpAddress::parse_ip_text_for_family(ip_family, self_ip_raw.read_scanned_toml_str()?)?;

    let self_port_raw: ScannedTomlFieldValue<16> =
        scan_unique_toml_field_no_heap(config_path, "self_port")?;
    let self_port =
        RamenUdpPort::parse_udp_port_decimal_text(self_port_raw.read_scanned_toml_str()?)?;
    let self_endpoint = RamenEndpoint::assemble_validated_endpoint(self_ip, self_port)?;

    let default_palette = RamenTuiColorPalette::default_ramen_tui_palette();
    let tui_info_rgb: RamenRgbColor =
        match scan_optional_unique_toml_field_no_heap::<24>(config_path, "tui_info_rgb")? {
            Some(raw_rgb) => {
                RamenRgbColor::parse_rgb_triplet_text(raw_rgb.read_scanned_toml_str()?)?
            }
            None => default_palette.read_info_bar_fg_rgb()?,
        };
    let tui_info_bg_rgb: RamenRgbColor =
        match scan_optional_unique_toml_field_no_heap::<24>(config_path, "tui_info_bg_rgb")? {
            Some(raw_rgb) => {
                RamenRgbColor::parse_rgb_triplet_text(raw_rgb.read_scanned_toml_str()?)?
            }
            None => default_palette.read_info_bar_bg_rgb()?,
        };
    let tui_text_rgb: RamenRgbColor =
        match scan_optional_unique_toml_field_no_heap::<24>(config_path, "tui_text_rgb")? {
            Some(raw_rgb) => {
                RamenRgbColor::parse_rgb_triplet_text(raw_rgb.read_scanned_toml_str()?)?
            }
            None => default_palette.read_lane_text_settled_rgb()?,
        };
    let tui_input_rgb: RamenRgbColor =
        match scan_optional_unique_toml_field_no_heap::<24>(config_path, "tui_input_rgb")? {
            Some(raw_rgb) => {
                RamenRgbColor::parse_rgb_triplet_text(raw_rgb.read_scanned_toml_str()?)?
            }
            None => default_palette.read_input_bar_fg_rgb()?,
        };
    let tui_color_palette = RamenTuiColorPalette::assemble_validated_tui_palette(
        tui_info_rgb,
        tui_info_bg_rgb,
        tui_text_rgb,
        tui_input_rgb,
    )?;

    let peer_count_raw: ScannedTomlFieldValue<8> =
        scan_unique_toml_field_no_heap(config_path, "peer_count")?;
    let peer_count: usize = match peer_count_raw.read_scanned_toml_str()?.parse::<usize>() {
        Ok(n) if (1..=RAMEN_MAX_PEERS).contains(&n) => n,
        _ => return Err(RamenError::ConfigPeerCountInvalid),
    };

    let mut peer_roster = RamenPeerRoster::create_empty_ramen_peer_roster();
    let mut key_buf = [0u8; RAMEN_TOML_KEY_MAX_BYTES];

    for peer_num in 1..=peer_count {
        let k = build_peer_toml_key_in_buffer(peer_num, b"name", &mut key_buf)?;
        let raw_name: ScannedTomlFieldValue<RAMEN_IDENTITY_NAME_MAX_BYTES> =
            scan_unique_toml_field_no_heap(config_path, k)?;
        let peer_name =
            RamenIdentityName::parse_identity_name_text(raw_name.read_scanned_toml_str()?)?;

        let k = build_peer_toml_key_in_buffer(peer_num, b"display_name", &mut key_buf)?;
        let peer_display_name: RamenDisplayName = match scan_optional_unique_toml_field_no_heap::<
            RAMEN_DISPLAY_NAME_MAX_BYTES,
        >(config_path, k)?
        {
            Some(raw_display) => {
                RamenDisplayName::parse_display_name_text(raw_display.read_scanned_toml_str()?)?
            }
            None => RamenDisplayName::from_identity_name(&peer_name)?,
        };

        let k = build_peer_toml_key_in_buffer(peer_num, b"id", &mut key_buf)?;
        let raw_id: ScannedTomlFieldValue<8> = scan_unique_toml_field_no_heap(config_path, k)?;
        let peer_id = RamenCollaboratorId::parse_collaborator_id_decimal_text(
            raw_id.read_scanned_toml_str()?,
        )?;

        let k = build_peer_toml_key_in_buffer(peer_num, peer_ip_suffix, &mut key_buf)?;
        let raw_ip: ScannedTomlFieldValue<64> = scan_unique_toml_field_no_heap(config_path, k)?;
        let peer_ip =
            RamenIpAddress::parse_ip_text_for_family(ip_family, raw_ip.read_scanned_toml_str()?)?;

        let k = build_peer_toml_key_in_buffer(peer_num, b"port", &mut key_buf)?;
        let raw_port: ScannedTomlFieldValue<16> = scan_unique_toml_field_no_heap(config_path, k)?;
        let peer_port =
            RamenUdpPort::parse_udp_port_decimal_text(raw_port.read_scanned_toml_str()?)?;

        let k = build_peer_toml_key_in_buffer(peer_num, b"send_pad", &mut key_buf)?;
        let peer_send_pad = match scan_optional_unique_toml_field_no_heap::<
            RAMEN_ABSOLUTE_PATH_MAX_BYTES,
        >(config_path, k)?
        {
            Some(raw_send) => {
                RamenAbsolutePath::parse_absolute_path_text(raw_send.read_scanned_toml_str()?)?
            }
            None => build_canonical_send_pad_path(&profile_dir, &self_name, &peer_name)?,
        };

        let k = build_peer_toml_key_in_buffer(peer_num, b"receive_pad", &mut key_buf)?;
        let peer_receive_pad = match scan_optional_unique_toml_field_no_heap::<
            RAMEN_ABSOLUTE_PATH_MAX_BYTES,
        >(config_path, k)?
        {
            Some(raw_recv) => {
                RamenAbsolutePath::parse_absolute_path_text(raw_recv.read_scanned_toml_str()?)?
            }
            None => build_canonical_receive_pad_path(&profile_dir, &self_name, &peer_name)?,
        };

        let peer_endpoint = RamenEndpoint::assemble_validated_endpoint(peer_ip, peer_port)?;
        let peer_record = RamenPeerConfigRecord::assemble_validated_peer_record(
            peer_name,
            peer_display_name,
            peer_id,
            peer_endpoint,
            peer_send_pad,
            peer_receive_pad,
        )?;
        peer_roster.append_ramen_peer_record(peer_record)?;
    }

    RamenAppConfig::assemble_validated_app_config(
        self_name,
        self_display_name,
        self_id,
        self_endpoint,
        tui_color_palette,
        peer_roster,
    )
}

/// Writes a validated `RamenAppConfig` out to `<profile_dir>/ramen.toml`.
///
/// Omits hardcoded absolute pad paths so this profile directory can be moved
/// cleanly (for example, into `<executable_parent>/profiles/local_users/<self>/`).
pub fn write_ramen_app_config_to_toml(
    config_path: &RamenAbsolutePath,
    app_config: &RamenAppConfig,
) -> Result<(), RamenError> {
    let mut file = File::create(config_path.read_absolute_path_str()?)
        .map_err(|_| RamenError::TomlFileWriteFailed)?;

    let ip_family: RamenIpProtocolFamily = app_config.read_local_ip_protocol_family()?;
    let (self_ip_key, peer_ip_key_suffix): (&str, &str) = match ip_family {
        RamenIpProtocolFamily::Ipv4 => ("self_ip4", "ip4"),
        RamenIpProtocolFamily::Ipv6 => ("self_ip6", "ip6"),
    };

    let self_name = app_config
        .borrow_local_self_name()
        .read_identity_name_str()?;
    let self_display_name = app_config
        .borrow_local_self_display_name()
        .read_display_name_str()?;
    let self_id = app_config.read_local_self_id()?.read_collaborator_id_u8()?;
    let self_addr: SocketAddr = app_config
        .borrow_local_self_endpoint()
        .read_endpoint_socket_addr()?;

    let palette = app_config.read_tui_color_palette()?;
    let (info_r, info_g, info_b) = palette.read_info_bar_fg_rgb()?.read_rgb_channels()?;
    let (info_bg_r, info_bg_g, info_bg_b) = palette.read_info_bar_bg_rgb()?.read_rgb_channels()?;
    let (text_r, text_g, text_b) = palette.read_lane_text_settled_rgb()?.read_rgb_channels()?;
    let (input_r, input_g, input_b) = palette.read_input_bar_fg_rgb()?.read_rgb_channels()?;
    let roster = app_config.borrow_remote_peer_roster();
    let peer_count = roster.read_ramen_peer_count()?;

    if writeln!(
            file,
            "# Ramen OTP-UDP Tunnel Local-User Profile Configuration\n\
                 # Pad directories are resolved canonically relative to this profile directory:\n\
                 #   send pad:    <profile_dir>/{self_name}_to_<peer>_pad/\n\
                 #   receive pad: <profile_dir>/remote_collab/<peer>/<peer>_to_{self_name}_pad/\n\
                 ip_type = \"{ip_type}\"\n\
                 self_name = \"{self_name}\"\n\
                 self_display_name = \"{self_display_name}\"\n\
                 self_id = {self_id}\n\
                 {self_ip_key} = \"{self_ip}\"\n\
                 self_port = {self_port}\n\
                 \n\
                 # Optional TUI colors (R,G,B each 0..=255):\n\
                 #   tui_info_rgb    = info bar foreground text\n\
                 #   tui_info_bg_rgb = info bar background (0,0,0 = black; e.g. 18,8,28 = subtle neon purple)\n\
                 #   tui_text_rgb    = main vertical lane settled text\n\
                 #   tui_input_rgb   = bottom text-input bar\n\
                 tui_info_rgb = \"{info_r},{info_g},{info_b}\"\n\
                 tui_info_bg_rgb = \"{info_bg_r},{info_bg_g},{info_bg_b}\"\n\
                 tui_text_rgb = \"{text_r},{text_g},{text_b}\"\n\
                 tui_input_rgb = \"{input_r},{input_g},{input_b}\"\n\
                 #\n\
                 # Bright text for main body: 80,215,95\n\
                 # standard body brightness: 68, 183, 81\n\
                 # Dimmer, muted: 64, 172, 76\n\
                 \n\
                 peer_count = {peer_count}\n",
            ip_type = ip_family.read_ip_type_toml_str(),
            self_name = self_name,
            self_display_name = self_display_name,
            self_id = self_id,
            self_ip_key = self_ip_key,
            self_ip = self_addr.ip(),
            self_port = self_addr.port(),
            info_r = info_r,
            info_g = info_g,
            info_b = info_b,
            info_bg_r = info_bg_r,
            info_bg_g = info_bg_g,
            info_bg_b = info_bg_b,
            text_r = text_r,
            text_g = text_g,
            text_b = text_b,
            input_r = input_r,
            input_g = input_g,
            input_b = input_b,
            peer_count = peer_count
        )

    .is_err()
    {
        return Err(RamenError::TomlFileWriteFailed);
    }

    for slot_idx in 0..peer_count {
        let peer_num = slot_idx
            .checked_add(1)
            .ok_or(RamenError::TomlFileWriteFailed)?;
        let peer = roster.borrow_peer_record_at_slot(slot_idx)?;
        let peer_addr = peer.borrow_peer_endpoint().read_endpoint_socket_addr()?;
        if writeln!(
            file,
            "peer_{n}_name = \"{name}\"\n\
                 peer_{n}_display_name = \"{display_name}\"\n\
                 peer_{n}_id = {id}\n\
                 peer_{n}_{ip_suffix} = \"{ip}\"\n\
                 peer_{n}_port = {port}\n",
            n = peer_num,
            name = peer.borrow_peer_name().read_identity_name_str()?,
            display_name = peer.borrow_peer_display_name().read_display_name_str()?,
            id = peer
                .read_peer_collaborator_id()?
                .read_collaborator_id_u8()?,
            ip_suffix = peer_ip_key_suffix,
            ip = peer_addr.ip(),
            port = peer_addr.port(),
        )
        .is_err()
        {
            return Err(RamenError::TomlFileWriteFailed);
        }
    }

    if file.sync_all().is_err() {
        return Err(RamenError::TomlFileWriteFailed);
    }
    Ok(())
}

// =============================================================================
// PART 5: BOTTOM'S UP PAGE-FILE OTP PADSET MANAGER (ASYMMETRIC DESTRUCTION)
// =============================================================================

fn format_u8_three_digits(value: u8) -> Result<[u8; 3], RamenError> {
    let hundreds = usize::from(value.checked_div(100).unwrap_or(0));
    let rem = value.checked_rem(100).unwrap_or(0);
    let tens = usize::from(rem.checked_div(10).unwrap_or(0));
    let ones = usize::from(rem.checked_rem(10).unwrap_or(0));
    match (
        RAMEN_DECIMAL_DIGITS.get(hundreds),
        RAMEN_DECIMAL_DIGITS.get(tens),
        RAMEN_DECIMAL_DIGITS.get(ones),
    ) {
        (Some(&d0), Some(&d1), Some(&d2)) => Ok([d0, d1, d2]),
        _ => Err(RamenError::PadLinePathBuildFailed),
    }
}

/// Maps an ascending logical wire/session line index (`0..=255`) to its reverse
/// byte offset inside a 32 KiB `page_NNN` binary file ("Bottom's Up" layout).
///
/// ## Project Context
/// Wire headers (`[nest0, pad, page, line]`) and `RamenPeerSessionState` remain
/// strictly ascending (`0, 1, 2, ...`). Storing logical `line = 0` at the tail
/// slot (`255 * 128 = 32,640`) and `line = 255` at the head slot (`0`) allows
/// sequential sending to zero-overwrite and truncate strictly from the end of
/// `page_NNN` (`32,768 -> 32,640 -> ... -> 0 -> remove_file`), eliminating 32x
/// per-line filesystem block overhead while preserving O(1) tail discovery.
fn map_logical_line_to_reverse_byte_offset(line_index: u8) -> Result<u64, RamenError> {
    let slot_from_head: u8 = u8::MAX
        .checked_sub(line_index)
        .ok_or(RamenError::InternalPadIndexIntegrityFailed)?;
    let line_size_u64: u64 = u64::try_from(RAMEN_PAD_LINE_SIZE)
        .map_err(|_| RamenError::InternalPadIndexIntegrityFailed)?;
    u64::from(slot_from_head)
        .checked_mul(line_size_u64)
        .ok_or(RamenError::InternalPadIndexIntegrityFailed)
}

/// Returns `true` if all 128 bytes of a pad slot are zero, identifying a burned
/// slot (either awaiting tail-trim during out-of-order RX or left behind by a
/// power failure between zero-overwrite and truncation).
fn is_pad_line_all_zeros(pad_line: &[u8; RAMEN_PAD_LINE_SIZE]) -> bool {
    pad_line.iter().all(|&b| b == 0)
}

/// Builds the absolute path `<padset_root>/padnest_0_NNN/pad_NNN/page_NNN` in
/// a caller-supplied stack buffer without heap allocation.
fn build_pad_page_file_path_in_buffer<'a>(
    padset_root: &RamenAbsolutePath,
    pad_index: RamenPadLineIndex,
    path_buffer: &'a mut [u8; RAMEN_LINE_FILE_PATH_MAX_BYTES],
) -> Result<&'a str, RamenError> {
    let root_bytes = padset_root.read_absolute_path_str()?.as_bytes();
    let [nest0, pad, page, _line] = pad_index.read_pad_index_bytes()?;
    let d_nest0 = format_u8_three_digits(nest0)?;
    let d_pad = format_u8_three_digits(pad)?;
    let d_page = format_u8_three_digits(page)?;

    let mut c = append_stack_bytes_checked(
        path_buffer,
        0,
        root_bytes,
        RamenError::PadLinePathBuildFailed,
    )?;
    if root_bytes.last() != Some(&b'/') {
        c = append_stack_bytes_checked(path_buffer, c, b"/", RamenError::PadLinePathBuildFailed)?;
    }
    c = append_stack_bytes_checked(
        path_buffer,
        c,
        b"padnest_0_",
        RamenError::PadLinePathBuildFailed,
    )?;
    c = append_stack_bytes_checked(path_buffer, c, &d_nest0, RamenError::PadLinePathBuildFailed)?;
    c = append_stack_bytes_checked(path_buffer, c, b"/pad_", RamenError::PadLinePathBuildFailed)?;
    c = append_stack_bytes_checked(path_buffer, c, &d_pad, RamenError::PadLinePathBuildFailed)?;
    c = append_stack_bytes_checked(
        path_buffer,
        c,
        b"/page_",
        RamenError::PadLinePathBuildFailed,
    )?;
    c = append_stack_bytes_checked(path_buffer, c, &d_page, RamenError::PadLinePathBuildFailed)?;

    path_buffer
        .get(..c)
        .and_then(|s| std::str::from_utf8(s).ok())
        .ok_or(RamenError::PadLinePathBuildFailed)
}

/// Validates via `symlink_metadata` that `page_path` is a regular, non-symlink
/// binary page file whose length is an exact multiple of 128 bytes and `<= 32,768 B`.
fn validate_page_file_metadata_non_symlink(page_path: &str) -> Result<u64, RamenError> {
    let meta = match fs::symlink_metadata(page_path) {
        Ok(m) => m,
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => {
            return Err(RamenError::PadLineNotFound);
        }
        Err(_io_err) => {
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: validate_page_file_metadata_non_symlink: metadata failed: {:?}",
                RamenError::PadLineReadFailed.ramen_error_code(),
                _io_err.kind()
            );
            return Err(RamenError::PadLineReadFailed);
        }
    };
    if meta.file_type().is_symlink() {
        #[cfg(debug_assertions)]
        eprintln!(
            "RMN-{}: validate_page_file_metadata_non_symlink rejected symlink",
            RamenError::PadLineSymlinkRejected.ramen_error_code()
        );
        return Err(RamenError::PadLineSymlinkRejected);
    }
    if !meta.file_type().is_file() {
        #[cfg(debug_assertions)]
        eprintln!(
            "RMN-{}: validate_page_file_metadata_non_symlink: not a regular file",
            RamenError::PadLineReadFailed.ramen_error_code()
        );
        return Err(RamenError::PadLineReadFailed);
    }
    let file_len: u64 = meta.len();
    let line_size_u64: u64 =
        u64::try_from(RAMEN_PAD_LINE_SIZE).map_err(|_| RamenError::PadLineWrongByteLength)?;
    if file_len.checked_rem(line_size_u64) != Some(0) || file_len > RAMEN_PAD_PAGE_FILE_MAX_BYTES {
        #[cfg(debug_assertions)]
        eprintln!(
            "RMN-{}: validate_page_file_metadata_non_symlink: invalid page file length {}",
            RamenError::PadLineWrongByteLength.ramen_error_code(),
            file_len
        );
        return Err(RamenError::PadLineWrongByteLength);
    }
    Ok(file_len)
}

/// Reads one 128-byte OTP line from the OS entropy source and rejects an all-zero
/// block so that all-zero slots unambiguously denote burned lines.
fn read_os_entropy_pad_line(
    entropy_file: &mut File,
    out_line: &mut [u8; RAMEN_PAD_LINE_SIZE],
) -> Result<(), RamenError> {
    if let Err(_read_err) = entropy_file.read_exact(out_line) {
        #[cfg(debug_assertions)]
        eprintln!(
            "RMN-{}: read_os_entropy_pad_line: read_exact failed: {:?}",
            RamenError::EntropySourceReadFailed.ramen_error_code(),
            _read_err.kind()
        );
        return Err(RamenError::EntropySourceReadFailed);
    }
    if is_pad_line_all_zeros(out_line) {
        #[cfg(debug_assertions)]
        eprintln!(
            "RMN-{}: read_os_entropy_pad_line: rejected all-zero entropy block",
            RamenError::EntropySourceReadFailed.ramen_error_code()
        );
        return Err(RamenError::EntropySourceReadFailed);
    }
    Ok(())
}

/// Generates a strictly contiguous whole-page OTP send padset from index `0`
/// through `last_inclusive_index` (inclusive, whose `line` byte must be `255`)
/// and writes a byte-identical handoff copy into `share_pad_root` in one
/// bounded, zero-heap pass.
///
/// ## Project Context
/// Each `page_NNN` file is written as exactly 32,768 bytes (`256` non-zero
/// 128-byte random lines, 8 x 4 KiB stack chunks) inside `padnest_0_NNN/pad_NNN/`.
/// Every preceding pad (`0..=255` pages) and `padnest_0` (`0..=255` pads) is
/// filled completely before advancing so `RamenPeerSessionState` never encounters
/// index gaps that would trigger a false-positive red traffic light.
pub fn generate_ramen_otp_padset_with_share_copy(
    send_pad_root: &RamenAbsolutePath,
    share_pad_root: &RamenAbsolutePath,
    last_inclusive_index: RamenPadLineIndex,
) -> Result<u64, RamenError> {
    let send_str = send_pad_root.read_absolute_path_str()?;
    let share_str = share_pad_root.read_absolute_path_str()?;
    if send_str == share_str {
        return Err(RamenError::ConfigTxAndRxPadPathsIdentical);
    }
    let [_last_nest0, _last_pad, _last_page, last_line_byte] =
        last_inclusive_index.read_pad_index_bytes()?;
    if last_line_byte != u8::MAX {
        #[cfg(debug_assertions)]
        eprintln!(
            "RMN-{}: generate_ramen_otp_padset_with_share_copy: partial page rejected (last line={})",
            RamenError::PadSizeSpecInvalid.ramen_error_code(),
            last_line_byte
        );
        return Err(RamenError::PadSizeSpecInvalid);
    }

    let last_index_u32: u32 = last_inclusive_index.read_pad_index_u32()?;
    let total_lines_u64: u64 = u64::from(last_index_u32)
        .checked_add(1)
        .ok_or(RamenError::SessionPadIndexOverflow)?;
    let total_pages_u64: u64 = total_lines_u64
        .checked_div(RAMEN_PAD_LINES_PER_PAGE)
        .ok_or(RamenError::SessionPadIndexOverflow)?;

    let mut entropy_file =
        File::open(RAMEN_ENTROPY_SOURCE_PATH).map_err(|_| RamenError::EntropySourceOpenFailed)?;
    if fs::create_dir_all(send_str).is_err() || fs::create_dir_all(share_str).is_err() {
        return Err(RamenError::PadDirectoryCreateFailed);
    }

    let mut send_path_buf = [0u8; RAMEN_LINE_FILE_PATH_MAX_BYTES];
    let mut share_path_buf = [0u8; RAMEN_LINE_FILE_PATH_MAX_BYTES];
    let mut page_chunk_buf = [0u8; RAMEN_PAGE_IO_CHUNK_BYTES];
    let mut lines_created: u64 = 0;

    for page_seq_u64 in 0..total_pages_u64 {
        let first_line_seq_u64: u64 = page_seq_u64
            .checked_mul(RAMEN_PAD_LINES_PER_PAGE)
            .ok_or(RamenError::SessionPadIndexOverflow)?;
        let first_line_seq_u32: u32 =
            u32::try_from(first_line_seq_u64).map_err(|_| RamenError::SessionPadIndexOverflow)?;
        let page_base_idx = RamenPadLineIndex::from_pad_index_u32(first_line_seq_u32);
        let [_nest0, _pad, page_byte, _line] = page_base_idx.read_pad_index_bytes()?;

        let send_page_str =
            build_pad_page_file_path_in_buffer(send_pad_root, page_base_idx, &mut send_path_buf)?;
        let share_page_str =
            build_pad_page_file_path_in_buffer(share_pad_root, page_base_idx, &mut share_path_buf)?;

        if page_byte == 0 {
            let send_pad_dir = Path::new(send_page_str)
                .parent()
                .ok_or(RamenError::PadDirectoryCreateFailed)?;
            if fs::create_dir_all(send_pad_dir).is_err() {
                return Err(RamenError::PadDirectoryCreateFailed);
            }
            let share_pad_dir = Path::new(share_page_str)
                .parent()
                .ok_or(RamenError::PadDirectoryCreateFailed)?;
            if fs::create_dir_all(share_pad_dir).is_err() {
                return Err(RamenError::PadDirectoryCreateFailed);
            }
        }

        let mut send_file =
            File::create(send_page_str).map_err(|_| RamenError::PadLineFileCreateFailed)?;
        let mut share_file =
            File::create(share_page_str).map_err(|_| RamenError::PadLineFileCreateFailed)?;

        for _chunk_idx in 0..RAMEN_PAGE_IO_CHUNKS_PER_PAGE {
            for line_slot in page_chunk_buf.as_chunks_mut::<RAMEN_PAD_LINE_SIZE>().0 {
                read_os_entropy_pad_line(&mut entropy_file, line_slot)?;
            }
            if send_file.write_all(&page_chunk_buf).is_err()
                || share_file.write_all(&page_chunk_buf).is_err()
            {
                return Err(RamenError::PadLineFileCreateFailed);
            }
        }

        if send_file.sync_all().is_err() || share_file.sync_all().is_err() {
            return Err(RamenError::PadLineFileCreateFailed);
        }

        lines_created = lines_created
            .checked_add(RAMEN_PAD_LINES_PER_PAGE)
            .ok_or(RamenError::SessionPadIndexOverflow)?;
    }

    Ok(lines_created)
}

fn find_lowest_numbered_entry_in_dir(
    dir_path: &Path,
    prefix: &str,
) -> Result<Option<u8>, RamenError> {
    let entries = match fs::read_dir(dir_path) {
        Ok(e) => e,
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(RamenError::PadDirectoryReadFailed),
    };
    let mut lowest: Option<u8> = None;
    for entry_res in entries {
        let Ok(entry) = entry_res else {
            continue;
        };
        let file_name = entry.file_name();
        if let Some(name_str) = file_name.to_str()
            && let Some(suffix) = name_str.strip_prefix(prefix)
            && let Ok(num) = suffix.parse::<u8>()
        {
            lowest = match lowest {
                Some(cur) if cur <= num => Some(cur),
                _ => Some(num),
            };
        }
    }
    Ok(lowest)
}

/// Inspects a single `page_NNN` binary file from its tail in 128-byte steps and
/// returns the lowest ascending logical line index (`0..=255`) backed by a live
/// (non-zero) 128-byte slot.
///
/// In normal operation this completes in O(1) (one length check + one 128-byte
/// tail read). If a prior crash left one or more zeroed trailing slots before
/// truncation completed, those burned slots are skipped safely without reuse.
fn find_first_available_line_in_page_file(page_path: &str) -> Result<Option<u8>, RamenError> {
    let file_len: u64 = validate_page_file_metadata_non_symlink(page_path)?;
    if file_len == 0 {
        return Ok(None);
    }

    let line_size_u64: u64 =
        u64::try_from(RAMEN_PAD_LINE_SIZE).map_err(|_| RamenError::PadLineWrongByteLength)?;
    let slot_count_u64: u64 = file_len
        .checked_div(line_size_u64)
        .ok_or(RamenError::PadLineWrongByteLength)?;
    if slot_count_u64 == 0 || slot_count_u64 > RAMEN_PAD_LINES_PER_PAGE {
        return Err(RamenError::PadLineWrongByteLength);
    }

    let mut file = match File::open(page_path) {
        Ok(f) => f,
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => {
            return Err(RamenError::PadLineNotFound);
        }
        Err(_) => return Err(RamenError::PadLineReadFailed),
    };

    let mut current_slot_opt: Option<u64> = slot_count_u64.checked_sub(1);
    let mut slot_buf = [0u8; RAMEN_PAD_LINE_SIZE];

    for _step in 0..RAMEN_PAD_LINES_PER_PAGE_USIZE {
        let Some(slot_idx_u64) = current_slot_opt else {
            break;
        };
        let byte_offset: u64 = slot_idx_u64
            .checked_mul(line_size_u64)
            .ok_or(RamenError::PadLineReadFailed)?;
        if file.seek(SeekFrom::Start(byte_offset)).is_err()
            || file.read_exact(&mut slot_buf).is_err()
        {
            return Err(RamenError::PadLineReadFailed);
        }
        if !is_pad_line_all_zeros(&slot_buf) {
            let slot_u8: u8 =
                u8::try_from(slot_idx_u64).map_err(|_| RamenError::PadLineWrongByteLength)?;
            let logical_line: u8 = u8::MAX
                .checked_sub(slot_u8)
                .ok_or(RamenError::PadLineWrongByteLength)?;
            return Ok(Some(logical_line));
        }
        current_slot_opt = slot_idx_u64.checked_sub(1);
    }

    Ok(None)
}

/// Finds the lowest-numbered live logical line index (`[nest0, pad, page, line]`)
/// across a Bottom's Up 4-byte page-file padset without modifying any files.
pub fn find_first_available_ramen_pad_index(
    padset_root: &RamenAbsolutePath,
) -> Result<Option<RamenPadLineIndex>, RamenError> {
    let root_path = Path::new(padset_root.read_absolute_path_str()?);
    let mut name_buf = [0u8; 32];
    let mut page_path_buf = [0u8; RAMEN_LINE_FILE_PATH_MAX_BYTES];

    for nest0 in 0u8..=255u8 {
        let d_nest0 = format_u8_three_digits(nest0)?;
        let c = append_stack_bytes_checked(
            &mut name_buf,
            0,
            b"padnest_0_",
            RamenError::PadLinePathBuildFailed,
        )?;
        let c = append_stack_bytes_checked(
            &mut name_buf,
            c,
            &d_nest0,
            RamenError::PadLinePathBuildFailed,
        )?;
        let nest_name = name_buf
            .get(..c)
            .and_then(|s| std::str::from_utf8(s).ok())
            .ok_or(RamenError::PadLinePathBuildFailed)?;
        let nest_dir = root_path.join(nest_name);
        if !nest_dir.is_dir() {
            continue;
        }
        let Some(first_pad) = find_lowest_numbered_entry_in_dir(&nest_dir, "pad_")? else {
            continue;
        };
        for pad in first_pad..=255u8 {
            let d_pad = format_u8_three_digits(pad)?;
            let c = append_stack_bytes_checked(
                &mut name_buf,
                0,
                b"pad_",
                RamenError::PadLinePathBuildFailed,
            )?;
            let c = append_stack_bytes_checked(
                &mut name_buf,
                c,
                &d_pad,
                RamenError::PadLinePathBuildFailed,
            )?;
            let pad_name = name_buf
                .get(..c)
                .and_then(|s| std::str::from_utf8(s).ok())
                .ok_or(RamenError::PadLinePathBuildFailed)?;
            let pad_dir = nest_dir.join(pad_name);
            if !pad_dir.is_dir() {
                continue;
            }
            let Some(first_page) = find_lowest_numbered_entry_in_dir(&pad_dir, "page_")? else {
                continue;
            };
            for page in first_page..=255u8 {
                let candidate_page_idx =
                    RamenPadLineIndex::from_pad_index_bytes([nest0, pad, page, 0]);
                let page_path_str = build_pad_page_file_path_in_buffer(
                    padset_root,
                    candidate_page_idx,
                    &mut page_path_buf,
                )?;
                match find_first_available_line_in_page_file(page_path_str) {
                    Ok(Some(first_line)) => {
                        return Ok(Some(RamenPadLineIndex::from_pad_index_bytes([
                            nest0, pad, page, first_line,
                        ])));
                    }
                    Ok(None) | Err(RamenError::PadLineNotFound) => continue,
                    Err(other_err) => return Err(other_err),
                }
            }
        }
    }
    Ok(None)
}

/// Zero-overwrites the 128-byte reverse-mapped slot for `line_byte` inside
/// `page_path`, syncs to disk before any truncation, then trims all contiguous
/// trailing all-zero 128-byte slots from the end of `page_path` (removing
/// `page_path` when its length reaches `0`).
///
/// ## Project Context
/// - On sequential TX sends (`line 0, 1, ..., 255`), every call zeroes the tail
///   128 bytes and immediately truncates `page_NNN` by 128 bytes (`32,768 ->
///   32,640 -> ... -> 0 -> remove_file`).
/// - On out-of-order RX arrivals, burning an earlier-offset slot zeroes it in
///   place without truncating past still-waiting higher-offset slots; once
///   those trailing slots are burned or pruned, the tail-trim reclaims the
///   entire contiguous zeroed suffix in one operation.
fn securely_burn_slot_and_trim_page_file(page_path: &str, line_byte: u8) -> Result<(), RamenError> {
    let file_len: u64 = validate_page_file_metadata_non_symlink(page_path)?;
    let byte_offset: u64 = map_logical_line_to_reverse_byte_offset(line_byte)?;
    let line_size_u64: u64 =
        u64::try_from(RAMEN_PAD_LINE_SIZE).map_err(|_| RamenError::PadLineSecureDeleteFailed)?;
    let byte_end: u64 = byte_offset
        .checked_add(line_size_u64)
        .ok_or(RamenError::PadLineSecureDeleteFailed)?;
    if byte_end > file_len {
        return Err(RamenError::PadLineNotFound);
    }

    let zero_block = [0u8; RAMEN_PAD_LINE_SIZE];
    let mut should_remove_file: bool = false;
    {
        let mut file = match OpenOptions::new().read(true).write(true).open(page_path) {
            Ok(f) => f,
            Err(io_err) if io_err.kind() == ErrorKind::NotFound => {
                return Err(RamenError::PadLineNotFound);
            }
            Err(_) => return Err(RamenError::PadLineSecureDeleteFailed),
        };

        // Step 1: Zero the 128-byte slot in place and sync before any truncation.
        if file.seek(SeekFrom::Start(byte_offset)).is_err()
            || file.write_all(&zero_block).is_err()
            || file.sync_all().is_err()
        {
            return Err(RamenError::PadLineSecureDeleteFailed);
        }

        // Step 2: Walk backward from the current tail to trim all contiguous
        // trailing all-zero 128-byte slots (preserves any live out-of-order slot).
        let mut new_len: u64 = file_len;
        let mut tail_buf = [0u8; RAMEN_PAD_LINE_SIZE];
        for _step in 0..RAMEN_PAD_LINES_PER_PAGE_USIZE {
            if new_len == 0 {
                break;
            }
            let tail_offset: u64 = match new_len.checked_sub(line_size_u64) {
                Some(off) => off,
                None => return Err(RamenError::PadLineSecureDeleteFailed),
            };
            if file.seek(SeekFrom::Start(tail_offset)).is_err()
                || file.read_exact(&mut tail_buf).is_err()
            {
                return Err(RamenError::PadLineSecureDeleteFailed);
            }
            if is_pad_line_all_zeros(&tail_buf) {
                new_len = tail_offset;
            } else {
                break;
            }
        }

        // Step 3: Truncate the file if any trailing zeroed slots were reclaimed.
        if new_len < file_len && (file.set_len(new_len).is_err() || file.sync_all().is_err()) {
            return Err(RamenError::PadLineSecureDeleteFailed);
        }
        if new_len == 0 {
            should_remove_file = true;
        }
    }

    if should_remove_file {
        match fs::remove_file(page_path) {
            Ok(()) => {}
            Err(io_err) if io_err.kind() == ErrorKind::NotFound => {}
            Err(_) => return Err(RamenError::PadLineSecureDeleteFailed),
        }
    }
    Ok(())
}

/// Zero-overwrites a non-symlink regular file of any bounded byte length in
/// 4 KiB stack chunks, syncs, and removes it.
fn securely_delete_regular_file_any_size(file_path: &str, file_len: u64) -> Result<(), RamenError> {
    let meta = fs::symlink_metadata(file_path).map_err(|_| RamenError::PadShareCleanupFailed)?;
    if meta.file_type().is_symlink() {
        return Err(RamenError::PadShareSymlinkDetected);
    }
    if !meta.file_type().is_file() || file_len > RAMEN_SHARE_MAX_FILE_BYTES {
        return Err(RamenError::PadShareCleanupFailed);
    }

    let zero_chunk = [0u8; RAMEN_PAGE_IO_CHUNK_BYTES];
    let chunk_u64 =
        u64::try_from(RAMEN_PAGE_IO_CHUNK_BYTES).map_err(|_| RamenError::PadShareCleanupFailed)?;
    {
        let mut file = OpenOptions::new()
            .write(true)
            .open(file_path)
            .map_err(|_| RamenError::PadShareCleanupFailed)?;
        let mut remaining: u64 = file_len;
        let max_chunks: u64 = RAMEN_SHARE_MAX_FILE_BYTES
            .checked_div(chunk_u64)
            .unwrap_or(0)
            .saturating_add(1);
        for _step in 0..max_chunks {
            if remaining == 0 {
                break;
            }
            let write_u64: u64 = remaining.min(chunk_u64);
            let write_len: usize =
                usize::try_from(write_u64).map_err(|_| RamenError::PadShareCleanupFailed)?;
            let slice = zero_chunk
                .get(..write_len)
                .ok_or(RamenError::PadShareCleanupFailed)?;
            if file.write_all(slice).is_err() {
                return Err(RamenError::PadShareCleanupFailed);
            }
            remaining = remaining.saturating_sub(write_u64);
        }
        if file.sync_all().is_err() {
            return Err(RamenError::PadShareCleanupFailed);
        }
    }
    fs::remove_file(file_path).map_err(|_| RamenError::PadShareCleanupFailed)
}

/// Iterative, non-recursive, symlink-safe secure wipe of `<profile_dir>/share/`.
///
/// - Returns `Ok(false)` if `<profile_dir>/share/` does not exist.
/// - Returns `Ok(true)` if `<profile_dir>/share/` existed and was completely
///   zero-overwritten and removed.
/// - Returns `Err(RamenError::PadShareSymlinkDetected)` immediately without
///   following or modifying targets if `share/` or any entry inside it is a symlink.
pub fn securely_wipe_and_remove_profile_share_directory(
    profile_dir: &RamenAbsolutePath,
) -> Result<bool, RamenError> {
    struct ShareDirStackFrame {
        dir_entries: ReadDir,
        dir_path_bytes: [u8; RAMEN_LINE_FILE_PATH_MAX_BYTES],
        dir_path_len: usize,
    }

    let share_root = join_absolute_path_segments_no_heap(
        profile_dir.read_absolute_path_str()?,
        &[RAMEN_SHARE_DIR_NAME],
    )?;
    let share_root_str = share_root.read_absolute_path_str()?;

    match fs::symlink_metadata(share_root_str) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                #[cfg(debug_assertions)]
                eprintln!(
                    "RMN-{}: share/ root itself is a symlink",
                    RamenError::PadShareSymlinkDetected.ramen_error_code()
                );
                return Err(RamenError::PadShareSymlinkDetected);
            }
            if !meta.file_type().is_dir() {
                return Err(RamenError::PadShareCleanupFailed);
            }
        }
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => return Ok(false),
        Err(_) => return Err(RamenError::PadShareCleanupFailed),
    }

    let root_rd = fs::read_dir(share_root_str).map_err(|_| RamenError::PadShareCleanupFailed)?;
    let mut root_buf = [0u8; RAMEN_LINE_FILE_PATH_MAX_BYTES];
    let root_len = append_stack_bytes_checked(
        &mut root_buf,
        0,
        share_root_str.as_bytes(),
        RamenError::PadShareCleanupFailed,
    )?;

    let mut dir_stack: [Option<ShareDirStackFrame>; RAMEN_SHARE_MAX_DIR_DEPTH] =
        [const { None }; RAMEN_SHARE_MAX_DIR_DEPTH];
    if let Some(slot0) = dir_stack.get_mut(0) {
        *slot0 = Some(ShareDirStackFrame {
            dir_entries: root_rd,
            dir_path_bytes: root_buf,
            dir_path_len: root_len,
        });
    }
    let mut stack_depth: usize = 1;

    for _op in 0..RAMEN_SHARE_CLEANUP_MAX_OPERATIONS {
        if stack_depth == 0 {
            return Ok(true);
        }
        let top_idx = stack_depth
            .checked_sub(1)
            .ok_or(RamenError::PadShareCleanupFailed)?;

        let (next_entry_opt, parent_buf, parent_len) = {
            let frame = dir_stack
                .get_mut(top_idx)
                .and_then(|s| s.as_mut())
                .ok_or(RamenError::PadShareCleanupFailed)?;
            (
                frame.dir_entries.next(),
                frame.dir_path_bytes,
                frame.dir_path_len,
            )
        };

        let Some(entry_res) = next_entry_opt else {
            // Close ReadDir handle before removing the now-empty directory.
            if let Some(slot) = dir_stack.get_mut(top_idx) {
                *slot = None;
            }
            let dir_str = parent_buf
                .get(..parent_len)
                .and_then(|b| std::str::from_utf8(b).ok())
                .ok_or(RamenError::PadShareCleanupFailed)?;
            if fs::remove_dir(dir_str).is_err() {
                return Err(RamenError::PadShareCleanupFailed);
            }
            stack_depth = top_idx;
            continue;
        };

        let entry = entry_res.map_err(|_| RamenError::PadShareCleanupFailed)?;
        let entry_ft = entry
            .file_type()
            .map_err(|_| RamenError::PadShareCleanupFailed)?;
        if entry_ft.is_symlink() {
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: symlink detected inside share/ directory",
                RamenError::PadShareSymlinkDetected.ramen_error_code()
            );
            return Err(RamenError::PadShareSymlinkDetected);
        }

        let file_name = entry.file_name();
        let name_str = file_name
            .to_str()
            .ok_or(RamenError::PadShareCleanupFailed)?;
        let parent_slice = parent_buf
            .get(..parent_len)
            .ok_or(RamenError::PadShareCleanupFailed)?;
        let mut child_buf = [0u8; RAMEN_LINE_FILE_PATH_MAX_BYTES];
        let c = append_stack_bytes_checked(
            &mut child_buf,
            0,
            parent_slice,
            RamenError::PadShareCleanupFailed,
        )?;
        let c =
            append_stack_bytes_checked(&mut child_buf, c, b"/", RamenError::PadShareCleanupFailed)?;
        let child_len = append_stack_bytes_checked(
            &mut child_buf,
            c,
            name_str.as_bytes(),
            RamenError::PadShareCleanupFailed,
        )?;
        let child_str = child_buf
            .get(..child_len)
            .and_then(|b| std::str::from_utf8(b).ok())
            .ok_or(RamenError::PadShareCleanupFailed)?;

        let child_meta =
            fs::symlink_metadata(child_str).map_err(|_| RamenError::PadShareCleanupFailed)?;
        if child_meta.file_type().is_symlink() {
            return Err(RamenError::PadShareSymlinkDetected);
        }

        if child_meta.file_type().is_dir() {
            if stack_depth >= RAMEN_SHARE_MAX_DIR_DEPTH {
                return Err(RamenError::PadShareCleanupFailed);
            }
            let child_rd =
                fs::read_dir(child_str).map_err(|_| RamenError::PadShareCleanupFailed)?;
            if let Some(next_slot) = dir_stack.get_mut(stack_depth) {
                *next_slot = Some(ShareDirStackFrame {
                    dir_entries: child_rd,
                    dir_path_bytes: child_buf,
                    dir_path_len: child_len,
                });
            }
            stack_depth = stack_depth
                .checked_add(1)
                .ok_or(RamenError::PadShareCleanupFailed)?;
        } else if child_meta.file_type().is_file() {
            securely_delete_regular_file_any_size(child_str, child_meta.len())?;
        } else {
            return Err(RamenError::PadShareCleanupFailed);
        }
    }

    Err(RamenError::PadShareCleanupFailed)
}

/// Reads an exact 128-byte pad line non-destructively from its reverse-mapped
/// slot inside `page_NNN` (receiver pre-authentication read).
///
/// Rejects symlinks (`RMN-170`), corrupt page-file lengths (`RMN-166`),
/// already-truncated slots (`RMN-164`), and all-zero already-burned slots (`RMN-164`).
pub fn read_rx_pad_line_nondestructive(
    rx_pad_root: &RamenAbsolutePath,
    pad_index: RamenPadLineIndex,
    out_pad_line: &mut [u8; RAMEN_PAD_LINE_SIZE],
) -> Result<(), RamenError> {
    let mut path_buf = [0u8; RAMEN_LINE_FILE_PATH_MAX_BYTES];
    let page_path_str = build_pad_page_file_path_in_buffer(rx_pad_root, pad_index, &mut path_buf)?;
    let file_len: u64 = validate_page_file_metadata_non_symlink(page_path_str)?;

    let [_nest0, _pad, _page, line_byte] = pad_index.read_pad_index_bytes()?;
    let byte_offset: u64 = map_logical_line_to_reverse_byte_offset(line_byte)?;
    let line_size_u64: u64 =
        u64::try_from(RAMEN_PAD_LINE_SIZE).map_err(|_| RamenError::PadLineWrongByteLength)?;
    let byte_end: u64 = byte_offset
        .checked_add(line_size_u64)
        .ok_or(RamenError::PadLineWrongByteLength)?;
    if byte_end > file_len {
        return Err(RamenError::PadLineNotFound);
    }

    let mut file = match File::open(page_path_str) {
        Ok(f) => f,
        Err(io_err) if io_err.kind() == ErrorKind::NotFound => {
            return Err(RamenError::PadLineNotFound);
        }
        Err(_) => return Err(RamenError::PadLineReadFailed),
    };
    if file.seek(SeekFrom::Start(byte_offset)).is_err() || file.read_exact(out_pad_line).is_err() {
        return Err(RamenError::PadLineReadFailed);
    }
    if is_pad_line_all_zeros(out_pad_line) {
        return Err(RamenError::PadLineNotFound);
    }
    Ok(())
}

/// Sender asymmetric burn: finds the next available live 128-byte send pad line,
/// reads it into `out_pad_line`, immediately zeroes and tail-truncates its slot
/// in `page_NNN` (deleting `page_NNN` when empty), and returns its ascending index.
pub fn consume_next_tx_pad_line_destructive(
    tx_pad_root: &RamenAbsolutePath,
    out_pad_line: &mut [u8; RAMEN_PAD_LINE_SIZE],
) -> Result<RamenPadLineIndex, RamenError> {
    let next_index =
        find_first_available_ramen_pad_index(tx_pad_root)?.ok_or(RamenError::PadExhausted)?;
    read_rx_pad_line_nondestructive(tx_pad_root, next_index, out_pad_line)?;
    let [_nest0, _pad, _page, line_byte] = next_index.read_pad_index_bytes()?;
    let mut path_buf = [0u8; RAMEN_LINE_FILE_PATH_MAX_BYTES];
    let page_path_str = build_pad_page_file_path_in_buffer(tx_pad_root, next_index, &mut path_buf)?;
    securely_burn_slot_and_trim_page_file(page_path_str, line_byte)?;
    Ok(next_index)
}

/// Receiver post-authentication burn & bounded lookback pruner (`< highest - 8`).
///
/// Zeroes `authenticated_index` in place and trims any contiguous trailing zeroed
/// slots from its `page_NNN` file, then advances `prune_cursor_u32` (up to
/// `RAMEN_MAX_SYNCHRONOUS_PRUNE_STEPS`) to zero and tail-trim permanently missed
/// packets that have fallen behind the out-of-order lookback window.
pub fn burn_authenticated_rx_pad_line_and_prune(
    rx_pad_root: &RamenAbsolutePath,
    authenticated_index: RamenPadLineIndex,
    highest_authenticated_u32: u32,
    prune_cursor_u32: &mut u32,
) -> Result<(), RamenError> {
    let mut path_buf = [0u8; RAMEN_LINE_FILE_PATH_MAX_BYTES];
    let [_nest0, _pad, _page, auth_line_byte] = authenticated_index.read_pad_index_bytes()?;
    let auth_page_str =
        build_pad_page_file_path_in_buffer(rx_pad_root, authenticated_index, &mut path_buf)?;
    securely_burn_slot_and_trim_page_file(auth_page_str, auth_line_byte)?;

    let prune_cutoff = highest_authenticated_u32.saturating_sub(RAMEN_MAX_OUT_OF_ORDER_LOOKBACK);
    let mut steps: u32 = 0;
    while *prune_cursor_u32 < prune_cutoff && steps < RAMEN_MAX_SYNCHRONOUS_PRUNE_STEPS {
        let stale_idx = RamenPadLineIndex::from_pad_index_u32(*prune_cursor_u32);
        let [_sn0, _spd, _spg, stale_line_byte] = stale_idx.read_pad_index_bytes()?;
        let stale_page_str =
            build_pad_page_file_path_in_buffer(rx_pad_root, stale_idx, &mut path_buf)?;
        match securely_burn_slot_and_trim_page_file(stale_page_str, stale_line_byte) {
            Ok(()) | Err(RamenError::PadLineNotFound) => {}
            Err(_prune_err) => {
                #[cfg(debug_assertions)]
                eprintln!(
                    "RMN-{}: lookback prune step failed",
                    _prune_err.ramen_error_code()
                );
            }
        }
        *prune_cursor_u32 = prune_cursor_u32.saturating_add(1);
        steps = steps.saturating_add(1);
    }
    Ok(())
}

// =============================================================================
// PART 6: PURE-RUST RFC 8439 POLY1305, OTP-UDP CODEC & ROLLING FINGERPRINT
// =============================================================================

fn read_le_u32_checked(slice: &[u8], offset: usize) -> Result<u32, RamenError> {
    let end = offset
        .checked_add(4)
        .ok_or(RamenError::InternalPoly1305ArithmeticFailed)?;
    match slice.get(offset..end) {
        Some([b0, b1, b2, b3]) => Ok(u32::from_le_bytes([*b0, *b1, *b2, *b3])),
        _ => Err(RamenError::InternalPoly1305ArithmeticFailed),
    }
}

/// Pure-Rust, zero-heap, constant-time RFC 8439 Poly1305 MAC.
pub fn compute_poly1305_tag_rfc8439(
    one_time_key: &[u8; RAMEN_PAD_MAC_KEY_LEN],
    message: &[u8],
) -> Result<[u8; RAMEN_TAG_LEN], RamenError> {
    const LIMB_MASK: u64 = 0x03FF_FFFF;
    const LIMB_MASK_U128: u128 = 0x03FF_FFFF;

    let r0: u64 = u64::from(read_le_u32_checked(one_time_key, 0)?) & 0x03FF_FFFF;
    let r1: u64 = (u64::from(read_le_u32_checked(one_time_key, 3)?).wrapping_shr(2)) & 0x03FF_FF03;
    let r2: u64 = (u64::from(read_le_u32_checked(one_time_key, 6)?).wrapping_shr(4)) & 0x03FF_C0FF;
    let r3: u64 = (u64::from(read_le_u32_checked(one_time_key, 9)?).wrapping_shr(6)) & 0x03F0_3FFF;
    let r4: u64 = (u64::from(read_le_u32_checked(one_time_key, 12)?).wrapping_shr(8)) & 0x000F_FFFF;

    let s1 = r1.wrapping_mul(5);
    let s2 = r2.wrapping_mul(5);
    let s3 = r3.wrapping_mul(5);
    let s4 = r4.wrapping_mul(5);

    let (mut h0, mut h1, mut h2, mut h3, mut h4): (u64, u64, u64, u64, u64) = (0, 0, 0, 0, 0);

    for raw_block in message.chunks(16) {
        let mut block = [0u8; 16];
        for (dst, &src) in block.iter_mut().zip(raw_block.iter()) {
            *dst = src;
        }
        let hibit: u64 = if raw_block.len() == 16 {
            1u64.wrapping_shl(24)
        } else {
            if let Some(pad_slot) = block.get_mut(raw_block.len()) {
                *pad_slot = 0x01;
            }
            0
        };

        h0 = h0.wrapping_add(u64::from(read_le_u32_checked(&block, 0)?) & LIMB_MASK);
        h1 = h1
            .wrapping_add((u64::from(read_le_u32_checked(&block, 3)?).wrapping_shr(2)) & LIMB_MASK);
        h2 = h2
            .wrapping_add((u64::from(read_le_u32_checked(&block, 6)?).wrapping_shr(4)) & LIMB_MASK);
        h3 = h3
            .wrapping_add((u64::from(read_le_u32_checked(&block, 9)?).wrapping_shr(6)) & LIMB_MASK);
        h4 = h4.wrapping_add((u64::from(read_le_u32_checked(&block, 12)?).wrapping_shr(8)) | hibit);

        let (h0_w, h1_w, h2_w, h3_w, h4_w) = (
            u128::from(h0),
            u128::from(h1),
            u128::from(h2),
            u128::from(h3),
            u128::from(h4),
        );

        let d0 = h0_w
            .wrapping_mul(u128::from(r0))
            .wrapping_add(h1_w.wrapping_mul(u128::from(s4)))
            .wrapping_add(h2_w.wrapping_mul(u128::from(s3)))
            .wrapping_add(h3_w.wrapping_mul(u128::from(s2)))
            .wrapping_add(h4_w.wrapping_mul(u128::from(s1)));
        let mut d1 = h0_w
            .wrapping_mul(u128::from(r1))
            .wrapping_add(h1_w.wrapping_mul(u128::from(r0)))
            .wrapping_add(h2_w.wrapping_mul(u128::from(s4)))
            .wrapping_add(h3_w.wrapping_mul(u128::from(s3)))
            .wrapping_add(h4_w.wrapping_mul(u128::from(s2)));
        let mut d2 = h0_w
            .wrapping_mul(u128::from(r2))
            .wrapping_add(h1_w.wrapping_mul(u128::from(r1)))
            .wrapping_add(h2_w.wrapping_mul(u128::from(r0)))
            .wrapping_add(h3_w.wrapping_mul(u128::from(s4)))
            .wrapping_add(h4_w.wrapping_mul(u128::from(s3)));
        let mut d3 = h0_w
            .wrapping_mul(u128::from(r3))
            .wrapping_add(h1_w.wrapping_mul(u128::from(r2)))
            .wrapping_add(h2_w.wrapping_mul(u128::from(r1)))
            .wrapping_add(h3_w.wrapping_mul(u128::from(r0)))
            .wrapping_add(h4_w.wrapping_mul(u128::from(s4)));
        let mut d4 = h0_w
            .wrapping_mul(u128::from(r4))
            .wrapping_add(h1_w.wrapping_mul(u128::from(r3)))
            .wrapping_add(h2_w.wrapping_mul(u128::from(r2)))
            .wrapping_add(h3_w.wrapping_mul(u128::from(r1)))
            .wrapping_add(h4_w.wrapping_mul(u128::from(r0)));

        let c0 = d0.wrapping_shr(26);
        h0 = u64::try_from(d0 & LIMB_MASK_U128).unwrap_or(0);
        d1 = d1.wrapping_add(c0);

        let c1 = d1.wrapping_shr(26);
        h1 = u64::try_from(d1 & LIMB_MASK_U128).unwrap_or(0);
        d2 = d2.wrapping_add(c1);

        let c2 = d2.wrapping_shr(26);
        h2 = u64::try_from(d2 & LIMB_MASK_U128).unwrap_or(0);
        d3 = d3.wrapping_add(c2);

        let c3 = d3.wrapping_shr(26);
        h3 = u64::try_from(d3 & LIMB_MASK_U128).unwrap_or(0);
        d4 = d4.wrapping_add(c3);

        let c4 = d4.wrapping_shr(26);
        h4 = u64::try_from(d4 & LIMB_MASK_U128).unwrap_or(0);
        h0 = h0.wrapping_add(u64::try_from(c4.wrapping_mul(5)).unwrap_or(0));

        let cf = h0.wrapping_shr(26);
        h0 &= LIMB_MASK;
        h1 = h1.wrapping_add(cf);
    }

    let c = h1.wrapping_shr(26);
    h1 &= LIMB_MASK;
    h2 = h2.wrapping_add(c);
    let c = h2.wrapping_shr(26);
    h2 &= LIMB_MASK;
    h3 = h3.wrapping_add(c);
    let c = h3.wrapping_shr(26);
    h3 &= LIMB_MASK;
    h4 = h4.wrapping_add(c);
    let c = h4.wrapping_shr(26);
    h4 &= LIMB_MASK;
    h0 = h0.wrapping_add(c.wrapping_mul(5));
    let c = h0.wrapping_shr(26);
    h0 &= LIMB_MASK;
    h1 = h1.wrapping_add(c);

    let mut g0 = h0.wrapping_add(5);
    let cg0 = g0.wrapping_shr(26);
    g0 &= LIMB_MASK;
    let mut g1 = h1.wrapping_add(cg0);
    let cg1 = g1.wrapping_shr(26);
    g1 &= LIMB_MASK;
    let mut g2 = h2.wrapping_add(cg1);
    let cg2 = g2.wrapping_shr(26);
    g2 &= LIMB_MASK;
    let mut g3 = h3.wrapping_add(cg2);
    let cg3 = g3.wrapping_shr(26);
    g3 &= LIMB_MASK;
    let g4 = h4.wrapping_add(cg3).wrapping_sub(1u64.wrapping_shl(26));

    let select_g_mask = (g4.wrapping_shr(63)).wrapping_sub(1);
    let keep_h_mask = !select_g_mask;
    h0 = (h0 & keep_h_mask) | (g0 & select_g_mask);
    h1 = (h1 & keep_h_mask) | (g1 & select_g_mask);
    h2 = (h2 & keep_h_mask) | (g2 & select_g_mask);
    h3 = (h3 & keep_h_mask) | (g3 & select_g_mask);
    h4 = (h4 & keep_h_mask) | (g4 & select_g_mask);

    let mut f0 = (h0 | h1.wrapping_shl(26)) & 0xFFFF_FFFF;
    let mut f1 = (h1.wrapping_shr(6) | h2.wrapping_shl(20)) & 0xFFFF_FFFF;
    let mut f2 = (h2.wrapping_shr(12) | h3.wrapping_shl(14)) & 0xFFFF_FFFF;
    let mut f3 = (h3.wrapping_shr(18) | h4.wrapping_shl(8)) & 0xFFFF_FFFF;

    f0 = f0.wrapping_add(u64::from(read_le_u32_checked(one_time_key, 16)?));
    f1 = f1
        .wrapping_add(u64::from(read_le_u32_checked(one_time_key, 20)?))
        .wrapping_add(f0.wrapping_shr(32));
    f2 = f2
        .wrapping_add(u64::from(read_le_u32_checked(one_time_key, 24)?))
        .wrapping_add(f1.wrapping_shr(32));
    f3 = f3
        .wrapping_add(u64::from(read_le_u32_checked(one_time_key, 28)?))
        .wrapping_add(f2.wrapping_shr(32));

    let (w0, w1, w2, w3) = (
        f0.to_le_bytes(),
        f1.to_le_bytes(),
        f2.to_le_bytes(),
        f3.to_le_bytes(),
    );
    Ok([
        w0[0], w0[1], w0[2], w0[3], w1[0], w1[1], w1[2], w1[3], w2[0], w2[1], w2[2], w2[3], w3[0],
        w3[1], w3[2], w3[3],
    ])
}

pub fn verify_poly1305_tag_constant_time(
    expected_tag: &[u8; RAMEN_TAG_LEN],
    received_tag: &[u8; RAMEN_TAG_LEN],
) -> bool {
    let mut diff: u8 = 0;
    for (&a, &b) in expected_tag.iter().zip(received_tag.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum RamenResetAction {
    NoPeerPacketYet = 0,
    NormalConfirmation = 1,
    RequestTrafficLightReset = 2,
    ConfirmTrafficLightReset = 3,
}

impl RamenResetAction {
    pub fn from_wire_bits(raw_bits: u8) -> Result<RamenResetAction, RamenError> {
        match raw_bits {
            0 => Ok(RamenResetAction::NoPeerPacketYet),
            1 => Ok(RamenResetAction::NormalConfirmation),
            2 => Ok(RamenResetAction::RequestTrafficLightReset),
            3 => Ok(RamenResetAction::ConfirmTrafficLightReset),
            _ => Err(RamenError::PacketResetActionInvalid),
        }
    }

    pub const fn to_wire_bits(self) -> u8 {
        self as u8
    }
}

/// Outbound frame metadata bundle passed to `encode_ramen_otp_packet`.
#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct RamenOutboundFrameMeta {
    pub frame_pad_index: RamenPadLineIndex,
    pub frame_sender_id: RamenCollaboratorId,
    pub frame_timestamp_mod_4096: u16,
    pub frame_confirmed_index_low6: u8,
    pub frame_reset_action: RamenResetAction,
    pub frame_confirmed_rolling_byte: u8,
}

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct RamenPacketHeader {
    pub header_pad_index: RamenPadLineIndex,
    pub header_sender_id: RamenCollaboratorId,
    pub header_timestamp_mod_4096: u16,
}

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub struct RamenDecodedPacket {
    pub decoded_pad_index: RamenPadLineIndex,
    pub decoded_sender_id: RamenCollaboratorId,
    pub decoded_timestamp_mod_4096: u16,
    pub decoded_confirmed_index_low6: u8,
    pub decoded_reset_action: RamenResetAction,
    pub decoded_confirmed_rolling_byte: u8,
    pub decoded_payload_bytes: [u8; RAMEN_PAYLOAD_LEN],
    pub decoded_payload_len: usize,
}

impl RamenDecodedPacket {
    pub fn read_decoded_message_str(&self) -> Result<&str, RamenError> {
        let slice = self
            .decoded_payload_bytes
            .get(..self.decoded_payload_len)
            .ok_or(RamenError::PacketPayloadInvalidUtf8)?;
        std::str::from_utf8(slice).map_err(|_| RamenError::PacketPayloadInvalidUtf8)
    }
}

pub fn read_current_timestamp_mod_4096_secs() -> Result<u16, RamenError> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| RamenError::ClockBeforeUnixEpoch)?;
    let rem = duration
        .as_secs()
        .checked_rem(RAMEN_TIMESTAMP_MODULUS_SECS)
        .ok_or(RamenError::ClockBeforeUnixEpoch)?;
    u16::try_from(rem).map_err(|_| RamenError::ClockBeforeUnixEpoch)
}

pub fn check_timestamp_mod_4096_within_window(
    local_now_mod_4096: u16,
    packet_ts_mod_4096: u16,
) -> Result<(), RamenError> {
    let now_m = local_now_mod_4096 & RAMEN_TIMESTAMP_12BIT_MASK;
    let pkt_m = packet_ts_mod_4096 & RAMEN_TIMESTAMP_12BIT_MASK;
    let fwd = now_m.wrapping_sub(pkt_m) & RAMEN_TIMESTAMP_12BIT_MASK;
    let bwd = pkt_m.wrapping_sub(now_m) & RAMEN_TIMESTAMP_12BIT_MASK;
    let dist = fwd.min(bwd);
    if dist > RAMEN_TIMESTAMP_WINDOW_SECS {
        return Err(RamenError::PacketTimestampOutsideWindow);
    }
    Ok(())
}

pub fn compute_packet_rolling_fingerprint(
    pad_index: RamenPadLineIndex,
    zero_padded_payload: &[u8; RAMEN_PAYLOAD_LEN],
) -> Result<u8, RamenError> {
    let idx_bytes = pad_index.read_pad_index_bytes()?;
    let mut state: u8 = 0xA5;
    for &b in idx_bytes.iter() {
        state = RAMEN_PEARSON_TABLE
            .get(usize::from(state ^ b))
            .copied()
            .unwrap_or(0);
    }
    for &b in zero_padded_payload.iter() {
        state = RAMEN_PEARSON_TABLE
            .get(usize::from(state ^ b))
            .copied()
            .unwrap_or(0);
    }
    Ok(state)
}

pub fn parse_ramen_packet_header_fail_fast(
    raw_datagram: &[u8],
    local_now_mod_4096: u16,
) -> Result<RamenPacketHeader, RamenError> {
    if raw_datagram.len() != RAMEN_PACKET_SIZE {
        return Err(RamenError::PacketWrongLength);
    }
    let (idx_bytes, packed_u16) = match raw_datagram.get(0..RAMEN_HEADER_LEN) {
        Some([i0, i1, i2, i3, s0, s1]) => ([*i0, *i1, *i2, *i3], u16::from_be_bytes([*s0, *s1])),
        _ => return Err(RamenError::PacketWrongLength),
    };
    let raw_sender = u8::try_from(packed_u16.wrapping_shr(RAMEN_SENDER_ID_BIT_SHIFT))
        .map_err(|_| RamenError::PacketUnknownSenderId)?;
    let sender_id = RamenCollaboratorId::parse_collaborator_id_u8(raw_sender)
        .map_err(|_| RamenError::PacketUnknownSenderId)?;
    let pkt_ts = packed_u16 & RAMEN_TIMESTAMP_12BIT_MASK;
    check_timestamp_mod_4096_within_window(local_now_mod_4096, pkt_ts)?;
    Ok(RamenPacketHeader {
        header_pad_index: RamenPadLineIndex::from_pad_index_bytes(idx_bytes),
        header_sender_id: sender_id,
        header_timestamp_mod_4096: pkt_ts,
    })
}

/// Encodes one 118-byte OTP-UDP datagram on the stack (zero heap).
pub fn encode_ramen_otp_packet(
    frame_meta: &RamenOutboundFrameMeta,
    utf8_message_text: &str,
    pad_line: &[u8; RAMEN_PAD_LINE_SIZE],
    out_packet: &mut [u8; RAMEN_PACKET_SIZE],
) -> Result<[u8; RAMEN_PAYLOAD_LEN], RamenError> {
    let msg_bytes = utf8_message_text.as_bytes();
    if msg_bytes.len() > RAMEN_PAYLOAD_LEN {
        return Err(RamenError::PacketPayloadTooLong);
    }
    if msg_bytes.contains(&0x00) {
        return Err(RamenError::PacketPayloadContainsNulByte);
    }
    if utf8_message_text
        .chars()
        .any(is_ramen_forbidden_terminal_char)
    {
        return Err(RamenError::PacketPayloadContainsControlChar);
    }

    let idx_bytes = frame_meta.frame_pad_index.read_pad_index_bytes()?;
    let sender_u8 = frame_meta.frame_sender_id.read_collaborator_id_u8()?;
    let packed_st = (u16::from(sender_u8).wrapping_shl(RAMEN_SENDER_ID_BIT_SHIFT))
        | (frame_meta.frame_timestamp_mod_4096 & RAMEN_TIMESTAMP_12BIT_MASK);
    let st_bytes = packed_st.to_be_bytes();

    let mut plaintext_payload = [0u8; RAMEN_PAYLOAD_LEN];
    for (dst, &src) in plaintext_payload.iter_mut().zip(msg_bytes.iter()) {
        *dst = src;
    }

    let mut plaintext_body = [0u8; RAMEN_ENCRYPTED_BODY_LEN];
    let packed_ca = ((frame_meta.frame_confirmed_index_low6 & RAMEN_INDEX_LOW6_MASK)
        .wrapping_shl(2))
        | (frame_meta.frame_reset_action.to_wire_bits() & RAMEN_RESET_ACTION_MASK);
    if let Some(slot) = plaintext_body.get_mut(RAMEN_BODY_CONFIRM_ACTION_INDEX) {
        *slot = packed_ca;
    }
    if let Some(slot) = plaintext_body.get_mut(RAMEN_BODY_ROLLING_CHECK_INDEX) {
        *slot = frame_meta.frame_confirmed_rolling_byte;
    }
    if let Some(dst_slice) =
        plaintext_body.get_mut(RAMEN_BODY_PAYLOAD_INDEX..RAMEN_ENCRYPTED_BODY_LEN)
    {
        for (dst, &src) in dst_slice.iter_mut().zip(plaintext_payload.iter()) {
            *dst = src;
        }
    }

    if let Some(hdr_dst) = out_packet.get_mut(RAMEN_HEADER_INDEX_OFFSET..RAMEN_HEADER_INDEX_LEN) {
        for (dst, &src) in hdr_dst.iter_mut().zip(idx_bytes.iter()) {
            *dst = src;
        }
    }
    if let Some(st_dst) = out_packet.get_mut(RAMEN_HEADER_SENDER_TIME_OFFSET..RAMEN_HEADER_LEN) {
        for (dst, &src) in st_dst.iter_mut().zip(st_bytes.iter()) {
            *dst = src;
        }
    }

    let pad_xor = pad_line
        .get(0..RAMEN_PAD_XOR_LEN)
        .ok_or(RamenError::InternalPoly1305ArithmeticFailed)?;
    let cipher_dst = out_packet
        .get_mut(RAMEN_ENCRYPTED_BODY_OFFSET..RAMEN_MAC_COVERED_LEN)
        .ok_or(RamenError::InternalPoly1305ArithmeticFailed)?;
    for ((dst, &plain), &pad_byte) in cipher_dst
        .iter_mut()
        .zip(plaintext_body.iter())
        .zip(pad_xor.iter())
    {
        *dst = plain ^ pad_byte;
    }

    let mac_key_slice = pad_line
        .get(RAMEN_PAD_MAC_KEY_OFFSET..RAMEN_PAD_LINE_SIZE)
        .ok_or(RamenError::InternalPoly1305ArithmeticFailed)?;
    let mut mac_key = [0u8; RAMEN_PAD_MAC_KEY_LEN];
    for (dst, &src) in mac_key.iter_mut().zip(mac_key_slice.iter()) {
        *dst = src;
    }
    let mac_input = out_packet
        .get(0..RAMEN_MAC_COVERED_LEN)
        .ok_or(RamenError::InternalPoly1305ArithmeticFailed)?;
    let tag = compute_poly1305_tag_rfc8439(&mac_key, mac_input)?;
    if let Some(tag_dst) = out_packet.get_mut(RAMEN_TAG_OFFSET..RAMEN_PACKET_SIZE) {
        for (dst, &src) in tag_dst.iter_mut().zip(tag.iter()) {
            *dst = src;
        }
    }
    Ok(plaintext_payload)
}

/// Verifies Poly1305, decrypts body, and checks strict zero-tail & UTF-8.
pub fn authenticate_and_decode_ramen_packet(
    raw_datagram: &[u8],
    header: RamenPacketHeader,
    pad_line: &[u8; RAMEN_PAD_LINE_SIZE],
) -> Result<RamenDecodedPacket, RamenError> {
    if raw_datagram.len() != RAMEN_PACKET_SIZE {
        return Err(RamenError::PacketWrongLength);
    }

    let mac_key_slice = pad_line
        .get(RAMEN_PAD_MAC_KEY_OFFSET..RAMEN_PAD_LINE_SIZE)
        .ok_or(RamenError::InternalPoly1305ArithmeticFailed)?;
    let mut mac_key = [0u8; RAMEN_PAD_MAC_KEY_LEN];
    for (dst, &src) in mac_key.iter_mut().zip(mac_key_slice.iter()) {
        *dst = src;
    }
    let mac_input = raw_datagram
        .get(0..RAMEN_MAC_COVERED_LEN)
        .ok_or(RamenError::PacketWrongLength)?;
    let expected_tag = compute_poly1305_tag_rfc8439(&mac_key, mac_input)?;

    let wire_tag_slice = raw_datagram
        .get(RAMEN_TAG_OFFSET..RAMEN_PACKET_SIZE)
        .ok_or(RamenError::PacketWrongLength)?;
    let mut received_tag = [0u8; RAMEN_TAG_LEN];
    for (dst, &src) in received_tag.iter_mut().zip(wire_tag_slice.iter()) {
        *dst = src;
    }
    if !verify_poly1305_tag_constant_time(&expected_tag, &received_tag) {
        return Err(RamenError::PacketPoly1305AuthFailed);
    }

    let cipher_slice = raw_datagram
        .get(RAMEN_ENCRYPTED_BODY_OFFSET..RAMEN_MAC_COVERED_LEN)
        .ok_or(RamenError::PacketWrongLength)?;
    let pad_xor = pad_line
        .get(0..RAMEN_PAD_XOR_LEN)
        .ok_or(RamenError::InternalPoly1305ArithmeticFailed)?;
    let mut decrypted = [0u8; RAMEN_ENCRYPTED_BODY_LEN];
    for ((dst, &c), &p) in decrypted
        .iter_mut()
        .zip(cipher_slice.iter())
        .zip(pad_xor.iter())
    {
        *dst = c ^ p;
    }

    let confirm_action_byte = *decrypted
        .get(RAMEN_BODY_CONFIRM_ACTION_INDEX)
        .ok_or(RamenError::PacketResetActionInvalid)?;
    let confirmed_low6 = confirm_action_byte.wrapping_shr(2) & RAMEN_INDEX_LOW6_MASK;
    let reset_action =
        RamenResetAction::from_wire_bits(confirm_action_byte & RAMEN_RESET_ACTION_MASK)?;
    let confirmed_rolling_byte = *decrypted
        .get(RAMEN_BODY_ROLLING_CHECK_INDEX)
        .ok_or(RamenError::PacketResetActionInvalid)?;

    let mut payload_bytes = [0u8; RAMEN_PAYLOAD_LEN];
    if let Some(src_payload) = decrypted.get(RAMEN_BODY_PAYLOAD_INDEX..RAMEN_ENCRYPTED_BODY_LEN) {
        for (dst, &src) in payload_bytes.iter_mut().zip(src_payload.iter()) {
            *dst = src;
        }
    }

    let mut payload_len: usize = RAMEN_PAYLOAD_LEN;
    let mut seen_zero: bool = false;
    for (idx, &b) in payload_bytes.iter().enumerate() {
        if b == 0x00 {
            if !seen_zero {
                seen_zero = true;
                payload_len = idx;
            }
        } else if seen_zero {
            return Err(RamenError::PacketPayloadNonZeroAfterPadding);
        }
    }

    let text_slice = payload_bytes
        .get(..payload_len)
        .ok_or(RamenError::PacketPayloadInvalidUtf8)?;
    let decoded_text: &str = match std::str::from_utf8(text_slice) {
        Ok(valid_utf8) => valid_utf8,
        Err(_) => return Err(RamenError::PacketPayloadInvalidUtf8),
    };
    if decoded_text.chars().any(is_ramen_forbidden_terminal_char) {
        return Err(RamenError::PacketPayloadContainsControlChar);
    }

    Ok(RamenDecodedPacket {
        decoded_pad_index: header.header_pad_index,
        decoded_sender_id: header.header_sender_id,
        decoded_timestamp_mod_4096: header.header_timestamp_mod_4096,
        decoded_confirmed_index_low6: confirmed_low6,
        decoded_reset_action: reset_action,
        decoded_confirmed_rolling_byte: confirmed_rolling_byte,
        decoded_payload_bytes: payload_bytes,
        decoded_payload_len: payload_len,
    })
}

// =============================================================================
// PART 7: PER-PEER SESSION STATE MACHINE (ESCROW, RING & TWO-PARTY RESET)
// =============================================================================

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum RamenTrafficLightState {
    Untested,
    Healthy,
    Broken,
    ResetRequestedBySelf,
    ResetRequestedByPeer,
}

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum RamenResetControlDirective {
    SendResetRequest,
    SendResetConfirmAndAnnounce,
}

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum RamenSessionDeliveryEvent {
    ChatMessage(RamenDecodedPacket),
    PeerRequestedReset,
    ResetCompleted,
    ResetCompletedSendConfirm,
}

pub const RAMEN_DELIVERY_BATCH_CAPACITY: usize = RAMEN_ESCROW_CAPACITY + 1;

#[cfg_attr(any(test, debug_assertions), derive(Debug))]
#[derive(Copy, Clone)]
pub struct RamenDeliveryBatch {
    batch_events: [Option<RamenSessionDeliveryEvent>; RAMEN_DELIVERY_BATCH_CAPACITY],
    batch_len: usize,
}

impl RamenDeliveryBatch {
    pub fn create_empty_delivery_batch() -> RamenDeliveryBatch {
        RamenDeliveryBatch {
            batch_events: [None; RAMEN_DELIVERY_BATCH_CAPACITY],
            batch_len: 0,
        }
    }

    fn push_delivery_event(&mut self, event: RamenSessionDeliveryEvent) {
        if let Some(slot) = self.batch_events.get_mut(self.batch_len) {
            *slot = Some(event);
            self.batch_len = self.batch_len.saturating_add(1);
        }
    }

    pub fn read_delivery_batch_len(&self) -> usize {
        self.batch_len
    }

    pub fn read_delivery_event_at(&self, index: usize) -> Option<RamenSessionDeliveryEvent> {
        if index >= self.batch_len {
            return None;
        }
        self.batch_events.get(index).copied().flatten()
    }
}

#[derive(Copy, Clone)]
struct EscrowedInboundPacket {
    escrowed_packet: RamenDecodedPacket,
    escrowed_index_u32: u32,
    escrowed_arrived_millis: u64,
}

pub struct RamenPeerSessionState {
    traffic_light_state: RamenTrafficLightState,
    has_received_any_rx_packet: bool,
    has_authenticated_any_rx_packet: bool,
    highest_authenticated_rx_u32: u32,
    rx_prune_cursor_u32: u32,
    expected_next_rx_u32: u32,
    last_confirmed_rx_index_low6: u8,
    rx_rolling_check_byte: u8,
    tx_rolling_check_byte: u8,
    inbound_gap_detected: bool,
    outbound_chain_mismatch: bool,
    outbound_confirmation_ring: [Option<u8>; RAMEN_CONFIRMATION_RING_SLOTS],
    escrow_slots: [Option<EscrowedInboundPacket>; RAMEN_ESCROW_CAPACITY],
}

impl RamenPeerSessionState {
    pub fn create_initial_peer_session_state(
        initial_rx_prune_cursor_u32: u32,
    ) -> RamenPeerSessionState {
        RamenPeerSessionState {
            traffic_light_state: RamenTrafficLightState::Untested,
            has_received_any_rx_packet: false,
            has_authenticated_any_rx_packet: false,
            highest_authenticated_rx_u32: 0,
            rx_prune_cursor_u32: initial_rx_prune_cursor_u32,
            expected_next_rx_u32: 0,
            last_confirmed_rx_index_low6: 0,
            rx_rolling_check_byte: 0,
            tx_rolling_check_byte: 0,
            inbound_gap_detected: false,
            outbound_chain_mismatch: false,
            outbound_confirmation_ring: [None; RAMEN_CONFIRMATION_RING_SLOTS],
            escrow_slots: [None; RAMEN_ESCROW_CAPACITY],
        }
    }

    pub fn read_peer_traffic_light_state(&self) -> RamenTrafficLightState {
        self.traffic_light_state
    }

    pub fn read_highest_authenticated_rx_u32(&self) -> u32 {
        self.highest_authenticated_rx_u32
    }

    pub fn borrow_rx_prune_cursor_mut(&mut self) -> &mut u32 {
        &mut self.rx_prune_cursor_u32
    }

    pub fn check_inbound_index_within_lookback(
        &self,
        candidate_index: RamenPadLineIndex,
    ) -> Result<(), RamenError> {
        if !self.has_authenticated_any_rx_packet {
            return Ok(());
        }
        let candidate_u32 = candidate_index.read_pad_index_u32()?;
        let min_allowed = self
            .highest_authenticated_rx_u32
            .saturating_sub(RAMEN_MAX_OUT_OF_ORDER_LOOKBACK);
        if candidate_u32 < min_allowed {
            return Err(RamenError::PacketIndexOlderThanLookback);
        }
        Ok(())
    }

    pub fn read_outbound_confirmation_fields(
        &self,
        explicit_control_action: Option<RamenResetAction>,
    ) -> (u8, RamenResetAction, u8) {
        if let Some(control_action) = explicit_control_action {
            return (
                self.last_confirmed_rx_index_low6,
                control_action,
                self.rx_rolling_check_byte,
            );
        }
        if self.has_received_any_rx_packet {
            (
                self.last_confirmed_rx_index_low6,
                RamenResetAction::NormalConfirmation,
                self.rx_rolling_check_byte,
            )
        } else {
            (0, RamenResetAction::NoPeerPacketYet, 0)
        }
    }

    pub fn record_outbound_sent_packet(
        &mut self,
        sent_pad_index: RamenPadLineIndex,
        zero_padded_payload: &[u8; RAMEN_PAYLOAD_LEN],
        sent_reset_action: RamenResetAction,
    ) -> Result<(), RamenError> {
        if matches!(
            sent_reset_action,
            RamenResetAction::RequestTrafficLightReset | RamenResetAction::ConfirmTrafficLightReset
        ) {
            return Ok(());
        }
        let fp = compute_packet_rolling_fingerprint(sent_pad_index, zero_padded_payload)?;
        self.tx_rolling_check_byte ^= fp;
        let low6 = usize::from(sent_pad_index.read_pad_index_low6()?);
        if let Some(ring_slot) = self.outbound_confirmation_ring.get_mut(low6) {
            *ring_slot = Some(self.tx_rolling_check_byte);
        }
        Ok(())
    }

    pub fn initiate_or_confirm_local_reset(&mut self) -> RamenResetControlDirective {
        if self.traffic_light_state == RamenTrafficLightState::ResetRequestedByPeer {
            self.reset_rolling_chain_to_healthy();
            RamenResetControlDirective::SendResetConfirmAndAnnounce
        } else {
            self.traffic_light_state = RamenTrafficLightState::ResetRequestedBySelf;
            RamenResetControlDirective::SendResetRequest
        }
    }

    fn reset_rolling_chain_to_healthy(&mut self) {
        self.tx_rolling_check_byte = 0;
        self.rx_rolling_check_byte = 0;
        self.last_confirmed_rx_index_low6 = 0;
        self.has_received_any_rx_packet = false;
        self.inbound_gap_detected = false;
        self.outbound_chain_mismatch = false;
        self.outbound_confirmation_ring = [None; RAMEN_CONFIRMATION_RING_SLOTS];
        self.traffic_light_state = RamenTrafficLightState::Healthy;
    }

    fn apply_delivered_packet_to_state(
        &mut self,
        packet: RamenDecodedPacket,
        batch: &mut RamenDeliveryBatch,
    ) -> Result<(), RamenError> {
        match packet.decoded_reset_action {
            RamenResetAction::NoPeerPacketYet => {
                let fp = compute_packet_rolling_fingerprint(
                    packet.decoded_pad_index,
                    &packet.decoded_payload_bytes,
                )?;
                self.rx_rolling_check_byte ^= fp;
                self.last_confirmed_rx_index_low6 =
                    packet.decoded_pad_index.read_pad_index_low6()?;
                self.has_received_any_rx_packet = true;
                if packet.decoded_payload_len > 0 {
                    batch.push_delivery_event(RamenSessionDeliveryEvent::ChatMessage(packet));
                }
            }
            RamenResetAction::NormalConfirmation => {
                let ring_idx = usize::from(packet.decoded_confirmed_index_low6);
                let ring_matches = matches!(
                    self.outbound_confirmation_ring.get(ring_idx),
                    Some(Some(expected)) if *expected == packet.decoded_confirmed_rolling_byte
                );
                if ring_matches {
                    self.outbound_chain_mismatch = false;
                    if !self.inbound_gap_detected
                        && matches!(
                            self.traffic_light_state,
                            RamenTrafficLightState::Untested | RamenTrafficLightState::Healthy
                        )
                    {
                        self.traffic_light_state = RamenTrafficLightState::Healthy;
                    }
                } else {
                    self.outbound_chain_mismatch = true;
                    if matches!(
                        self.traffic_light_state,
                        RamenTrafficLightState::Untested | RamenTrafficLightState::Healthy
                    ) {
                        self.traffic_light_state = RamenTrafficLightState::Broken;
                    }
                }
                let fp = compute_packet_rolling_fingerprint(
                    packet.decoded_pad_index,
                    &packet.decoded_payload_bytes,
                )?;
                self.rx_rolling_check_byte ^= fp;
                self.last_confirmed_rx_index_low6 =
                    packet.decoded_pad_index.read_pad_index_low6()?;
                self.has_received_any_rx_packet = true;
                if packet.decoded_payload_len > 0 {
                    batch.push_delivery_event(RamenSessionDeliveryEvent::ChatMessage(packet));
                }
            }
            RamenResetAction::RequestTrafficLightReset => {
                if self.traffic_light_state == RamenTrafficLightState::ResetRequestedBySelf {
                    self.reset_rolling_chain_to_healthy();
                    batch.push_delivery_event(RamenSessionDeliveryEvent::ResetCompletedSendConfirm);
                } else {
                    self.traffic_light_state = RamenTrafficLightState::ResetRequestedByPeer;
                    batch.push_delivery_event(RamenSessionDeliveryEvent::PeerRequestedReset);
                }
            }
            RamenResetAction::ConfirmTrafficLightReset => {
                if self.traffic_light_state == RamenTrafficLightState::ResetRequestedBySelf {
                    self.reset_rolling_chain_to_healthy();
                    batch.push_delivery_event(RamenSessionDeliveryEvent::ResetCompleted);
                }
            }
        }
        Ok(())
    }

    fn take_escrowed_packet_by_index(
        &mut self,
        target_index_u32: u32,
    ) -> Option<RamenDecodedPacket> {
        for slot in self.escrow_slots.iter_mut() {
            if let Some(entry) = slot
                && entry.escrowed_index_u32 == target_index_u32
            {
                let pkt = entry.escrowed_packet;
                *slot = None;
                return Some(pkt);
            }
        }
        None
    }

    fn take_lowest_escrowed_packet(&mut self) -> Option<(u32, RamenDecodedPacket)> {
        let mut best_slot_idx: Option<usize> = None;
        let mut best_index_u32: u32 = u32::MAX;
        for (slot_idx, slot) in self.escrow_slots.iter().enumerate() {
            if let Some(entry) = slot
                && (best_slot_idx.is_none() || entry.escrowed_index_u32 < best_index_u32)
            {
                best_slot_idx = Some(slot_idx);
                best_index_u32 = entry.escrowed_index_u32;
            }
        }
        if let Some(idx) = best_slot_idx
            && let Some(slot_ref) = self.escrow_slots.get_mut(idx)
            && let Some(entry) = slot_ref.take()
        {
            return Some((entry.escrowed_index_u32, entry.escrowed_packet));
        }
        None
    }

    fn drain_consecutive_escrow(
        &mut self,
        batch: &mut RamenDeliveryBatch,
    ) -> Result<(), RamenError> {
        for _step in 0..RAMEN_ESCROW_CAPACITY {
            let next_expected = self.expected_next_rx_u32;
            match self.take_escrowed_packet_by_index(next_expected) {
                Some(escrowed_pkt) => {
                    self.expected_next_rx_u32 = next_expected.saturating_add(1);
                    self.apply_delivered_packet_to_state(escrowed_pkt, batch)?;
                }
                None => break,
            }
        }
        Ok(())
    }

    fn mark_inbound_gap_broken(&mut self) {
        self.inbound_gap_detected = true;
        if matches!(
            self.traffic_light_state,
            RamenTrafficLightState::Untested | RamenTrafficLightState::Healthy
        ) {
            self.traffic_light_state = RamenTrafficLightState::Broken;
        }
    }

    pub fn evaluate_authenticated_inbound_packet(
        &mut self,
        packet: RamenDecodedPacket,
        now_monotonic_millis: u64,
    ) -> Result<RamenDeliveryBatch, RamenError> {
        let mut batch = RamenDeliveryBatch::create_empty_delivery_batch();
        let pkt_u32 = packet.decoded_pad_index.read_pad_index_u32()?;

        if !self.has_authenticated_any_rx_packet {
            self.has_authenticated_any_rx_packet = true;
            self.highest_authenticated_rx_u32 = pkt_u32;
            self.expected_next_rx_u32 = pkt_u32.saturating_add(1);
            self.apply_delivered_packet_to_state(packet, &mut batch)?;
            return Ok(batch);
        }

        if pkt_u32 > self.highest_authenticated_rx_u32 {
            self.highest_authenticated_rx_u32 = pkt_u32;
        }

        if pkt_u32 == self.expected_next_rx_u32 {
            self.expected_next_rx_u32 = pkt_u32.saturating_add(1);
            self.apply_delivered_packet_to_state(packet, &mut batch)?;
            self.drain_consecutive_escrow(&mut batch)?;
            return Ok(batch);
        }

        if pkt_u32 < self.expected_next_rx_u32 {
            self.apply_delivered_packet_to_state(packet, &mut batch)?;
            return Ok(batch);
        }

        let gap_size = pkt_u32.saturating_sub(self.expected_next_rx_u32);
        let free_slot_idx = self.escrow_slots.iter().position(|s| s.is_none());

        if gap_size <= RAMEN_MAX_OUT_OF_ORDER_LOOKBACK
            && let Some(slot_idx) = free_slot_idx
        {
            if let Some(slot_ref) = self.escrow_slots.get_mut(slot_idx) {
                *slot_ref = Some(EscrowedInboundPacket {
                    escrowed_packet: packet,
                    escrowed_index_u32: pkt_u32,
                    escrowed_arrived_millis: now_monotonic_millis,
                });
            }
            return Ok(batch);
        }

        self.mark_inbound_gap_broken();
        for _step in 0..RAMEN_ESCROW_CAPACITY {
            match self.take_lowest_escrowed_packet() {
                Some((esc_idx, esc_pkt)) => {
                    self.expected_next_rx_u32 = esc_idx.saturating_add(1);
                    self.apply_delivered_packet_to_state(esc_pkt, &mut batch)?;
                }
                None => break,
            }
        }
        self.expected_next_rx_u32 = pkt_u32.saturating_add(1);
        self.apply_delivered_packet_to_state(packet, &mut batch)?;
        Ok(batch)
    }

    pub fn poll_expired_escrow_packets(
        &mut self,
        now_monotonic_millis: u64,
    ) -> Result<RamenDeliveryBatch, RamenError> {
        let mut batch = RamenDeliveryBatch::create_empty_delivery_batch();
        let mut any_expired = false;
        for entry in self.escrow_slots.iter().flatten() {
            if now_monotonic_millis.saturating_sub(entry.escrowed_arrived_millis)
                >= RAMEN_ESCROW_TIMEOUT_MILLIS
            {
                any_expired = true;
                break;
            }
        }
        if !any_expired {
            return Ok(batch);
        }
        self.mark_inbound_gap_broken();
        if let Some((lowest_idx, lowest_pkt)) = self.take_lowest_escrowed_packet() {
            self.expected_next_rx_u32 = lowest_idx.saturating_add(1);
            self.apply_delivered_packet_to_state(lowest_pkt, &mut batch)?;
            self.drain_consecutive_escrow(&mut batch)?;
        }
        Ok(batch)
    }
}

/// Splits `input_text` into the longest valid UTF-8 prefix <= 94 bytes.
pub fn split_next_utf8_packet_chunk(input_text: &str) -> (&str, &str) {
    if input_text.len() <= RAMEN_PAYLOAD_LEN {
        return (input_text, "");
    }
    let mut split_byte_index: usize = 0;
    for (byte_idx, ch) in input_text.char_indices() {
        let next_end = match byte_idx.checked_add(ch.len_utf8()) {
            Some(end) => end,
            None => break,
        };
        if next_end > RAMEN_PAYLOAD_LEN {
            break;
        }
        split_byte_index = next_end;
    }
    match (
        input_text.get(..split_byte_index),
        input_text.get(split_byte_index..),
    ) {
        (Some(head), Some(tail)) => (head, tail),
        _ => ("", ""),
    }
}

// =============================================================================
// PART 8: UNIT TESTS (TEST MODE ONLY)
// =============================================================================

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]
mod ramen_otp_tests {
    use super::*;
    use std::path::PathBuf;

    struct TempDirGuardForTests {
        dir_path: PathBuf,
    }

    impl TempDirGuardForTests {
        fn create_temp_dir(stem: &str) -> Self {
            let dir_path = std::env::temp_dir().join(format!(
                "ramen_otp_test_{}_{}",
                std::process::id(),
                stem
            ));
            let _ = fs::remove_dir_all(&dir_path);
            fs::create_dir_all(&dir_path).unwrap();
            TempDirGuardForTests { dir_path }
        }
    }

    impl Drop for TempDirGuardForTests {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir_path);
        }
    }

    #[test]
    fn rmn_error_enum_is_two_bytes_and_renders_decimal() {
        assert_eq!(std::mem::size_of::<RamenError>(), 2);
        let mut buf = [0u8; RAMEN_ERROR_CODE_MAX_DIGITS];
        assert_eq!(
            RamenError::PacketPoly1305AuthFailed
                .render_ramen_error_code_decimal(&mut buf)
                .unwrap(),
            "34"
        );
        assert_eq!(
            RamenError::TomlDuplicateKeyDetected
                .render_ramen_error_code_decimal(&mut buf)
                .unwrap(),
            "143"
        );
        assert!(RamenError::SocketWriteFailed.is_ramen_error_retryable());
        assert!(!RamenError::PacketPoly1305AuthFailed.is_ramen_error_retryable());
    }

    #[test]
    fn rmn_pearson_table_is_strict_bijection() {
        let mut seen = [false; 256];
        for &val in RAMEN_PEARSON_TABLE.iter() {
            assert!(!seen[val as usize]);
            seen[val as usize] = true;
        }
        assert!(seen.iter().all(|&s| s));
    }

    #[test]
    fn rmn_poly1305_matches_rfc8439_section_2_5_2_vector() {
        let key: [u8; 32] = [
            0x85, 0xd6, 0xbe, 0x78, 0x57, 0x55, 0x6d, 0x33, 0x7f, 0x44, 0x52, 0xfe, 0x42, 0xd5,
            0x06, 0xa8, 0x01, 0x03, 0x80, 0x8a, 0xfb, 0x0d, 0xb2, 0xfd, 0x4a, 0xbf, 0xf6, 0xaf,
            0x41, 0x49, 0xf5, 0x1b,
        ];
        let msg = b"Cryptographic Forum Research Group";
        let expected_tag: [u8; 16] = [
            0xa8, 0x06, 0x1d, 0xc1, 0x30, 0x51, 0x36, 0xc6, 0xc2, 0x2b, 0x8b, 0xaf, 0x0c, 0x01,
            0x27, 0xa9,
        ];
        let computed = compute_poly1305_tag_rfc8439(&key, msg).unwrap();
        assert_eq!(computed, expected_tag);
        assert!(verify_poly1305_tag_constant_time(&expected_tag, &computed));
    }

    #[test]
    fn rmn_timestamp_mod_4096_handles_wraparound_and_rejects_stale_with_code_32() {
        assert!(check_timestamp_mod_4096_within_window(5, 4090).is_ok());
        assert!(check_timestamp_mod_4096_within_window(4090, 5).is_ok());
        assert!(check_timestamp_mod_4096_within_window(100, 70).is_ok());
        let err = check_timestamp_mod_4096_within_window(100, 69).unwrap_err();
        assert_eq!(err, RamenError::PacketTimestampOutsideWindow);
        assert_eq!(err.ramen_error_code(), 32);
    }

    #[test]
    fn rmn_encode_decode_japanese_utf8_roundtrip_and_tamper_rejected_with_code_34() {
        let mut pad_line = [0u8; RAMEN_PAD_LINE_SIZE];
        for (i, slot) in pad_line.iter_mut().enumerate() {
            *slot = ((i * 73 + 19) & 0xFF) as u8;
        }
        let idx = RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 7]);
        let sender = RamenCollaboratorId::parse_collaborator_id_u8(5).unwrap();
        let text = "お目覚めになりましたか。ラーメン二杯ください！";
        let meta = RamenOutboundFrameMeta {
            frame_pad_index: idx,
            frame_sender_id: sender,
            frame_timestamp_mod_4096: 1234,
            frame_confirmed_index_low6: 42,
            frame_reset_action: RamenResetAction::NormalConfirmation,
            frame_confirmed_rolling_byte: 0x7E,
        };

        let mut wire = [0u8; RAMEN_PACKET_SIZE];
        let _payload = encode_ramen_otp_packet(&meta, text, &pad_line, &mut wire).unwrap();

        let hdr = parse_ramen_packet_header_fail_fast(&wire, 1240).unwrap();
        let decoded = authenticate_and_decode_ramen_packet(&wire, hdr, &pad_line).unwrap();
        assert_eq!(decoded.read_decoded_message_str().unwrap(), text);

        let mut tampered = wire;
        tampered[5] ^= 0x01;
        let hdr_t = parse_ramen_packet_header_fail_fast(&tampered, 1240).unwrap();
        let err = authenticate_and_decode_ramen_packet(&tampered, hdr_t, &pad_line).unwrap_err();
        assert_eq!(err, RamenError::PacketPoly1305AuthFailed);
        assert_eq!(err.ramen_error_code(), 34);
    }

    #[test]
    fn rmn_toml_loader_roundtrip_and_rejects_duplicate_key_with_code_143() {
        let tmp = TempDirGuardForTests::create_temp_dir("toml_dup");
        let cfg_file = tmp.dir_path.join("ramen.toml");
        let cfg_abs =
            RamenAbsolutePath::parse_absolute_path_text(cfg_file.to_str().unwrap()).unwrap();
        let send_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("alice_to_bob_pad").to_str().unwrap(),
        )
        .unwrap();
        let recv_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("bob_to_alice_pad").to_str().unwrap(),
        )
        .unwrap();

        let peer = RamenPeerConfigRecord::assemble_validated_peer_record(
            RamenIdentityName::parse_identity_name_text("bob").unwrap(),
            RamenDisplayName::parse_display_name_text("麺客").unwrap(),
            RamenCollaboratorId::parse_collaborator_id_u8(2).unwrap(),
            RamenEndpoint::assemble_validated_endpoint(
                RamenIpAddress::parse_ipv4_dotted_quad_text("127.0.0.1").unwrap(),
                RamenUdpPort::parse_udp_port_decimal_text("41002").unwrap(),
            )
            .unwrap(),
            send_abs,
            recv_abs,
        )
        .unwrap();
        let mut roster = RamenPeerRoster::create_empty_ramen_peer_roster();
        roster.append_ramen_peer_record(peer).unwrap();
        let custom_palette = RamenTuiColorPalette::assemble_validated_tui_palette(
            RamenRgbColor::parse_rgb_triplet_text("30, 120, 40").unwrap(),
            RamenRgbColor::parse_rgb_triplet_text("18, 8, 28").unwrap(),
            RamenRgbColor::parse_rgb_triplet_text("90,225,105").unwrap(),
            RamenRgbColor::parse_rgb_triplet_text("200,135,65").unwrap(),
        )
        .unwrap();
        let app_cfg = RamenAppConfig::assemble_validated_app_config(
            RamenIdentityName::parse_identity_name_text("alice").unwrap(),
            RamenDisplayName::parse_display_name_text("店主").unwrap(),
            RamenCollaboratorId::parse_collaborator_id_u8(1).unwrap(),
            RamenEndpoint::assemble_validated_endpoint(
                RamenIpAddress::parse_ipv4_dotted_quad_text("127.0.0.1").unwrap(),
                RamenUdpPort::parse_udp_port_decimal_text("41001").unwrap(),
            )
            .unwrap(),
            custom_palette,
            roster,
        )
        .unwrap();

        write_ramen_app_config_to_toml(&cfg_abs, &app_cfg).unwrap();
        let loaded = load_ramen_app_config_from_toml(&cfg_abs).unwrap();
        assert_eq!(
            loaded
                .borrow_local_self_name()
                .read_identity_name_str()
                .unwrap(),
            "alice"
        );
        assert_eq!(
            loaded
                .borrow_local_self_display_name()
                .read_display_name_str()
                .unwrap(),
            "店主"
        );
        assert_eq!(
            loaded
                .borrow_remote_peer_roster()
                .borrow_peer_record_at_slot(0)
                .unwrap()
                .borrow_peer_display_name()
                .read_display_name_str()
                .unwrap(),
            "麺客"
        );
        assert_eq!(loaded.read_tui_color_palette().unwrap(), custom_palette);

        let mut raw = fs::read_to_string(&cfg_file).unwrap();
        raw.push_str("\nself_port = 49999\n");
        fs::write(&cfg_file, raw).unwrap();
        let err = load_ramen_app_config_from_toml(&cfg_abs).unwrap_err();
        assert_eq!(err, RamenError::TomlDuplicateKeyDetected);
        assert_eq!(err.ramen_error_code(), 143);
    }

    #[test]
    fn rmn_asymmetric_pad_destruction_and_replay_rejection_with_code_164() {
        let tmp = TempDirGuardForTests::create_temp_dir("pad_asym");
        let alice_send = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("alice_to_bob_pad").to_str().unwrap(),
        )
        .unwrap();
        let bob_recv = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path
                .join("bob_copy_alice_to_bob_pad")
                .to_str()
                .unwrap(),
        )
        .unwrap();

        let created = generate_ramen_otp_padset_with_share_copy(
            &alice_send,
            &bob_recv,
            RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 255]),
        )
        .unwrap();
        assert_eq!(created, 256);

        let alice_page0 = tmp
            .dir_path
            .join("alice_to_bob_pad/padnest_0_000/pad_000/page_000");
        let bob_page0 = tmp
            .dir_path
            .join("bob_copy_alice_to_bob_pad/padnest_0_000/pad_000/page_000");
        assert_eq!(fs::metadata(&alice_page0).unwrap().len(), 32_768);
        assert_eq!(fs::metadata(&bob_page0).unwrap().len(), 32_768);

        let mut tx_pad_line = [0u8; RAMEN_PAD_LINE_SIZE];
        let used_idx = consume_next_tx_pad_line_destructive(&alice_send, &mut tx_pad_line).unwrap();
        assert_eq!(
            used_idx,
            RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 0])
        );
        assert_eq!(fs::metadata(&alice_page0).unwrap().len(), 32_640);
        assert_eq!(
            find_first_available_ramen_pad_index(&alice_send).unwrap(),
            Some(RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 1]))
        );

        let meta = RamenOutboundFrameMeta {
            frame_pad_index: used_idx,
            frame_sender_id: RamenCollaboratorId::parse_collaborator_id_u8(1).unwrap(),
            frame_timestamp_mod_4096: 500,
            frame_confirmed_index_low6: 0,
            frame_reset_action: RamenResetAction::NoPeerPacketYet,
            frame_confirmed_rolling_byte: 0,
        };
        let mut wire = [0u8; RAMEN_PACKET_SIZE];
        encode_ramen_otp_packet(&meta, "こんにちは", &tx_pad_line, &mut wire).unwrap();

        // Forged packet fails Poly1305 and leaves Bob's receive page_000 untouched.
        let mut forged = wire;
        forged[30] ^= 0xFF;
        let mut rx_pad_line = [0u8; RAMEN_PAD_LINE_SIZE];
        read_rx_pad_line_nondestructive(&bob_recv, used_idx, &mut rx_pad_line).unwrap();
        let hdr = parse_ramen_packet_header_fail_fast(&forged, 502).unwrap();
        assert_eq!(
            authenticate_and_decode_ramen_packet(&forged, hdr, &rx_pad_line).unwrap_err(),
            RamenError::PacketPoly1305AuthFailed
        );
        assert_eq!(fs::metadata(&bob_page0).unwrap().len(), 32_768);

        let hdr_ok = parse_ramen_packet_header_fail_fast(&wire, 502).unwrap();
        let decoded = authenticate_and_decode_ramen_packet(&wire, hdr_ok, &rx_pad_line).unwrap();
        assert_eq!(decoded.read_decoded_message_str().unwrap(), "こんにちは");

        let mut prune_cursor: u32 = 0;
        burn_authenticated_rx_pad_line_and_prune(&bob_recv, used_idx, 0, &mut prune_cursor)
            .unwrap();
        assert_eq!(fs::metadata(&bob_page0).unwrap().len(), 32_640);

        let replay_err =
            read_rx_pad_line_nondestructive(&bob_recv, used_idx, &mut rx_pad_line).unwrap_err();
        assert_eq!(replay_err, RamenError::PadLineNotFound);
        assert_eq!(replay_err.ramen_error_code(), 164);
    }

    #[test]
    fn rmn_escrow_reorders_cleanly_and_timeout_turns_red_then_two_party_reset_restores_green() {
        let mut alice_sess = RamenPeerSessionState::create_initial_peer_session_state(0);
        let mut bob_sess = RamenPeerSessionState::create_initial_peer_session_state(0);
        let alice_id = RamenCollaboratorId::parse_collaborator_id_u8(1).unwrap();
        let bob_id = RamenCollaboratorId::parse_collaborator_id_u8(2).unwrap();
        let pad_line = [0x5Au8; RAMEN_PAD_LINE_SIZE];

        let make_pkt = |idx_u32: u32,
                        sender: RamenCollaboratorId,
                        text: &str,
                        conf_low6: u8,
                        action: RamenResetAction,
                        conf_roll: u8|
         -> (RamenDecodedPacket, [u8; RAMEN_PAYLOAD_LEN]) {
            let meta = RamenOutboundFrameMeta {
                frame_pad_index: RamenPadLineIndex::from_pad_index_u32(idx_u32),
                frame_sender_id: sender,
                frame_timestamp_mod_4096: 100,
                frame_confirmed_index_low6: conf_low6,
                frame_reset_action: action,
                frame_confirmed_rolling_byte: conf_roll,
            };
            let mut wire = [0u8; RAMEN_PACKET_SIZE];
            let payload = encode_ramen_otp_packet(&meta, text, &pad_line, &mut wire).unwrap();
            let hdr = parse_ramen_packet_header_fail_fast(&wire, 100).unwrap();
            let dec = authenticate_and_decode_ramen_packet(&wire, hdr, &pad_line).unwrap();
            (dec, payload)
        };

        let (p0, pl0) = make_pkt(0, alice_id, "msg0", 0, RamenResetAction::NoPeerPacketYet, 0);
        alice_sess
            .record_outbound_sent_packet(
                RamenPadLineIndex::from_pad_index_u32(0),
                &pl0,
                RamenResetAction::NoPeerPacketYet,
            )
            .unwrap();
        let (p1, pl1) = make_pkt(1, alice_id, "msg1", 0, RamenResetAction::NoPeerPacketYet, 0);
        alice_sess
            .record_outbound_sent_packet(
                RamenPadLineIndex::from_pad_index_u32(1),
                &pl1,
                RamenResetAction::NoPeerPacketYet,
            )
            .unwrap();
        let (p2, pl2) = make_pkt(2, alice_id, "msg2", 0, RamenResetAction::NoPeerPacketYet, 0);
        alice_sess
            .record_outbound_sent_packet(
                RamenPadLineIndex::from_pad_index_u32(2),
                &pl2,
                RamenResetAction::NoPeerPacketYet,
            )
            .unwrap();

        assert_eq!(
            bob_sess
                .evaluate_authenticated_inbound_packet(p0, 1000)
                .unwrap()
                .read_delivery_batch_len(),
            1
        );
        assert_eq!(
            bob_sess
                .evaluate_authenticated_inbound_packet(p2, 1100)
                .unwrap()
                .read_delivery_batch_len(),
            0
        );
        assert_eq!(
            bob_sess
                .evaluate_authenticated_inbound_packet(p1, 1300)
                .unwrap()
                .read_delivery_batch_len(),
            2
        );

        let (conf_idx, conf_act, conf_roll) = bob_sess.read_outbound_confirmation_fields(None);
        let (bob_reply, bob_pl) = make_pkt(0, bob_id, "了解", conf_idx, conf_act, conf_roll);
        bob_sess
            .record_outbound_sent_packet(
                RamenPadLineIndex::from_pad_index_u32(0),
                &bob_pl,
                conf_act,
            )
            .unwrap();
        alice_sess
            .evaluate_authenticated_inbound_packet(bob_reply, 1400)
            .unwrap();
        assert_eq!(
            alice_sess.read_peer_traffic_light_state(),
            RamenTrafficLightState::Healthy
        );

        let (p4, pl4) = make_pkt(4, alice_id, "msg4", 0, RamenResetAction::NoPeerPacketYet, 0);
        alice_sess
            .record_outbound_sent_packet(
                RamenPadLineIndex::from_pad_index_u32(4),
                &pl4,
                RamenResetAction::NoPeerPacketYet,
            )
            .unwrap();
        bob_sess
            .evaluate_authenticated_inbound_packet(p4, 2000)
            .unwrap();
        bob_sess.poll_expired_escrow_packets(4000).unwrap();
        assert_eq!(
            bob_sess.read_peer_traffic_light_state(),
            RamenTrafficLightState::Broken
        );

        assert_eq!(
            bob_sess.initiate_or_confirm_local_reset(),
            RamenResetControlDirective::SendResetRequest
        );
        let (c_idx, c_act, c_roll) = bob_sess
            .read_outbound_confirmation_fields(Some(RamenResetAction::RequestTrafficLightReset));
        let (req_pkt, _) = make_pkt(1, bob_id, "", c_idx, c_act, c_roll);
        assert_eq!(
            alice_sess
                .evaluate_authenticated_inbound_packet(req_pkt, 4100)
                .unwrap()
                .read_delivery_event_at(0),
            Some(RamenSessionDeliveryEvent::PeerRequestedReset)
        );

        assert_eq!(
            alice_sess.initiate_or_confirm_local_reset(),
            RamenResetControlDirective::SendResetConfirmAndAnnounce
        );
        let (ac_idx, ac_act, ac_roll) = alice_sess
            .read_outbound_confirmation_fields(Some(RamenResetAction::ConfirmTrafficLightReset));
        let (ok_pkt, _) = make_pkt(5, alice_id, "", ac_idx, ac_act, ac_roll);
        assert_eq!(
            bob_sess
                .evaluate_authenticated_inbound_packet(ok_pkt, 4200)
                .unwrap()
                .read_delivery_event_at(0),
            Some(RamenSessionDeliveryEvent::ResetCompleted)
        );
        assert_eq!(
            bob_sess.read_peer_traffic_light_state(),
            RamenTrafficLightState::Healthy
        );
    }

    #[test]
    fn rmn_split_next_utf8_packet_chunk_preserves_multibyte_japanese_boundaries() {
        let long_jp = "麺".repeat(35);
        let (chunk1, rest1) = split_next_utf8_packet_chunk(&long_jp);
        assert_eq!(chunk1.len(), 93);
        assert_eq!(chunk1.chars().count(), 31);
        assert_eq!(rest1.chars().count(), 4);
    }

    #[test]
    fn rmn_absolute_path_rejects_parent_traversal_and_control_bytes_with_code_118() {
        let err_dots =
            RamenAbsolutePath::parse_absolute_path_text("/tmp/profiles/../etc/passwd").unwrap_err();
        assert_eq!(err_dots, RamenError::ConfigPathInvalidComponent);
        assert_eq!(err_dots.ramen_error_code(), 118);

        let err_nl = RamenAbsolutePath::parse_absolute_path_text("/tmp/a\nb").unwrap_err();
        assert_eq!(err_nl, RamenError::ConfigPathInvalidComponent);
        assert_eq!(err_nl.ramen_error_code(), 118);
    }

    #[test]
    fn rmn_movable_profile_derives_canonical_paths_after_directory_move() {
        let tmp = TempDirGuardForTests::create_temp_dir("movable_profile");
        let dir_a = tmp.dir_path.join("loc_a/profiles/local_users/alice");
        let dir_b = tmp.dir_path.join("loc_b/profiles/local_users/alice");
        fs::create_dir_all(&dir_a).unwrap();
        fs::create_dir_all(dir_b.parent().unwrap()).unwrap();

        let dir_a_abs =
            RamenAbsolutePath::parse_absolute_path_text(dir_a.to_str().unwrap()).unwrap();
        let alice = RamenIdentityName::parse_identity_name_text("alice").unwrap();
        let bob = RamenIdentityName::parse_identity_name_text("bob").unwrap();
        let send_a = build_canonical_send_pad_path(&dir_a_abs, &alice, &bob).unwrap();
        let recv_a = build_canonical_receive_pad_path(&dir_a_abs, &alice, &bob).unwrap();

        let bob_display = RamenDisplayName::from_identity_name(&bob).unwrap();
        let alice_display = RamenDisplayName::from_identity_name(&alice).unwrap();
        let peer = RamenPeerConfigRecord::assemble_validated_peer_record(
            bob,
            bob_display,
            RamenCollaboratorId::parse_collaborator_id_u8(2).unwrap(),
            RamenEndpoint::assemble_validated_endpoint(
                RamenIpAddress::parse_ipv4_dotted_quad_text("127.0.0.1").unwrap(),
                RamenUdpPort::parse_udp_port_decimal_text("41002").unwrap(),
            )
            .unwrap(),
            send_a,
            recv_a,
        )
        .unwrap();
        let mut roster = RamenPeerRoster::create_empty_ramen_peer_roster();
        roster.append_ramen_peer_record(peer).unwrap();
        let cfg = RamenAppConfig::assemble_validated_app_config(
            alice,
            alice_display,
            RamenCollaboratorId::parse_collaborator_id_u8(1).unwrap(),
            RamenEndpoint::assemble_validated_endpoint(
                RamenIpAddress::parse_ipv4_dotted_quad_text("127.0.0.1").unwrap(),
                RamenUdpPort::parse_udp_port_decimal_text("41001").unwrap(),
            )
            .unwrap(),
            RamenTuiColorPalette::default_ramen_tui_palette(),
            roster,
        )
        .unwrap();

        let toml_a = build_profile_config_toml_path(&dir_a_abs).unwrap();
        write_ramen_app_config_to_toml(&toml_a, &cfg).unwrap();
        fs::rename(&dir_a, &dir_b).unwrap();

        let dir_b_abs =
            RamenAbsolutePath::parse_absolute_path_text(dir_b.to_str().unwrap()).unwrap();
        let toml_b = build_profile_config_toml_path(&dir_b_abs).unwrap();
        let loaded = load_ramen_app_config_from_toml(&toml_b).unwrap();
        let loaded_peer = loaded
            .borrow_remote_peer_roster()
            .borrow_peer_record_at_slot(0)
            .unwrap();

        assert_eq!(
            loaded_peer
                .borrow_peer_tx_pad_root()
                .read_absolute_path_str()
                .unwrap(),
            format!("{}/alice_to_bob_pad", dir_b.to_str().unwrap())
        );
        assert_eq!(
            loaded_peer
                .borrow_peer_rx_pad_root()
                .read_absolute_path_str()
                .unwrap(),
            format!(
                "{}/remote_collab/bob/bob_to_alice_pad",
                dir_b.to_str().unwrap()
            )
        );
    }

    #[test]
    fn rmn_streaming_profile_walk_finds_prunes_and_selects_nth_profile() {
        let tmp = TempDirGuardForTests::create_temp_dir("stream_walk_profiles");
        let base_abs =
            RamenAbsolutePath::parse_absolute_path_text(tmp.dir_path.to_str().unwrap()).unwrap();

        // Empty directory finds 0 profiles.
        let empty_summary = walk_profile_directories_streaming(&base_abs, |_, _| {
            Ok(RamenProfileWalkAction::ContinueWalk)
        })
        .unwrap();
        assert_eq!(empty_summary.read_walk_discovered_profile_count(), 0);
        assert!(
            empty_summary
                .borrow_first_discovered_profile_dir()
                .is_none()
        );

        // Missing directory returns ProfileNotFound (119).
        let missing_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("does_not_exist").to_str().unwrap(),
        )
        .unwrap();
        let missing_err = walk_profile_directories_streaming(&missing_abs, |_, _| {
            Ok(RamenProfileWalkAction::ContinueWalk)
        })
        .unwrap_err();
        assert_eq!(missing_err, RamenError::ProfileNotFound);
        assert_eq!(missing_err.ramen_error_code(), 119);

        // Create two valid profiles, one empty dir, and a nested fake toml inside a profile
        // (which must be pruned and never reported).
        let local_users = tmp.dir_path.join("profiles/local_users");
        let alice_dir = local_users.join("alice");
        let bob_dir = local_users.join("bob");
        fs::create_dir_all(alice_dir.join("nested_sub")).unwrap();
        fs::create_dir_all(&bob_dir).unwrap();
        fs::create_dir_all(local_users.join("empty_dir")).unwrap();
        fs::write(alice_dir.join("ramen.toml"), "self_name = \"alice\"\n").unwrap();
        fs::write(alice_dir.join("nested_sub/ramen.toml"), "# pruned\n").unwrap();
        fs::write(bob_dir.join("ramen.toml"), "self_name = \"bob\"\n").unwrap();

        // Depth 0 direct profile check returns immediately with count 1.
        let alice_abs =
            RamenAbsolutePath::parse_absolute_path_text(alice_dir.to_str().unwrap()).unwrap();
        let direct_summary = walk_profile_directories_streaming(&alice_abs, |_, _| {
            Ok(RamenProfileWalkAction::ContinueWalk)
        })
        .unwrap();
        assert_eq!(direct_summary.read_walk_discovered_profile_count(), 1);
        assert_eq!(
            direct_summary.borrow_first_discovered_profile_dir(),
            Some(&alice_abs)
        );

        // Pass 1 across base_abs finds exactly 2 profiles (ignoring empty_dir and nested_sub).
        let mut seen_paths: Vec<String> = Vec::new();
        let summary = walk_profile_directories_streaming(&base_abs, |idx, dir| {
            assert_eq!(idx, seen_paths.len() + 1);
            seen_paths.push(dir.read_absolute_path_str().unwrap().to_string());
            Ok(RamenProfileWalkAction::ContinueWalk)
        })
        .unwrap();
        assert_eq!(summary.read_walk_discovered_profile_count(), 2);
        assert_eq!(seen_paths.len(), 2);
        assert_eq!(
            summary
                .borrow_first_discovered_profile_dir()
                .unwrap()
                .read_absolute_path_str()
                .unwrap(),
            seen_paths[0]
        );

        // Pass 2 selects each index matching Pass 1.
        let picked_1 = select_nth_profile_directory_from_walk(&base_abs, 1).unwrap();
        let picked_2 = select_nth_profile_directory_from_walk(&base_abs, 2).unwrap();
        assert_eq!(picked_1.read_absolute_path_str().unwrap(), seen_paths[0]);
        assert_eq!(picked_2.read_absolute_path_str().unwrap(), seen_paths[1]);

        // Out-of-range selections return ProfileSelectionInvalid (122).
        let zero_err = select_nth_profile_directory_from_walk(&base_abs, 0).unwrap_err();
        assert_eq!(zero_err, RamenError::ProfileSelectionInvalid);
        assert_eq!(zero_err.ramen_error_code(), 122);

        let oob_err = select_nth_profile_directory_from_walk(&base_abs, 3).unwrap_err();
        assert_eq!(oob_err, RamenError::ProfileSelectionInvalid);
        assert_eq!(oob_err.ramen_error_code(), 122);
    }

    #[test]
    fn rmn_share_copy_generation_and_secure_wipe_leave_profile_intact_and_reject_symlinks() {
        let tmp = TempDirGuardForTests::create_temp_dir("share_wipe");
        let profile_path = tmp.dir_path.join("profiles/local_users/alice");
        fs::create_dir_all(&profile_path).unwrap();
        fs::write(profile_path.join("ramen.toml"), "# keep\n").unwrap();

        let profile_abs =
            RamenAbsolutePath::parse_absolute_path_text(profile_path.to_str().unwrap()).unwrap();
        let alice = RamenIdentityName::parse_identity_name_text("alice").unwrap();
        let bob = RamenIdentityName::parse_identity_name_text("bob").unwrap();

        let send_abs = build_canonical_send_pad_path(&profile_abs, &alice, &bob).unwrap();
        let share_abs = build_canonical_share_pad_path(&profile_abs, &alice, &bob).unwrap();
        let created = generate_ramen_otp_padset_with_share_copy(
            &send_abs,
            &share_abs,
            RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 255]),
        )
        .unwrap();
        assert_eq!(created, 256);

        let mut send_line = [0u8; RAMEN_PAD_LINE_SIZE];
        let mut share_line = [0u8; RAMEN_PAD_LINE_SIZE];
        let idx0 = RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 0]);
        read_rx_pad_line_nondestructive(&send_abs, idx0, &mut send_line).unwrap();
        read_rx_pad_line_nondestructive(&share_abs, idx0, &mut share_line).unwrap();
        assert_eq!(send_line, share_line);

        assert!(securely_wipe_and_remove_profile_share_directory(&profile_abs).unwrap());
        assert!(!profile_path.join("share").exists());
        assert!(profile_path.join("ramen.toml").exists());
        assert!(profile_path.join("alice_to_bob_pad").exists());
        assert!(!securely_wipe_and_remove_profile_share_directory(&profile_abs).unwrap());

        #[cfg(unix)]
        {
            let outside_secret = tmp.dir_path.join("outside_keep.txt");
            fs::write(&outside_secret, b"DO_NOT_OVERWRITE").unwrap();
            let share_dir = profile_path.join("share/bob");
            fs::create_dir_all(&share_dir).unwrap();
            std::os::unix::fs::symlink(&outside_secret, share_dir.join("stray_link")).unwrap();

            let err = securely_wipe_and_remove_profile_share_directory(&profile_abs).unwrap_err();
            assert_eq!(err, RamenError::PadShareSymlinkDetected);
            assert_eq!(err.ramen_error_code(), 171);
            assert_eq!(fs::read(&outside_secret).unwrap(), b"DO_NOT_OVERWRITE");
        }
    }

    #[test]
    fn rmn_ipv6_toml_roundtrip_and_rejects_unspecified_peer_and_mixed_families() {
        let tmp = TempDirGuardForTests::create_temp_dir("ipv6_roundtrip");
        let cfg_file = tmp.dir_path.join("ramen.toml");
        let cfg_abs =
            RamenAbsolutePath::parse_absolute_path_text(cfg_file.to_str().unwrap()).unwrap();
        let send_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("alice_to_bob_pad").to_str().unwrap(),
        )
        .unwrap();
        let recv_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("bob_to_alice_pad").to_str().unwrap(),
        )
        .unwrap();

        let bob_id_name = RamenIdentityName::parse_identity_name_text("bob").unwrap();
        let bob_disp = RamenDisplayName::from_identity_name(&bob_id_name).unwrap();
        let alice_id_name = RamenIdentityName::parse_identity_name_text("alice").unwrap();
        let alice_disp = RamenDisplayName::from_identity_name(&alice_id_name).unwrap();

        let bad_unspec = RamenPeerConfigRecord::assemble_validated_peer_record(
            bob_id_name,
            bob_disp,
            RamenCollaboratorId::parse_collaborator_id_u8(2).unwrap(),
            RamenEndpoint::assemble_validated_endpoint(
                RamenIpAddress::parse_ipv6_text("::").unwrap(),
                RamenUdpPort::parse_udp_port_decimal_text("41002").unwrap(),
            )
            .unwrap(),
            send_abs.clone(),
            recv_abs.clone(),
        )
        .unwrap_err();
        assert_eq!(bad_unspec, RamenError::ConfigPeerIpCannotBeUnspecified);
        assert_eq!(bad_unspec.ramen_error_code(), 123);

        let peer = RamenPeerConfigRecord::assemble_validated_peer_record(
            bob_id_name,
            bob_disp,
            RamenCollaboratorId::parse_collaborator_id_u8(2).unwrap(),
            RamenEndpoint::assemble_validated_endpoint(
                RamenIpAddress::parse_ipv6_text("2001:db8::2").unwrap(),
                RamenUdpPort::parse_udp_port_decimal_text("41002").unwrap(),
            )
            .unwrap(),
            send_abs,
            recv_abs,
        )
        .unwrap();
        let mut roster = RamenPeerRoster::create_empty_ramen_peer_roster();
        roster.append_ramen_peer_record(peer).unwrap();

        let mixed_err = RamenAppConfig::assemble_validated_app_config(
            alice_id_name,
            alice_disp,
            RamenCollaboratorId::parse_collaborator_id_u8(1).unwrap(),
            RamenEndpoint::assemble_validated_endpoint(
                RamenIpAddress::parse_ipv4_dotted_quad_text("0.0.0.0").unwrap(),
                RamenUdpPort::parse_udp_port_decimal_text("41001").unwrap(),
            )
            .unwrap(),
            RamenTuiColorPalette::default_ramen_tui_palette(),
            roster.clone(),
        )
        .unwrap_err();
        assert_eq!(mixed_err, RamenError::ConfigMixedIpFamiliesNotAllowed);
        assert_eq!(mixed_err.ramen_error_code(), 126);

        let v6_cfg = RamenAppConfig::assemble_validated_app_config(
            alice_id_name,
            alice_disp,
            RamenCollaboratorId::parse_collaborator_id_u8(1).unwrap(),
            RamenEndpoint::assemble_validated_endpoint(
                RamenIpAddress::parse_ipv6_text("::").unwrap(),
                RamenUdpPort::parse_udp_port_decimal_text("41001").unwrap(),
            )
            .unwrap(),
            RamenTuiColorPalette::default_ramen_tui_palette(),
            roster,
        )
        .unwrap();

        write_ramen_app_config_to_toml(&cfg_abs, &v6_cfg).unwrap();
        let loaded = load_ramen_app_config_from_toml(&cfg_abs).unwrap();
        assert_eq!(
            loaded.read_local_ip_protocol_family().unwrap(),
            RamenIpProtocolFamily::Ipv6
        );
        let loaded_peer = loaded
            .borrow_remote_peer_roster()
            .borrow_peer_record_at_slot(0)
            .unwrap();
        assert_eq!(
            loaded_peer
                .borrow_peer_endpoint()
                .read_endpoint_socket_addr()
                .unwrap()
                .to_string(),
            "[2001:db8::2]:41002"
        );
    }

    #[test]
    fn rmn_error_log_appends_terse_code_and_rejects_symlink() {
        let tmp = TempDirGuardForTests::create_temp_dir("err_log");
        let log_file = tmp.dir_path.join("ramen_error.log");
        let log_abs =
            RamenAbsolutePath::parse_absolute_path_text(log_file.to_str().unwrap()).unwrap();

        append_ramen_error_log_entry(
            &log_abs,
            RamenError::PacketTimestampOutsideWindow,
            "rx_drop",
        )
        .unwrap();
        let content = fs::read_to_string(&log_file).unwrap();
        assert!(content.contains("RMN-32"));

        #[cfg(unix)]
        {
            let target = tmp.dir_path.join("do_not_touch.txt");
            fs::write(&target, b"SAFE").unwrap();
            let link_path = tmp.dir_path.join("link_log.log");
            std::os::unix::fs::symlink(&target, &link_path).unwrap();
            let link_abs =
                RamenAbsolutePath::parse_absolute_path_text(link_path.to_str().unwrap()).unwrap();
            let err =
                append_ramen_error_log_entry(&link_abs, RamenError::SocketWriteFailed, "test")
                    .unwrap_err();
            assert_eq!(err, RamenError::ErrorLogWriteFailed);
            assert_eq!(err.ramen_error_code(), 308);
            assert_eq!(fs::read(&target).unwrap(), b"SAFE");
        }
    }

    #[test]
    fn rmn_display_name_accepts_utf8_and_rejects_empty_control_quote_oversized_with_code_127() {
        let valid = RamenDisplayName::parse_display_name_text("海老天そば").unwrap();
        assert_eq!(valid.read_display_name_str().unwrap(), "海老天そば");

        for bad in ["", "   ", "bad\"quote", "bad\nline", "bad\x1besc"] {
            let err = RamenDisplayName::parse_display_name_text(bad).unwrap_err();
            assert_eq!(err, RamenError::ConfigDisplayNameInvalid);
            assert_eq!(err.ramen_error_code(), 127);
        }

        let too_long = "麺".repeat(17); // 51 bytes > RAMEN_DISPLAY_NAME_MAX_BYTES (48)
        let err = RamenDisplayName::parse_display_name_text(&too_long).unwrap_err();
        assert_eq!(err, RamenError::ConfigDisplayNameInvalid);
        assert_eq!(err.ramen_error_code(), 127);
    }

    #[test]
    fn rmn_rgb_color_parses_valid_and_rejects_invalid_triplets_with_code_128() {
        let parsed = RamenRgbColor::parse_rgb_triplet_text("0, 128, 255").unwrap();
        assert_eq!(parsed.read_rgb_channels().unwrap(), (0, 128, 255));

        for bad in ["", "1,2", "1,2,3,4", "256,0,0", "01,2,3", "-1,2,3", "a,b,c"] {
            let err = RamenRgbColor::parse_rgb_triplet_text(bad).unwrap_err();
            assert_eq!(err, RamenError::ConfigColorRgbInvalid);
            assert_eq!(err.ramen_error_code(), 128);
        }
    }

    #[test]
    fn rmn_toml_loader_defaults_missing_display_names_and_palette_cleanly() {
        let tmp = TempDirGuardForTests::create_temp_dir("toml_legacy_defaults");
        let cfg_file = tmp.dir_path.join("ramen.toml");
        fs::write(
            &cfg_file,
            "self_name = \"alice\"\n\
                         self_id = 1\n\
                         self_ip4 = \"127.0.0.1\"\n\
                         self_port = 41001\n\
                         peer_count = 1\n\
                         peer_1_name = \"bob\"\n\
                         peer_1_id = 2\n\
                         peer_1_ip4 = \"127.0.0.1\"\n\
                         peer_1_port = 41002\n",
        )
        .unwrap();

        let cfg_abs =
            RamenAbsolutePath::parse_absolute_path_text(cfg_file.to_str().unwrap()).unwrap();
        let loaded = load_ramen_app_config_from_toml(&cfg_abs).unwrap();
        assert_eq!(
            loaded
                .borrow_local_self_display_name()
                .read_display_name_str()
                .unwrap(),
            "alice"
        );
        assert_eq!(
            loaded
                .borrow_remote_peer_roster()
                .borrow_peer_record_at_slot(0)
                .unwrap()
                .borrow_peer_display_name()
                .read_display_name_str()
                .unwrap(),
            "bob"
        );
        assert_eq!(
            loaded.read_tui_color_palette().unwrap(),
            RamenTuiColorPalette::default_ramen_tui_palette()
        );
    }

    #[test]
    fn rmn_ipv4_and_ipv6_validation_rejects_malformed_inputs_with_exact_codes() {
        assert_eq!(
            RamenIpAddress::parse_ipv4_dotted_quad_text("127.0.a.1")
                .unwrap_err()
                .ramen_error_code(),
            101
        );
        assert_eq!(
            RamenIpAddress::parse_ipv4_dotted_quad_text("127..0.1")
                .unwrap_err()
                .ramen_error_code(),
            102
        );
        assert_eq!(
            RamenIpAddress::parse_ipv4_dotted_quad_text("127.01.0.1")
                .unwrap_err()
                .ramen_error_code(),
            103
        );
        assert_eq!(
            RamenIpAddress::parse_ipv4_dotted_quad_text("127.0.0.256")
                .unwrap_err()
                .ramen_error_code(),
            104
        );
        assert_eq!(
            RamenIpAddress::parse_ipv4_dotted_quad_text("127.0.0")
                .unwrap_err()
                .ramen_error_code(),
            105
        );
        assert_eq!(
            RamenIpProtocolFamily::parse_ip_type_text("ipv5")
                .unwrap_err()
                .ramen_error_code(),
            124
        );
        for bad_v6 in ["", "[2001:db8::1]", "fe80::1%eth0", "not_ipv6"] {
            assert_eq!(
                RamenIpAddress::parse_ipv6_text(bad_v6)
                    .unwrap_err()
                    .ramen_error_code(),
                125
            );
        }
    }

    #[test]
    fn rmn_port_identity_path_and_id_validation_reject_invalid_inputs_with_exact_codes() {
        for bad_port in ["", "0", "080", "70000", "abc"] {
            assert_eq!(
                RamenUdpPort::parse_udp_port_decimal_text(bad_port)
                    .unwrap_err()
                    .ramen_error_code(),
                100
            );
        }
        assert_eq!(
            RamenIdentityName::parse_identity_name_text("")
                .unwrap_err()
                .ramen_error_code(),
            106
        );
        assert_eq!(
            RamenIdentityName::parse_identity_name_text("bad name!")
                .unwrap_err()
                .ramen_error_code(),
            107
        );
        assert_eq!(
            RamenIdentityName::parse_identity_name_text(&"a".repeat(33))
                .unwrap_err()
                .ramen_error_code(),
            108
        );
        let too_long_path = format!("/{}", "a".repeat(RAMEN_ABSOLUTE_PATH_MAX_BYTES));
        assert_eq!(
            RamenAbsolutePath::parse_absolute_path_text(&too_long_path)
                .unwrap_err()
                .ramen_error_code(),
            109
        );
        assert_eq!(
            RamenAbsolutePath::parse_absolute_path_text("relative/path")
                .unwrap_err()
                .ramen_error_code(),
            110
        );
        for bad_id in ["", "0", "01", "16", "x"] {
            assert_eq!(
                RamenCollaboratorId::parse_collaborator_id_decimal_text(bad_id)
                    .unwrap_err()
                    .ramen_error_code(),
                111
            );
        }
    }

    #[test]
    fn rmn_packet_validation_rejects_length_sender_payload_utf8_padding_and_lookback() {
        assert_eq!(
            parse_ramen_packet_header_fail_fast(&[0u8; 10], 100)
                .unwrap_err()
                .ramen_error_code(),
            30
        );

        let mut zero_sender_pkt = [0u8; RAMEN_PACKET_SIZE];
        zero_sender_pkt[5] = 100;
        assert_eq!(
            parse_ramen_packet_header_fail_fast(&zero_sender_pkt, 100)
                .unwrap_err()
                .ramen_error_code(),
            31
        );

        let zero_pad = [0u8; RAMEN_PAD_LINE_SIZE];
        let meta = RamenOutboundFrameMeta {
            frame_pad_index: RamenPadLineIndex::from_pad_index_u32(1),
            frame_sender_id: RamenCollaboratorId::parse_collaborator_id_u8(1).unwrap(),
            frame_timestamp_mod_4096: 100,
            frame_confirmed_index_low6: 0,
            frame_reset_action: RamenResetAction::NoPeerPacketYet,
            frame_confirmed_rolling_byte: 0,
        };
        let mut wire = [0u8; RAMEN_PACKET_SIZE];
        assert_eq!(
            encode_ramen_otp_packet(
                &meta,
                &"a".repeat(RAMEN_PAYLOAD_LEN + 1),
                &zero_pad,
                &mut wire
            )
            .unwrap_err()
            .ramen_error_code(),
            37
        );
        assert_eq!(
            encode_ramen_otp_packet(&meta, "ab\0cd", &zero_pad, &mut wire)
                .unwrap_err()
                .ramen_error_code(),
            38
        );

        // Non-zero byte after NUL padding with valid Poly1305 tag -> code 36.
        let mut bad_pad_wire = [0u8; RAMEN_PACKET_SIZE];
        let packed_st = (1u16 << 12) | 100u16;
        bad_pad_wire[4..6].copy_from_slice(&packed_st.to_be_bytes());
        bad_pad_wire[RAMEN_PAYLOAD_OFFSET] = b'A';
        bad_pad_wire[RAMEN_PAYLOAD_OFFSET + 1] = 0x00;
        bad_pad_wire[RAMEN_PAYLOAD_OFFSET + 2] = b'B';
        let tag_pad =
            compute_poly1305_tag_rfc8439(&[0u8; RAMEN_PAD_MAC_KEY_LEN], &bad_pad_wire[0..102])
                .unwrap();
        bad_pad_wire[RAMEN_TAG_OFFSET..RAMEN_PACKET_SIZE].copy_from_slice(&tag_pad);
        let hdr_pad = parse_ramen_packet_header_fail_fast(&bad_pad_wire, 100).unwrap();
        assert_eq!(
            authenticate_and_decode_ramen_packet(&bad_pad_wire, hdr_pad, &zero_pad)
                .unwrap_err()
                .ramen_error_code(),
            36
        );

        // Invalid UTF-8 bytes with valid Poly1305 tag -> code 35.
        let mut bad_utf8_wire = [0u8; RAMEN_PACKET_SIZE];
        bad_utf8_wire[4..6].copy_from_slice(&packed_st.to_be_bytes());
        bad_utf8_wire[RAMEN_PAYLOAD_OFFSET] = 0xFF;
        bad_utf8_wire[RAMEN_PAYLOAD_OFFSET + 1] = 0xFE;
        let tag_utf8 =
            compute_poly1305_tag_rfc8439(&[0u8; RAMEN_PAD_MAC_KEY_LEN], &bad_utf8_wire[0..102])
                .unwrap();
        bad_utf8_wire[RAMEN_TAG_OFFSET..RAMEN_PACKET_SIZE].copy_from_slice(&tag_utf8);
        let hdr_utf8 = parse_ramen_packet_header_fail_fast(&bad_utf8_wire, 100).unwrap();
        assert_eq!(
            authenticate_and_decode_ramen_packet(&bad_utf8_wire, hdr_utf8, &zero_pad)
                .unwrap_err()
                .ramen_error_code(),
            35
        );

        // Lookback violation (> 8 packets behind highest authenticated) -> code 33.
        let mut session = RamenPeerSessionState::create_initial_peer_session_state(0);
        let meta_20 = RamenOutboundFrameMeta {
            frame_pad_index: RamenPadLineIndex::from_pad_index_u32(20),
            ..meta
        };
        encode_ramen_otp_packet(&meta_20, "hi", &zero_pad, &mut wire).unwrap();
        let hdr_20 = parse_ramen_packet_header_fail_fast(&wire, 100).unwrap();
        let dec_20 = authenticate_and_decode_ramen_packet(&wire, hdr_20, &zero_pad).unwrap();
        session
            .evaluate_authenticated_inbound_packet(dec_20, 1_000)
            .unwrap();
        assert_eq!(
            session
                .check_inbound_index_within_lookback(RamenPadLineIndex::from_pad_index_u32(11))
                .unwrap_err()
                .ramen_error_code(),
            33
        );
    }

    #[test]
    fn rmn_pad_manager_rejects_exhausted_wrong_len_and_symlink_with_exact_codes() {
        let tmp = TempDirGuardForTests::create_temp_dir("pad_errors");
        let empty_root =
            RamenAbsolutePath::parse_absolute_path_text(tmp.dir_path.to_str().unwrap()).unwrap();
        let mut pad_buf = [0u8; RAMEN_PAD_LINE_SIZE];
        assert_eq!(
            consume_next_tx_pad_line_destructive(&empty_root, &mut pad_buf)
                .unwrap_err()
                .ramen_error_code(),
            163
        );

        let pad_dir = tmp.dir_path.join("padnest_0_000/pad_000");
        fs::create_dir_all(&pad_dir).unwrap();
        let page0 = pad_dir.join("page_000");

        // Non-128-byte-multiple page file -> code 166.
        fs::write(&page0, b"too_short").unwrap();
        assert_eq!(
            read_rx_pad_line_nondestructive(
                &empty_root,
                RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 0]),
                &mut pad_buf,
            )
            .unwrap_err()
            .ramen_error_code(),
            166
        );

        // Oversized (> 32,768 bytes) page file -> code 166.
        fs::write(&page0, vec![0x55u8; 32_768 + RAMEN_PAD_LINE_SIZE]).unwrap();
        assert_eq!(
            read_rx_pad_line_nondestructive(
                &empty_root,
                RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 0]),
                &mut pad_buf,
            )
            .unwrap_err()
            .ramen_error_code(),
            166
        );

        #[cfg(unix)]
        {
            fs::remove_file(&page0).unwrap();
            let outside = tmp.dir_path.join("outside_pad_target");
            fs::write(&outside, vec![0x42u8; 32_768]).unwrap();
            std::os::unix::fs::symlink(&outside, &page0).unwrap();
            assert_eq!(
                consume_next_tx_pad_line_destructive(&empty_root, &mut pad_buf)
                    .unwrap_err()
                    .ramen_error_code(),
                170
            );
            assert_eq!(fs::read(&outside).unwrap(), vec![0x42u8; 32_768]);
        }
    }

    #[test]
    fn rmn_toml_scanner_rejects_missing_unterminated_newline_and_trailing_text() {
        let tmp = TempDirGuardForTests::create_temp_dir("toml_scan_errs");
        let file = tmp.dir_path.join("test.toml");
        let abs = RamenAbsolutePath::parse_absolute_path_text(file.to_str().unwrap()).unwrap();

        fs::write(&file, "self_name = \"alice\"\n").unwrap();
        assert_eq!(
            scan_unique_toml_field_no_heap::<32>(&abs, "missing_key")
                .err()
                .unwrap()
                .ramen_error_code(),
            134
        );

        fs::write(&file, "self_name = \"alice").unwrap();
        assert_eq!(
            scan_unique_toml_field_no_heap::<32>(&abs, "self_name")
                .err()
                .unwrap()
                .ramen_error_code(),
            136
        );

        fs::write(&file, "self_name = \"ali\nce\"\n").unwrap();
        assert_eq!(
            scan_unique_toml_field_no_heap::<32>(&abs, "self_name")
                .err()
                .unwrap()
                .ramen_error_code(),
            139
        );

        fs::write(&file, "self_name = \"alice\" extra\n").unwrap();
        assert_eq!(
            scan_unique_toml_field_no_heap::<32>(&abs, "self_name")
                .err()
                .unwrap()
                .ramen_error_code(),
            140
        );
    }

    #[test]
    fn rmn_pad_size_spec_computes_contiguous_totals_and_rejects_zero_and_oversized() {
        // 1 pad (256 pages = 65,536 lines) + 10 pages (2,560 lines) = 266 pages = 68,096 lines.
        let spec = RamenPadSizeSpec::assemble_pad_size_from_hierarchy_counts(0, 1, 10).unwrap();
        assert_eq!(spec.read_pad_size_total_lines().unwrap(), 68_096);
        assert_eq!(spec.read_pad_size_total_pages().unwrap(), 266);
        assert_eq!(
            spec.read_pad_size_last_inclusive_index()
                .unwrap()
                .read_pad_index_bytes()
                .unwrap(),
            [0, 1, 9, 255]
        );
        assert_eq!(
            spec.read_pad_size_total_files_with_share_copy().unwrap(),
            532
        );
        assert_eq!(
            spec.read_pad_size_logical_bytes_single_copy().unwrap(),
            68_096 * 128
        );
        assert_eq!(
            spec.read_pad_size_logical_bytes_with_share_copy().unwrap(),
            68_096 * 256
        );
        // 32 KiB page files align exactly to 4 KiB blocks (no 32x per-line bloat).
        assert_eq!(
            spec.read_pad_size_typical_disk_bytes_single_copy().unwrap(),
            266 * 32_768
        );
        assert_eq!(
            spec.read_pad_size_typical_disk_bytes_with_share_copy()
                .unwrap(),
            266 * 65_536
        );

        // Zero total pages -> PadSizeSpecInvalid (173).
        let zero_err =
            RamenPadSizeSpec::assemble_pad_size_from_hierarchy_counts(0, 0, 0).unwrap_err();
        assert_eq!(zero_err, RamenError::PadSizeSpecInvalid);
        assert_eq!(zero_err.ramen_error_code(), 173);

        // Exceeds setup ceiling (1 full padnest_0 = 16,777,216 lines) -> PadSizeExceedsSetupLimit (174).
        let huge_err =
            RamenPadSizeSpec::assemble_pad_size_from_hierarchy_counts(1, 0, 0).unwrap_err();
        assert_eq!(huge_err, RamenError::PadSizeExceedsSetupLimit);
        assert_eq!(huge_err.ramen_error_code(), 174);

        // Overflow on u64::MAX -> PadSizeExceedsSetupLimit (174).
        let ovf_err =
            RamenPadSizeSpec::assemble_pad_size_from_hierarchy_counts(u64::MAX, 0, 0).unwrap_err();
        assert_eq!(ovf_err, RamenError::PadSizeExceedsSetupLimit);
        assert_eq!(ovf_err.ramen_error_code(), 174);
    }

    #[test]
    fn rmn_contiguous_pad_generation_fills_page_000_completely_before_page_001() {
        let tmp = TempDirGuardForTests::create_temp_dir("pad_contiguous_rollover");
        let send_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("alice_to_bob_pad").to_str().unwrap(),
        )
        .unwrap();
        let share_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path
                .join("share_alice_to_bob_pad")
                .to_str()
                .unwrap(),
        )
        .unwrap();

        // Reject partial-page last index with PadSizeSpecInvalid (173).
        let partial_err = generate_ramen_otp_padset_with_share_copy(
            &send_abs,
            &share_abs,
            RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 10]),
        )
        .unwrap_err();
        assert_eq!(partial_err, RamenError::PadSizeSpecInvalid);
        assert_eq!(partial_err.ramen_error_code(), 173);

        // 2 full pages = 512 contiguous lines (0..=511).
        let spec = RamenPadSizeSpec::assemble_pad_size_from_hierarchy_counts(0, 0, 2).unwrap();
        let last_idx = spec.read_pad_size_last_inclusive_index().unwrap();
        assert_eq!(last_idx.read_pad_index_bytes().unwrap(), [0, 0, 1, 255]);

        let created =
            generate_ramen_otp_padset_with_share_copy(&send_abs, &share_abs, last_idx).unwrap();
        assert_eq!(created, 512);

        let mut line_buf = [0u8; RAMEN_PAD_LINE_SIZE];
        for bytes in [[0, 0, 0, 0], [0, 0, 0, 255], [0, 0, 1, 0], [0, 0, 1, 255]] {
            read_rx_pad_line_nondestructive(
                &send_abs,
                RamenPadLineIndex::from_pad_index_bytes(bytes),
                &mut line_buf,
            )
            .unwrap();
        }

        // Page [0, 0, 2, 0] must NOT exist (code 164).
        let missing_err = read_rx_pad_line_nondestructive(
            &send_abs,
            RamenPadLineIndex::from_pad_index_bytes([0, 0, 2, 0]),
            &mut line_buf,
        )
        .unwrap_err();
        assert_eq!(missing_err, RamenError::PadLineNotFound);
        assert_eq!(missing_err.ramen_error_code(), 164);
    }

    #[test]
    fn rmn_bottoms_up_tx_truncates_page_by_128_deletes_empty_and_rolls_to_page_001() {
        let tmp = TempDirGuardForTests::create_temp_dir("bottoms_up_tx_rollover");
        let send_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("send_pad").to_str().unwrap(),
        )
        .unwrap();
        let share_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("share_pad").to_str().unwrap(),
        )
        .unwrap();

        let created = generate_ramen_otp_padset_with_share_copy(
            &send_abs,
            &share_abs,
            RamenPadLineIndex::from_pad_index_bytes([0, 0, 1, 255]),
        )
        .unwrap();
        assert_eq!(created, 512);

        let page0 = tmp.dir_path.join("send_pad/padnest_0_000/pad_000/page_000");
        let page1 = tmp.dir_path.join("send_pad/padnest_0_000/pad_000/page_001");
        let mut line_buf = [0u8; RAMEN_PAD_LINE_SIZE];

        for expected_line in 0u8..=255u8 {
            let used = consume_next_tx_pad_line_destructive(&send_abs, &mut line_buf).unwrap();
            assert_eq!(
                used.read_pad_index_bytes().unwrap(),
                [0, 0, 0, expected_line]
            );
            assert!(!is_pad_line_all_zeros(&line_buf));

            let remaining_slots = 255u64 - u64::from(expected_line);
            if remaining_slots > 0 {
                assert_eq!(fs::metadata(&page0).unwrap().len(), remaining_slots * 128);
            } else {
                assert!(!page0.exists());
            }
        }

        // Next send smoothly rolls over to page_001 line 0.
        let rolled = consume_next_tx_pad_line_destructive(&send_abs, &mut line_buf).unwrap();
        assert_eq!(rolled.read_pad_index_bytes().unwrap(), [0, 0, 1, 0]);
        assert_eq!(fs::metadata(&page1).unwrap().len(), 32_640);
    }

    #[test]
    fn rmn_bottoms_up_rx_out_of_order_zeros_in_place_blocks_replay_and_tail_trims() {
        let tmp = TempDirGuardForTests::create_temp_dir("bottoms_up_rx_ooo");
        let send_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("send_pad").to_str().unwrap(),
        )
        .unwrap();
        let recv_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("recv_pad").to_str().unwrap(),
        )
        .unwrap();

        generate_ramen_otp_padset_with_share_copy(
            &send_abs,
            &recv_abs,
            RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 255]),
        )
        .unwrap();

        let page0 = tmp.dir_path.join("recv_pad/padnest_0_000/pad_000/page_000");
        let mut prune_cursor: u32 = 0;
        let mut buf = [0u8; RAMEN_PAD_LINE_SIZE];

        // Out-of-order: line 2 arrives first -> zeroed in place, file stays 32,768 B.
        let idx2 = RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 2]);
        burn_authenticated_rx_pad_line_and_prune(&recv_abs, idx2, 2, &mut prune_cursor).unwrap();
        assert_eq!(fs::metadata(&page0).unwrap().len(), 32_768);
        assert_eq!(
            read_rx_pad_line_nondestructive(&recv_abs, idx2, &mut buf)
                .unwrap_err()
                .ramen_error_code(),
            164
        );

        // Line 1 arrives next -> zeroed in place, line 0 still intact at tail.
        let idx1 = RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 1]);
        burn_authenticated_rx_pad_line_and_prune(&recv_abs, idx1, 2, &mut prune_cursor).unwrap();
        assert_eq!(fs::metadata(&page0).unwrap().len(), 32_768);
        let idx0 = RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 0]);
        read_rx_pad_line_nondestructive(&recv_abs, idx0, &mut buf).unwrap();

        // Line 0 finally arrives -> tail-trim reclaims slots 0, 1, and 2 together (3 * 128 B).
        burn_authenticated_rx_pad_line_and_prune(&recv_abs, idx0, 2, &mut prune_cursor).unwrap();
        assert_eq!(fs::metadata(&page0).unwrap().len(), 32_768 - 3 * 128);
    }

    #[test]
    fn rmn_bottoms_up_rx_lookback_pruner_reclaims_lost_packet_tail_slots() {
        let tmp = TempDirGuardForTests::create_temp_dir("bottoms_up_rx_prune");
        let send_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("send_pad").to_str().unwrap(),
        )
        .unwrap();
        let recv_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("recv_pad").to_str().unwrap(),
        )
        .unwrap();

        generate_ramen_otp_padset_with_share_copy(
            &send_abs,
            &recv_abs,
            RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 255]),
        )
        .unwrap();

        let page0 = tmp.dir_path.join("recv_pad/padnest_0_000/pad_000/page_000");
        let mut prune_cursor: u32 = 0;

        // Line 0 is permanently lost; lines 1..=8 arrive (still within 8-packet lookback).
        for line_u8 in 1u8..=8u8 {
            let idx = RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, line_u8]);
            burn_authenticated_rx_pad_line_and_prune(
                &recv_abs,
                idx,
                u32::from(line_u8),
                &mut prune_cursor,
            )
            .unwrap();
        }
        assert_eq!(fs::metadata(&page0).unwrap().len(), 32_768);

        // Line 9 arrives -> lookback pruner burns stale line 0 and sweeps all 10 trailing slots.
        let idx9 = RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 9]);
        burn_authenticated_rx_pad_line_and_prune(&recv_abs, idx9, 9, &mut prune_cursor).unwrap();
        assert_eq!(fs::metadata(&page0).unwrap().len(), 32_768 - 10 * 128);
    }

    #[test]
    fn rmn_bottoms_up_crash_recovery_skips_trailing_zeroed_slot_without_reuse() {
        let tmp = TempDirGuardForTests::create_temp_dir("bottoms_up_crash_rec");
        let send_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("send_pad").to_str().unwrap(),
        )
        .unwrap();
        let share_abs = RamenAbsolutePath::parse_absolute_path_text(
            tmp.dir_path.join("share_pad").to_str().unwrap(),
        )
        .unwrap();

        generate_ramen_otp_padset_with_share_copy(
            &send_abs,
            &share_abs,
            RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 255]),
        )
        .unwrap();

        // Simulate crash right after zeroing line 0 (bytes 32,640..32,768) before set_len().
        let page0 = tmp.dir_path.join("send_pad/padnest_0_000/pad_000/page_000");
        {
            let mut f = OpenOptions::new().write(true).open(&page0).unwrap();
            f.seek(SeekFrom::Start(32_640)).unwrap();
            f.write_all(&[0u8; RAMEN_PAD_LINE_SIZE]).unwrap();
            f.sync_all().unwrap();
        }

        // Discovery must skip the burned tail slot and return line 1 (never reuse line 0).
        assert_eq!(
            find_first_available_ramen_pad_index(&send_abs).unwrap(),
            Some(RamenPadLineIndex::from_pad_index_bytes([0, 0, 0, 1]))
        );

        let mut line_buf = [0u8; RAMEN_PAD_LINE_SIZE];
        let consumed = consume_next_tx_pad_line_destructive(&send_abs, &mut line_buf).unwrap();
        assert_eq!(consumed.read_pad_index_bytes().unwrap(), [0, 0, 0, 1]);
        // Both line 0 (crashed tail) and line 1 are now trimmed.
        assert_eq!(fs::metadata(&page0).unwrap().len(), 32_768 - 2 * 128);
    }

    #[test]
    fn rmn_forbidden_terminal_char_blocks_controls_and_bidi_while_allowing_printable_text() {
        let forbidden = [
            '\0', '\x07', '\x08', '\t', '\n', '\r', '\x1b', '\x7f', '\u{0085}', '\u{009B}',
            '\u{009D}', '\u{061C}', '\u{200E}', '\u{200F}', '\u{2028}', '\u{2029}', '\u{202A}',
            '\u{202E}', '\u{2066}', '\u{2069}', '\u{FEFF}',
        ];
        for ch in forbidden {
            assert!(
                is_ramen_forbidden_terminal_char(ch),
                "expected {:?} to be forbidden",
                ch
            );
        }

        let allowed = ['a', 'Z', '0', ' ', '\\', '　', 'あ', 'ラ', '麺', '。', '１'];
        for ch in allowed {
            assert!(
                !is_ramen_forbidden_terminal_char(ch),
                "expected {:?} to be allowed",
                ch
            );
        }

        // Display names also reject Unicode bidirectional overrides (code 127).
        let disp_err = RamenDisplayName::parse_display_name_text("麺\u{202E}客").unwrap_err();
        assert_eq!(disp_err, RamenError::ConfigDisplayNameInvalid);
        assert_eq!(disp_err.ramen_error_code(), 127);
    }

    #[test]
    fn rmn_encode_and_decode_reject_control_and_bidi_chars_with_code_40() {
        let zero_pad = [0u8; RAMEN_PAD_LINE_SIZE];
        let meta = RamenOutboundFrameMeta {
            frame_pad_index: RamenPadLineIndex::from_pad_index_u32(1),
            frame_sender_id: RamenCollaboratorId::parse_collaborator_id_u8(1).unwrap(),
            frame_timestamp_mod_4096: 100,
            frame_confirmed_index_low6: 0,
            frame_reset_action: RamenResetAction::NoPeerPacketYet,
            frame_confirmed_rolling_byte: 0,
        };
        let mut wire = [0u8; RAMEN_PACKET_SIZE];

        for hostile_text in [
            "\x1b[31mFAKE",
            "line1\nline2",
            "col\tbreak",
            "bell\x07ring",
            "\u{009B}2J",
            "spoof\u{202E}txt",
        ] {
            let err =
                encode_ramen_otp_packet(&meta, hostile_text, &zero_pad, &mut wire).unwrap_err();
            assert_eq!(err, RamenError::PacketPayloadContainsControlChar);
            assert_eq!(err.ramen_error_code(), 40);
        }

        // Even with a valid Poly1305 tag, inbound payloads with control or BiDi bytes fail with RMN-40.
        let packed_st = (1u16 << 12) | 100u16;
        for raw_payload in [
            b"\x1b[31mHI".as_slice(),
            "\u{009B}2J".as_bytes(),
            "ok\u{202E}no".as_bytes(),
        ] {
            let mut crafted = [0u8; RAMEN_PACKET_SIZE];
            crafted[4..6].copy_from_slice(&packed_st.to_be_bytes());
            crafted[RAMEN_PAYLOAD_OFFSET..RAMEN_PAYLOAD_OFFSET + raw_payload.len()]
                .copy_from_slice(raw_payload);
            let tag = compute_poly1305_tag_rfc8439(
                &[0u8; RAMEN_PAD_MAC_KEY_LEN],
                &crafted[0..RAMEN_MAC_COVERED_LEN],
            )
            .unwrap();
            crafted[RAMEN_TAG_OFFSET..RAMEN_PACKET_SIZE].copy_from_slice(&tag);

            let hdr = parse_ramen_packet_header_fail_fast(&crafted, 100).unwrap();
            let err = authenticate_and_decode_ramen_packet(&crafted, hdr, &zero_pad).unwrap_err();
            assert_eq!(err, RamenError::PacketPayloadContainsControlChar);
            assert_eq!(err.ramen_error_code(), 40);
        }
    }
}
