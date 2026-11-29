//! # Ramen Vertical-Channel TUI & Runtime Wiring (`ramen_tui.rs`)
//!
//! File: `src/ramen_tui.rs`
//!
//! MVP-1 frontend for the Ramen OTP-UDP text tunnel using `ratatui` + `crossterm`
//! (encapsulating raw-terminal syscalls so our crate maintains `#![forbid(unsafe_code)]`).
//!
//! ## Features
//! - `--help` / `-h` usage guide explaining directional One-Time Pads, CLI flags,
//!   and TUI controls.
//! - `--setup` interactive Q&A wizard creating `ramen.toml`, clearly named
//!   directional pads (`<self>_to_<peer>_pad` and `<peer>_to_<self>_pad`), and
//!   out-of-band handoff instructions.
//! - `RamenRawTerminalGuard` (`Drop` trait): guarantees raw mode and alternate
//!   screen are restored on every exit path.
//! - Boot screen (`"お目覚めになりましたか"`), vertical Soba-ya lanes,
//!   per-lane traffic lights, info/status bar (`RMN-<code>` boundary), direct
//!   UTF-8 input bar, and `Esc` noodle-shop command menu.

use crate::ramen_tunnel::{
    RAMEN_ABSOLUTE_PATH_MAX_BYTES, RAMEN_DEFAULT_TUI_INFO_BG_RGB, RAMEN_DEFAULT_TUI_INFO_RGB,
    RAMEN_DEFAULT_TUI_INPUT_RGB, RAMEN_DEFAULT_TUI_TEXT_RGB, RAMEN_ERROR_CODE_MAX_DIGITS,
    RAMEN_LOCAL_USERS_DIR_NAME, RAMEN_MAX_PEERS, RAMEN_PACKET_SIZE, RAMEN_PAD_LINE_SIZE,
    RAMEN_PAD_LINES_PER_NEST0, RAMEN_PAD_LINES_PER_PAD, RAMEN_PAD_LINES_PER_PAGE,
    RAMEN_PAD_PAGE_FILE_MAX_BYTES, RAMEN_PAD_TYPICAL_FS_BLOCK_BYTES, RAMEN_PAYLOAD_LEN,
    RAMEN_PROFILES_DIR_NAME, RAMEN_REMOTE_COLLAB_DIR_NAME, RAMEN_SETUP_MAX_LINES_PER_PEER,
    RAMEN_SETUP_WARN_THRESHOLD_LINES, RAMEN_SHARE_DIR_NAME, RAMEN_SOCKET_RECV_BUFFER_BYTES,
    RAMEN_SOCKET_SEND_BACKOFF_MILLIS, RAMEN_SOCKET_SEND_MAX_ATTEMPTS, RamenAbsolutePath,
    RamenAppConfig, RamenCollaboratorId, RamenDeliveryBatch, RamenDisplayName, RamenEndpoint,
    RamenError, RamenIdentityName, RamenIpAddress, RamenIpProtocolFamily, RamenOutboundFrameMeta,
    RamenPadLineIndex, RamenPadSizeSpec, RamenPeerConfigRecord, RamenPeerRoster,
    RamenPeerSessionState, RamenProfileWalkAction, RamenResetAction, RamenResetControlDirective,
    RamenSessionDeliveryEvent, RamenTrafficLightState, RamenTuiColorPalette, RamenUdpPort,
    append_ramen_error_log_entry, authenticate_and_decode_ramen_packet,
    build_canonical_receive_pad_path, build_canonical_send_pad_path,
    build_canonical_share_pad_path, build_default_error_log_path, build_profile_config_toml_path,
    burn_authenticated_rx_pad_line_and_prune, consume_next_tx_pad_line_destructive,
    encode_ramen_otp_packet, find_first_available_ramen_pad_index,
    generate_ramen_otp_padset_with_share_copy, is_ramen_forbidden_terminal_char,
    load_ramen_app_config_from_toml, parse_ramen_packet_header_fail_fast,
    read_current_timestamp_mod_4096_secs, read_rx_pad_line_nondestructive,
    resolve_current_working_directory, resolve_executable_parent_directory,
    securely_wipe_and_remove_profile_share_directory, select_nth_profile_directory_from_walk,
    split_next_utf8_packet_chunk, walk_profile_directories_streaming,
    write_ramen_app_config_to_toml,
};

use crossterm::{
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph},
};
use std::collections::VecDeque;
#[cfg(all(debug_assertions, unix, not(target_os = "macos")))]
use std::fs::OpenOptions;
use std::io::{self, Stdout, Write};
use std::net::{SocketAddr, UdpSocket};
#[cfg(all(debug_assertions, unix, not(target_os = "macos")))]
use std::process::{Child, Command, Stdio};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

// =============================================================================
// PART 1: TUI CONSTANTS & HELPERS
// =============================================================================

/// Boot screen greeting displayed top-to-bottom from the top-right corner.
const RAMEN_BOOT_GREETING: &str = "ラ｜メン";

/// Delay in milliseconds between each boot-screen character reveal.
const RAMEN_BOOT_CHAR_DELAY_MILLIS: u64 = 500;

/// Post-greeting fade duration in milliseconds before entering the tunnel.
const RAMEN_BOOT_FADE_MILLIS: u64 = 1_500;

/// Static per-character reveal interval in milliseconds for MVP-1 vertical lanes.
const RAMEN_CHAR_REVEAL_INTERVAL_MILLIS: u64 = 250;

/// Event loop poll tick in milliseconds.
const RAMEN_EVENT_POLL_MILLIS: u64 = 33;

/// Maximum terminal events drained per render tick (keeps typing and Input Method Editor bursts smooth).
const RAMEN_MAX_EVENTS_PER_TICK: usize = 32;

/// Maximum error-log entries appended during a single run (prevents unbounded disk growth).
const RAMEN_ERROR_LOG_MAX_ENTRIES_PER_SESSION: u32 = 1_024;

/// Socket read timeout in milliseconds so the RX thread checks shutdown cleanly.
const RAMEN_RX_SOCKET_TIMEOUT_MILLIS: u64 = 100;

/// Bounded RX channel capacity between background UDP socket thread and TUI loop.
const RAMEN_RX_CHANNEL_CAPACITY: usize = 64;

/// Maximum characters held in the user's bottom input bar.
const RAMEN_INPUT_MAX_CHARS: usize = 200;

/// Maximum UTF-8 packets emitted from a single input line submission.
const RAMEN_MAX_CHUNKS_PER_MESSAGE: usize = 16;

/// Width in terminal columns reserved for each vertical character column
/// (2 cells accommodates full-width Japanese Kana/Kanji cleanly).
const RAMEN_VERTICAL_CHAR_CELL_WIDTH: usize = 2;

/// Static 24-newline spacer used to push previous top-level `--setup` questions
/// off a standard 24-row terminal without heap allocation or terminal escape codes.
const RAMEN_SETUP_CLEAR_BLANK_LINES: &str = "\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n";

/// Maximum attempts allowed when entering and confirming a peer's outbound pad size
/// during `--setup` (keeps the interactive confirmation loop strictly bounded).
const RAMEN_SETUP_PAD_SIZE_MAX_ATTEMPTS: usize = 8;

/// High-visibility warning banner shown at Row 0 in debug builds only.
/// Compiled out of production-release builds completely so zero debug strings
/// ship in release binaries.
#[cfg(debug_assertions)]
const RAMEN_DEBUG_MODE_BANNER_TEXT: &str =
    "This is DEBUG Binary! Use cargo build --release, --profile release-performance, etc.";

/// Computes the horizontal terminal column for the bottom input bar caret
/// (`"麺> "` prefix plus `input_text`) so operating system Input Method Editors
/// anchor their floating kana/kanji pre-edit overlay to the bottom input row
/// instead of drifting to the last animated cell in a vertical message lane.
///
/// Uses saturating arithmetic only and clamps strictly within `input_area`.
fn compute_ramen_input_cursor_x(input_area: Rect, input_text: &str) -> u16 {
    // Prefix `"麺> "` occupies 4 terminal cells: 2 ('麺') + 1 ('>') + 1 (' ').
    let mut display_cols: u16 = 4;
    for ch in input_text.chars() {
        let char_cols: u16 = if is_double_width_cjk_char(ch) { 2 } else { 1 };
        display_cols = display_cols.saturating_add(char_cols);
    }
    let max_offset: u16 = input_area.width.saturating_sub(1);
    input_area.x.saturating_add(display_cols.min(max_offset))
}

/// Maps an `Esc` command-menu peer selection digit (`'1'..='8'` ASCII or
/// `'１'..='８'` full-width Japanese Input Method Editor digits) to a 0-based
/// peer slot index (`0..=7`).
fn map_ramen_esc_menu_peer_digit_to_slot(ch: char) -> Option<usize> {
    match ch {
        '1' | '１' => Some(0),
        '2' | '２' => Some(1),
        '3' | '３' => Some(2),
        '4' | '４' => Some(3),
        '5' | '５' => Some(4),
        '6' | '６' => Some(5),
        '7' | '７' => Some(6),
        '8' | '８' => Some(7),
        _ => None,
    }
}

/// Returns `true` only if a raw terminal character key event is safe printable
/// text for the bottom input bar.
///
/// Blocks `Control` and `Alt` modifier chords (so presses such as `Control+C` or
/// `Alt+X` do not insert stray letters) as well as all terminal control and
/// bidirectional-override characters (`is_ramen_forbidden_terminal_char`).
fn is_ramen_input_bar_key_char_allowed(ch: char, modifiers: KeyModifiers) -> bool {
    !modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT)
        && !is_ramen_forbidden_terminal_char(ch)
}

/// Returns `true` for double-width East Asian / CJK / Kana / Fullwidth codepoints.
fn is_double_width_cjk_char(ch: char) -> bool {
    let cp: u32 = u32::from(ch);
    (0x1100..=0x115F).contains(&cp)
        || (0x2E80..=0x303E).contains(&cp)
        || (0x3040..=0xA4CF).contains(&cp)
        || (0xAC00..=0xD7A3).contains(&cp)
        || (0xF900..=0xFAFF).contains(&cp)
        || (0xFE10..=0xFE6F).contains(&cp)
        || (0xFF00..=0xFF60).contains(&cp)
        || (0xFFE0..=0xFFE6).contains(&cp)
        || (0x20000..=0x2FFFD).contains(&cp)
        || (0x30000..=0x3FFFD).contains(&cp)
}

/// Formats `RamenError` into a terse `"RMN-<code>"` string for the single
/// TUI info-bar boundary surface.
fn format_terse_ramen_error_badge(error: RamenError) -> String {
    let mut digit_buf: [u8; RAMEN_ERROR_CODE_MAX_DIGITS] = [0u8; RAMEN_ERROR_CODE_MAX_DIGITS];
    match error.render_ramen_error_code_decimal(&mut digit_buf) {
        Ok(digits) => {
            let mut out = String::with_capacity(10);
            out.push_str("RMN-");
            out.push_str(digits);
            out
        }
        Err(_) => String::from("RMN-?"),
    }
}

/// Monotonic elapsed milliseconds since `origin`, saturated to `u64`.
fn read_monotonic_millis_since(origin: Instant) -> u64 {
    let millis_u128: u128 = origin.elapsed().as_millis();
    u64::try_from(millis_u128).unwrap_or(u64::MAX)
}

/// Prints the `--help` / `-h` manual to stdout.
fn print_ramen_help_menu() -> Result<(), RamenError> {
    let help_text = "\
Ramen OTP-UDP Vertical Text Tunnel (MVP-1)

USAGE:
  ramen [OPTIONS]

OPTIONS:
  -h, --help                       Show this help message and exit
      --setup                      Run interactive setup wizard (creates a self-contained
                                   local-user profile, ramen.toml, send pads, and share copies)
      --user-profile <ABS_PATH>    Absolute path to a local-user profile directory
                                   (containing ramen.toml) or a base directory containing
                                   profiles/local_users/
                                   (default: <executable_dir>/profiles/local_users/)
      --no-boot                    Skip the startup boot animation

SELF-CONTAINED PROFILE LAYOUT:
  <base>/profiles/local_users/<you>/
    ramen.toml                                                  Profile config
    <you>_to_<peer>_pad/padnest_0_000/...                       Your outbound SEND pad
    remote_collab/<peer>/<peer>_to_<you>_pad/padnest_0_000/...  Peer's pad (your RECEIVE pad)
    share/<peer>/remote_collab/<you>/<you>_to_<peer>_pad/...    Copy to hand off to <peer>

AUTOMATIC SHARE-DIRECTORY BURN POLICY:
  Hand off files inside share/ to your collaborators BEFORE booting Ramen Tunnel.
  On boot, Ramen Tunnel automatically zero-overwrites and deletes <profile>/share/
  before starting any OTP network activity.

TUI CONTROLS:
  Type text + Enter          Broadcast UTF-8 (Japanese / ASCII) to all peers
  Backspace                  Delete character in input bar
  Esc                        Open/close Noodle-Shop Command Menu:
  [1..8] Request or confirm traffic-light reset
                                 [R]    Redraw / Resize terminal
                                 [Q]    Quit cleanly
                                 [Enter]/[Esc] Return to tunnel
TRAFFIC LIGHTS (Row 0 above each collaborator lane):
  · (dim)     Untested — no confirmation exchanged yet
  ■ (green)   Healthy  — rolling chain confirmed, no missed packets
  ▲ (amber)   Reset requested by you or peer (confirm via Esc -> [peer #])
  ✕ (red)     Broken   — missed packet gap or rolling check-byte mismatch
";
    let mut out = io::stdout();
    if write!(out, "{}", help_text).is_err() || out.flush().is_err() {
        return Err(RamenError::SetupStdoutWriteFailed);
    }
    Ok(())
}

// =============================================================================
// PART 2: CLI PARSER, PROFILE RESOLUTION, SHARE CLEANUP & `--setup` WIZARD
// =============================================================================

/// Parsed startup mode from command-line arguments.
struct RamenCliOptions {
    explicit_user_profile_path: Option<RamenAbsolutePath>,
    show_help_menu: bool,
    run_setup_wizard: bool,
    skip_boot_screen: bool,
}

/// Parses CLI arguments using `args_os()` (never panics on non-Unicode OS args).
fn parse_ramen_cli_arguments() -> Result<RamenCliOptions, RamenError> {
    let mut explicit_user_profile_path: Option<RamenAbsolutePath> = None;
    let mut show_help_menu: bool = false;
    let mut run_setup_wizard: bool = false;
    let mut skip_boot_screen: bool = false;

    let mut args_iter = std::env::args_os();
    let _program_name = args_iter.next();

    let mut expecting_profile_value: bool = false;
    for os_arg in args_iter {
        let arg_str: &str = match os_arg.to_str() {
            Some(s) => s,
            None => return Err(RamenError::ConfigCliArgumentInvalid),
        };

        if expecting_profile_value {
            if explicit_user_profile_path.is_some() {
                return Err(RamenError::ConfigCliArgumentInvalid);
            }
            explicit_user_profile_path = Some(validate_setup_path_or_explain_constant(
                "--user-profile",
                arg_str,
            )?);
            expecting_profile_value = false;
            continue;
        }

        match arg_str {
            "-h" | "--help" => {
                show_help_menu = true;
            }
            "--user-profile" => {
                if explicit_user_profile_path.is_some() {
                    return Err(RamenError::ConfigCliArgumentInvalid);
                }
                expecting_profile_value = true;
            }
            "--setup" => {
                run_setup_wizard = true;
            }
            "--no-boot" => {
                skip_boot_screen = true;
            }
            _ => {
                #[cfg(debug_assertions)]
                eprintln!(
                    "RMN-{}: unknown CLI arg {:?} (try --help)",
                    RamenError::ConfigCliArgumentInvalid.ramen_error_code(),
                    arg_str
                );
                return Err(RamenError::ConfigCliArgumentInvalid);
            }
        }
    }

    if expecting_profile_value {
        return Err(RamenError::ConfigCliArgumentInvalid);
    }

    Ok(RamenCliOptions {
        explicit_user_profile_path,
        show_help_menu,
        run_setup_wizard,
        skip_boot_screen,
    })
}

/// Checks a candidate absolute path against `RAMEN_ABSOLUTE_PATH_MAX_BYTES` before
/// parsing. If the path exceeds the buffer constant, prints the exact rebuild
/// guidance before returning `ConfigPathTooLong`.
fn validate_setup_path_or_explain_constant(
    variable_name: &str,
    candidate_path: &str,
) -> Result<RamenAbsolutePath, RamenError> {
    let trimmed: &str = if candidate_path == "/" {
        "/"
    } else {
        candidate_path.trim_end_matches('/')
    };
    let path_len: usize = trimmed.len();
    if path_len > RAMEN_ABSOLUTE_PATH_MAX_BYTES {
        let mut out = io::stdout();
        if writeln!(
            out,
            "\nFor {}, the path-string {} is {} characters/bytes long; \
             the RAMEN_ABSOLUTE_PATH_MAX_BYTES constant is {}. \
             If you want to use this path, increase the value of this constant to {} \
             (in the src/ramen_tunnel.rs file) and rebuild \
             (or, you might be able to use a shorter path).\n",
            variable_name, trimmed, path_len, RAMEN_ABSOLUTE_PATH_MAX_BYTES, path_len
        )
        .is_err()
        {
            return Err(RamenError::SetupStdoutWriteFailed);
        }
        return Err(RamenError::ConfigPathTooLong);
    }
    RamenAbsolutePath::parse_absolute_path_text(trimmed)
}

/// Writes a prompt and reads one trimmed UTF-8 line from stdin.
fn prompt_setup_line(prompt_label: &str, default_value: &str) -> Result<String, RamenError> {
    let mut out = io::stdout();
    let write_res = if default_value.is_empty() {
        write!(out, "{}: ", prompt_label)
    } else {
        write!(out, "{} [{}]: ", prompt_label, default_value)
    };
    if write_res.is_err() || out.flush().is_err() {
        return Err(RamenError::SetupStdoutWriteFailed);
    }

    let mut line_buf = String::new();
    match io::stdin().read_line(&mut line_buf) {
        Ok(0) => Err(RamenError::SetupStdinReadFailed),
        Ok(_) => {
            let trimmed = line_buf.trim();
            if trimmed.is_empty() {
                Ok(String::from(default_value))
            } else {
                Ok(String::from(trimmed))
            }
        }
        Err(_) => Err(RamenError::SetupStdinReadFailed),
    }
}

/// Prints the startup guidance blurb when no local-user profile is found.
fn print_no_user_profile_found_message() -> Result<(), RamenError> {
    let mut out = io::stdout();
    if writeln!(
        out,
        "\nNo local-user profile was found.\n\
         \n\
         - Ramen Tunnel needs a local-user profile to run.\n\
         - By default, Ramen looks in <executable_dir>/{}/{}/ for profiles.\n\
         - Use `--setup` to create a local-user profile.\n\
         - Use `--user-profile <ABS_PATH>` to point to an existing profile (or move an existing\n\
           profile directory into <executable_dir>/{}/{}/).\n\
         - Use `--help` to see all options and usage instructions.\n",
        RAMEN_PROFILES_DIR_NAME,
        RAMEN_LOCAL_USERS_DIR_NAME,
        RAMEN_PROFILES_DIR_NAME,
        RAMEN_LOCAL_USERS_DIR_NAME
    )
    .is_err()
    {
        return Err(RamenError::SetupStdoutWriteFailed);
    }
    Ok(())
}

/// Formats and prints one numbered profile entry during multi-profile selection.
fn write_discovered_profile_choice_line(
    out: &mut io::Stdout,
    one_based_index: usize,
    profile_dir: &RamenAbsolutePath,
) -> Result<(), RamenError> {
    let dir_str: &str = profile_dir.read_absolute_path_str()?;
    let leaf_name: Option<&str> = std::path::Path::new(dir_str)
        .file_name()
        .and_then(|name| name.to_str());
    let write_res = match leaf_name {
        Some(name) => writeln!(out, "  [{}] {}  ({})", one_based_index, name, dir_str),
        None => writeln!(out, "  [{}] {}", one_based_index, dir_str),
    };
    if write_res.is_err() {
        return Err(RamenError::SetupStdoutWriteFailed);
    }
    Ok(())
}

/// Selects one local-user profile under `search_root` via the two-pass streaming walk:
/// - 0 profiles -> prints guidance blurb and returns `ProfileNotFound`
/// - 1 profile  -> boots automatically with no Q&A and no second pass
/// - 2+ profiles -> streams the numbered list on Pass 1, prompts for `1..=count`,
///   and retrieves the chosen `RamenAbsolutePath` on Pass 2
fn select_local_user_profile_via_streaming_walk(
    search_root: &RamenAbsolutePath,
) -> Result<RamenAbsolutePath, RamenError> {
    let mut deferred_first_profile: Option<RamenAbsolutePath> = None;

    let walk_summary =
        match walk_profile_directories_streaming(search_root, |one_based_index, profile_dir| {
            // Defer printing profile #1 until a second profile is found so a
            // single-profile auto-boot prints nothing before entering the TUI.
            if one_based_index == 1 {
                deferred_first_profile = Some(profile_dir.clone());
                return Ok(RamenProfileWalkAction::ContinueWalk);
            }

            let mut out = io::stdout();
            if one_based_index == 2 {
                if writeln!(out, "\nMultiple local-user profiles were found:").is_err() {
                    return Err(RamenError::SetupStdoutWriteFailed);
                }
                if let Some(ref first_dir) = deferred_first_profile {
                    write_discovered_profile_choice_line(&mut out, 1, first_dir)?;
                }
            }
            write_discovered_profile_choice_line(&mut out, one_based_index, profile_dir)?;
            Ok(RamenProfileWalkAction::ContinueWalk)
        }) {
            Ok(summary) => summary,
            Err(RamenError::ProfileNotFound) => {
                print_no_user_profile_found_message()?;
                return Err(RamenError::ProfileNotFound);
            }
            Err(other_err) => return Err(other_err),
        };

    let count: usize = walk_summary.read_walk_discovered_profile_count();
    if count == 0 {
        print_no_user_profile_found_message()?;
        return Err(RamenError::ProfileNotFound);
    }
    if count == 1 {
        return match walk_summary.borrow_first_discovered_profile_dir() {
            Some(only_dir) => Ok(only_dir.clone()),
            None => Err(RamenError::ProfileNotFound),
        };
    }

    let prompt_label = format!("Choose local-user profile (1 to {})", count);
    let choice_str = prompt_setup_line(&prompt_label, "1")?;
    let chosen_1based: usize = match choice_str.parse::<usize>() {
        Ok(n) if (1..=count).contains(&n) => n,
        _ => return Err(RamenError::ProfileSelectionInvalid),
    };
    select_nth_profile_directory_from_walk(search_root, chosen_1based)
}

/// Resolves which local-user profile directory to boot.
///
/// - When `--user-profile <ABS_PATH>` is given, walks from `<ABS_PATH>` directly.
/// - Otherwise, walks from `<executable_parent>/profiles` (avoiding unrelated
///   build artifacts such as `target/debug/deps/` during development).
fn resolve_active_local_user_profile_directory(
    explicit_arg: Option<RamenAbsolutePath>,
) -> Result<RamenAbsolutePath, RamenError> {
    if let Some(arg_path) = explicit_arg {
        return select_local_user_profile_via_streaming_walk(&arg_path);
    }

    let exe_parent = resolve_executable_parent_directory()?;
    let exe_str: &str = exe_parent.read_absolute_path_str()?;
    let exe_clean: &str = if exe_str == "/" {
        ""
    } else {
        exe_str.trim_end_matches('/')
    };
    let default_profiles_candidate = format!("{}/{}", exe_clean, RAMEN_PROFILES_DIR_NAME);
    let default_profiles_root = validate_setup_path_or_explain_constant(
        "default_profiles_dir",
        &default_profiles_candidate,
    )?;
    select_local_user_profile_via_streaming_walk(&default_profiles_root)
}

/// Automatically zero-overwrites and removes `<profile_dir>/share/` during boot
/// before any OTP network activity begins. On error, prompts the user to exit
/// (default) or proceed.
fn clean_profile_share_directory_or_prompt_on_error(
    profile_dir: &RamenAbsolutePath,
) -> Result<(), RamenError> {
    match securely_wipe_and_remove_profile_share_directory(profile_dir) {
        Ok(_existed_and_cleaned) => Ok(()),
        Err(clean_err) => {
            let mut out = io::stdout();
            let err_badge = format_terse_ramen_error_badge(clean_err);
            if writeln!(
                out,
                "\nWARNING ({}): Could not cleanly zero-overwrite and delete {}/{}/.",
                err_badge,
                profile_dir.read_absolute_path_str()?,
                RAMEN_SHARE_DIR_NAME
            )
            .is_err()
            {
                return Err(RamenError::SetupStdoutWriteFailed);
            }
            let answer = prompt_setup_line(
                "Do you want to exit now or proceed anyway? (exit/proceed)",
                "exit",
            )?;
            if answer.eq_ignore_ascii_case("proceed") {
                Ok(())
            } else {
                Err(clean_err)
            }
        }
    }
}

/// Formats a non-negative `u64` with ASCII comma thousands separators
/// (for example, `65536` -> `"65,536"`). Uses checked arithmetic and no indexing.
fn format_ramen_u64_with_commas(value: u64) -> String {
    let digits = value.to_string();
    let total_len: usize = digits.len();
    let extra_commas: usize = total_len.checked_div(3).unwrap_or(0);
    let mut formatted = String::with_capacity(total_len.saturating_add(extra_commas));
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 {
            let remaining: usize = total_len.saturating_sub(idx);
            if remaining.checked_rem(3) == Some(0) {
                formatted.push(',');
            }
        }
        formatted.push(ch);
    }
    formatted
}

/// Formats a byte count into a human-readable binary-unit string (`B`, `KiB`, `MiB`, `GiB`)
/// using checked integer arithmetic only (no floating-point casts).
fn format_ramen_byte_size_estimate(byte_count: u64) -> String {
    const ONE_KIB: u64 = 1_024;
    const ONE_MIB: u64 = 1_048_576;
    const ONE_GIB: u64 = 1_073_741_824;

    if byte_count < ONE_KIB {
        return format!("{} B", format_ramen_u64_with_commas(byte_count));
    }
    if byte_count < ONE_MIB {
        let whole: u64 = byte_count.checked_div(ONE_KIB).unwrap_or(0);
        let rem: u64 = byte_count.checked_rem(ONE_KIB).unwrap_or(0);
        let tenths: u64 = rem
            .checked_mul(10)
            .and_then(|v| v.checked_div(ONE_KIB))
            .unwrap_or(0);
        return format!("{}.{} KiB", format_ramen_u64_with_commas(whole), tenths);
    }
    if byte_count < ONE_GIB {
        let whole: u64 = byte_count.checked_div(ONE_MIB).unwrap_or(0);
        let rem: u64 = byte_count.checked_rem(ONE_MIB).unwrap_or(0);
        let tenths: u64 = rem
            .checked_mul(10)
            .and_then(|v| v.checked_div(ONE_MIB))
            .unwrap_or(0);
        return format!("{}.{} MiB", format_ramen_u64_with_commas(whole), tenths);
    }
    let whole: u64 = byte_count.checked_div(ONE_GIB).unwrap_or(0);
    let rem: u64 = byte_count.checked_rem(ONE_GIB).unwrap_or(0);
    let tenths: u64 = rem
        .checked_mul(10)
        .and_then(|v| v.checked_div(ONE_GIB))
        .unwrap_or(0);
    format!("{}.{} GiB", format_ramen_u64_with_commas(whole), tenths)
}

/// Strictly parses an unsigned base-10 integer (`0..=u64::MAX`) from user setup input.
/// Rejects empty strings, signs, and non-ASCII-digit characters.
fn parse_setup_u64_non_negative(raw_text: &str) -> Result<u64, RamenError> {
    let trimmed: &str = raw_text.trim();
    let bytes: &[u8] = trimmed.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(|b| b.is_ascii_digit()) {
        #[cfg(debug_assertions)]
        eprintln!(
            "RMN-{}: parse_setup_u64_non_negative rejected {:?}",
            RamenError::PadSizeSpecInvalid.ramen_error_code(),
            raw_text
        );
        return Err(RamenError::PadSizeSpecInvalid);
    }
    trimmed.parse::<u64>().map_err(|_| {
        #[cfg(debug_assertions)]
        eprintln!(
            "RMN-{}: parse_setup_u64_non_negative overflowed on {:?}",
            RamenError::PadSizeExceedsSetupLimit.ramen_error_code(),
            raw_text
        );
        RamenError::PadSizeExceedsSetupLimit
    })
}

/// Guides the user through sizing one collaborator's outbound OTP padset during
/// `--setup` using the additive whole-page hierarchy (`padnest_0`, `pads`, `pages`),
/// showing realistic one-year instant-messenger usage estimates, exact 32 KiB
/// page-file disk usage, and a mandatory confirmation screen before any pad files
/// are written.
///
/// ## Project Context
/// Under the Bottom's Up page-file protocol, each `page_NNN` binary file stores
/// 256 contiguous 128-byte OTP lines (`32 KiB`, matching 8 x 4 KiB disk blocks)
/// and shrinks from the tail as lines are burned. Whole-page granularity keeps
/// file length an exact proxy for remaining lines while avoiding 32x per-line
/// filesystem block overhead. Confirming totals up front—and defaulting
/// confirmation to `"no"` above `RAMEN_SETUP_WARN_THRESHOLD_LINES` (1 full pad)—
/// prevents accidental oversized pad generation.
fn prompt_and_confirm_peer_pad_size_spec(
    out: &mut io::Stdout,
    peer_name_str: &str,
) -> Result<RamenPadSizeSpec, RamenError> {
    let page_bytes_label = format_ramen_byte_size_estimate(RAMEN_PAD_PAGE_FILE_MAX_BYTES);
    let block_label = format_ramen_byte_size_estimate(RAMEN_PAD_TYPICAL_FS_BLOCK_BYTES);

    for _attempt in 0..RAMEN_SETUP_PAD_SIZE_MAX_ATTEMPTS {
        if out
            .write_all(RAMEN_SETUP_CLEAR_BLANK_LINES.as_bytes())
            .is_err()
            || writeln!(
                out,
                "=== Outbound One-Time Pad Size (messages you can send to {peer}) ===\n\
                 Each UDP packet (up to 94 ASCII or 31 Japanese chars) burns 1 line ({line_b} B) from\n\
                 the tail of a {page_sz} page file (256 lines/page, 256 pages/pad, 256 pads/padnest_0). Every level below is ADDITIVE and fills contiguously in whole pages.\n\n\
                 ONE-YEAR INSTANT-MESSENGER GUIDE (outbound to {peer}; local+share/ = 2 copies):\n\
                 Pages/Pad Lines                              Files (2x) Disk (1x|2xshare)\n\
                 1   pg =    256 (quick test / short session)     2   32.0 KiB | 64.0 KiB\n\
                 32  pg =  8,192 (~22 packets/day for 1 year)    64   1.0 MiB |  2.0 MiB\n\
                 64  pg = 16,384 (~45 packets/day; recommended) 128   2.0 MiB |  4.0 MiB\n\
                 128 pg = 32,768 (~90 packets/day for 1 year)   256   4.0 MiB |  8.0 MiB\n\
                 1 Pad  = 65,536 (~180 packets/day; heavy use)  512   8.0 MiB | 16.0 MiB\n\n\
                 NOTE ON DISK SIZE & SHARING:\n\
                 - Each {page_sz} page_NNN file aligns exactly to {block_sz} disk blocks (~1x raw size), and setup writes 2 copies (local send pad + share/ handoff copy).\n\
                 - Do not oversize up front: a fresh padset can always be generated and shared later.\n\
                 - Press Enter on any prompt below to accept the recommended default.\n",
                peer = peer_name_str,
                line_b = RAMEN_PAD_LINE_SIZE,
                page_sz = page_bytes_label,
                block_sz = block_label,
            )
            .is_err()
        {
            return Err(RamenError::SetupStdoutWriteFailed);
        }

        let nest0_prompt = format!(
            "Full padnest_0 units ({} lines each; 0 strongly recommended)",
            format_ramen_u64_with_commas(RAMEN_PAD_LINES_PER_NEST0)
        );
        let pad_prompt = format!(
            "Full pads ({} lines = 256 page files each)",
            format_ramen_u64_with_commas(RAMEN_PAD_LINES_PER_PAD)
        );
        let page_prompt = format!(
            "How many full pages ({} lines = {} each; 64 = ~1 yr moderate, 1 = quick test)",
            format_ramen_u64_with_commas(RAMEN_PAD_LINES_PER_PAGE),
            page_bytes_label
        );

        let nest0_str = prompt_setup_line(&nest0_prompt, "0")?;
        let pad_str = prompt_setup_line(&pad_prompt, "0")?;
        let page_str = prompt_setup_line(&page_prompt, "64")?;

        let parsed_counts = (
            parse_setup_u64_non_negative(&nest0_str),
            parse_setup_u64_non_negative(&pad_str),
            parse_setup_u64_non_negative(&page_str),
        );
        let (nest0_count, pad_count, page_count) = match parsed_counts {
            (Ok(n0), Ok(pd), Ok(pg)) => (n0, pd, pg),
            _ => {
                if writeln!(
                    out,
                    "\nInvalid number entered. Please enter non-negative whole numbers (0, 1, 2, ...)."
                )
                .is_err()
                {
                    return Err(RamenError::SetupStdoutWriteFailed);
                }
                let _ack = prompt_setup_line("Press Enter to re-enter pad size", "")?;
                continue;
            }
        };

        let spec = match RamenPadSizeSpec::assemble_pad_size_from_hierarchy_counts(
            nest0_count,
            pad_count,
            page_count,
        ) {
            Ok(valid_spec) => valid_spec,
            Err(RamenError::PadSizeSpecInvalid) => {
                if writeln!(
                    out,
                    "\nTotal pad size cannot be 0 pages. Please enter at least 1 page (256 lines, 32 KiB)."
                )
                .is_err()
                {
                    return Err(RamenError::SetupStdoutWriteFailed);
                }
                let _ack = prompt_setup_line("Press Enter to re-enter pad size", "")?;
                continue;
            }
            Err(RamenError::PadSizeExceedsSetupLimit) => {
                let max_pages = RAMEN_SETUP_MAX_LINES_PER_PEER
                    .checked_div(RAMEN_PAD_LINES_PER_PAGE)
                    .unwrap_or(0);
                if writeln!(
                    out,
                    "\nRequested size exceeds the per-peer safety limit of {} lines (16 full pads,\n\
                     or {} page files including the share/ copy). Please choose a smaller size—you\n\
                     can always share a fresh padset later.",
                    format_ramen_u64_with_commas(RAMEN_SETUP_MAX_LINES_PER_PEER),
                    format_ramen_u64_with_commas(max_pages.saturating_mul(2))
                )
                .is_err()
                {
                    return Err(RamenError::SetupStdoutWriteFailed);
                }
                let _ack = prompt_setup_line("Press Enter to re-enter pad size", "")?;
                continue;
            }
            Err(other_err) => return Err(other_err),
        };

        let total_lines: u64 = spec.read_pad_size_total_lines()?;
        let total_pages: u64 = spec.read_pad_size_total_pages()?;
        let total_files: u64 = spec.read_pad_size_total_files_with_share_copy()?;
        let logical_single: u64 = spec.read_pad_size_logical_bytes_single_copy()?;
        let logical_both: u64 = spec.read_pad_size_logical_bytes_with_share_copy()?;
        let disk_single: u64 = spec.read_pad_size_typical_disk_bytes_single_copy()?;
        let disk_both: u64 = spec.read_pad_size_typical_disk_bytes_with_share_copy()?;
        let [end_nest0, end_pad, end_page, _end_line] = spec
            .read_pad_size_last_inclusive_index()?
            .read_pad_index_bytes()?;

        let approx_per_day: u64 = total_lines.checked_div(365).unwrap_or(0);
        let yearly_pace_note: String = if approx_per_day == 0 {
            String::from("< 1 packet/day over 1 year (good for testing or brief sessions)")
        } else {
            format!(
                "~{} packets/day for 1 full year",
                format_ramen_u64_with_commas(approx_per_day)
            )
        };

        let is_large_padset: bool = total_lines > RAMEN_SETUP_WARN_THRESHOLD_LINES;

        if out
            .write_all(RAMEN_SETUP_CLEAR_BLANK_LINES.as_bytes())
            .is_err()
            || writeln!(
                out,
                "=== Confirm Outbound Pad Size for {peer} ===\n\n\
                 Selected breakdown:  {n0} padnest_0 + {pd} pad(s) + {pg} page(s)\n\
                 Total lines/packets: {total_lines}  ({pace})\n\
                 Contiguous pages:    padnest_0_000/pad_000/page_000\n\
                                   -> padnest_0_{en0:03}/pad_{epd:03}/page_{epg:03} (256 lines/page)\n\
                 Files to write now:  {total_files} page files ({total_pages} local send + {total_pages} share copy)\n\
                 Raw key data:        {raw_one} per copy  ({raw_two} total while share/ exists)\n\
                 Est. disk ({blk_sz} blocks): ~{disk_one} per copy  (~{disk_two} total while share/ exists)\n",
                peer = peer_name_str,
                n0 = format_ramen_u64_with_commas(nest0_count),
                pd = format_ramen_u64_with_commas(pad_count),
                pg = format_ramen_u64_with_commas(page_count),
                total_lines = format_ramen_u64_with_commas(total_lines),
                pace = yearly_pace_note,
                en0 = end_nest0,
                epd = end_pad,
                epg = end_page,
                total_files = format_ramen_u64_with_commas(total_files),
                total_pages = format_ramen_u64_with_commas(total_pages),
                raw_one = format_ramen_byte_size_estimate(logical_single),
                raw_two = format_ramen_byte_size_estimate(logical_both),
                blk_sz = block_label,
                disk_one = format_ramen_byte_size_estimate(disk_single),
                disk_two = format_ramen_byte_size_estimate(disk_both),
            )
            .is_err()
        {
            return Err(RamenError::SetupStdoutWriteFailed);
        }

        if is_large_padset
            && writeln!(
                out,
                "WARNING: This padset is larger than 1 full pad ({} lines).\n\
                 Generating and handing off {} page files ({} total while share/ exists)\n\
                 will take noticeably longer to copy. Remember that you can start smaller\n\
                 (such as 64 pages or 1 pad) and share a fresh padset anytime.\n",
                format_ramen_u64_with_commas(RAMEN_SETUP_WARN_THRESHOLD_LINES),
                format_ramen_u64_with_commas(total_files),
                format_ramen_byte_size_estimate(disk_both)
            )
            .is_err()
        {
            return Err(RamenError::SetupStdoutWriteFailed);
        }

        let confirm_default: &str = if is_large_padset { "no" } else { "yes" };
        let confirm_answer = prompt_setup_line(
            "Proceed and generate this padset? (yes / no to re-enter)",
            confirm_default,
        )?;
        if confirm_answer.eq_ignore_ascii_case("yes") || confirm_answer.eq_ignore_ascii_case("y") {
            return Ok(spec);
        }
    }

    #[cfg(debug_assertions)]
    eprintln!(
        "RMN-{}: prompt_and_confirm_peer_pad_size_spec exhausted {} attempts",
        RamenError::SetupPadSizeRetryBudgetExhausted.ramen_error_code(),
        RAMEN_SETUP_PAD_SIZE_MAX_ATTEMPTS
    );
    Err(RamenError::SetupPadSizeRetryBudgetExhausted)
}

/// Interactive Q&A bootstrap wizard (`--setup`): creates a self-contained
/// `profiles/local_users/<self>/` directory containing `ramen.toml`, outbound
/// send pads (`<self>_to_<peer>_pad`), handoff copies inside
/// `share/<peer>/remote_collab/<self>/<self>_to_<peer>_pad`, and collaborator
/// drop folders under `remote_collab/<peer>/`.
///
/// Prints 24 blank lines (zero heap) before each new top-level question group
/// while keeping sub-questions immediately beneath their parent context.
fn run_ramen_interactive_setup_wizard() -> Result<(), RamenError> {
    let mut out = io::stdout();
    let exe_parent = resolve_executable_parent_directory()?;
    let exe_parent_str: &str = exe_parent.read_absolute_path_str()?;
    let cwd_opt: Option<RamenAbsolutePath> = match resolve_current_working_directory() {
        Ok(path) => Some(path),
        Err(_cwd_err) => {
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: resolve_current_working_directory failed in setup",
                _cwd_err.ramen_error_code()
            );
            None
        }
    };
    let cwd_display: &str = match cwd_opt.as_ref() {
        Some(p) => match p.read_absolute_path_str() {
            Ok(s) => s,
            Err(_path_err) => {
                #[cfg(debug_assertions)]
                eprintln!(
                    "RMN-{}: read_absolute_path_str failed for cwd in setup",
                    _path_err.ramen_error_code()
                );
                "(unavailable)"
            }
        },
        None => "(unavailable)",
    };

    // --- Section 1: Profile storage location ---
    if out
        .write_all(RAMEN_SETUP_CLEAR_BLANK_LINES.as_bytes())
        .is_err()
        || writeln!(
            out,
            "=== Setup: Ramen Text Tunnel (OTP-UDP) ===\n\
            \n\
            - \"TUI\" stands for Text-User-Interface. The terminal will be your 'window.'\n\
            - You can hand-create and manage the config-toml file and pad any time\n\
            as you like. This setup Wizard is just a support tool.\n
            \n\
             Where should this local-user profile be stored?\n\
               [1] Executable parent directory (default; auto-discovered on boot):\n{exe}\n\
               [2] Current working directory (survives `cargo clean`):\n{cwd}\n\
               [3] Custom absolute path\n\
             \n\
             Note:\n\
             Only option [1] is searched automatically on boot without `--user-profile`.\n\
             If you choose [2] or [3], you will need to launch with\n\
             `--user-profile <ABS_PATH>`\n\
             Your option [1] location is: {exe}/{profiles}/{local_users}/\n\
             \n",
            exe = exe_parent_str,
            cwd = cwd_display,
            profiles = RAMEN_PROFILES_DIR_NAME,
            local_users = RAMEN_LOCAL_USERS_DIR_NAME
        )
        .is_err()
    {
        return Err(RamenError::SetupStdoutWriteFailed);
    }

    let loc_choice = prompt_setup_line("Choose profile base location (1, 2, or 3)", "1")?;
    let (base_dir_str, is_exe_parent_default): (String, bool) = match loc_choice.as_str() {
        "1" => (String::from(exe_parent_str), true),
        "2" => match cwd_opt {
            Some(cwd_path) => (String::from(cwd_path.read_absolute_path_str()?), false),
            None => return Err(RamenError::ConfigExePathFailed),
        },
        "3" => {
            // Sub-question: stays directly below option [3] without clearing.
            let custom = prompt_setup_line("Custom absolute base directory", exe_parent_str)?;
            let validated = validate_setup_path_or_explain_constant("profile_base_dir", &custom)?;
            (String::from(validated.read_absolute_path_str()?), false)
        }
        _ => return Err(RamenError::ProfileSelectionInvalid),
    };
    let base_clean: &str = if base_dir_str == "/" {
        ""
    } else {
        base_dir_str.trim_end_matches('/')
    };

    // --- Section 2: Local profile identity name ---
    if out
        .write_all(RAMEN_SETUP_CLEAR_BLANK_LINES.as_bytes())
        .is_err()
        || writeln!(
            out,
            "=== Your Profile Identity ===\n\
             Used for your profile directory and pad folder names (<you>_to_<peer>_pad).\n"
        )
        .is_err()
    {
        return Err(RamenError::SetupStdoutWriteFailed);
    }

    let self_name_str = prompt_setup_line("Your short ASCII identity name [A-Za-z0-9_-]", "alice")?;
    let self_name = RamenIdentityName::parse_identity_name_text(&self_name_str)?;

    let self_display_str = prompt_setup_line(
        "Your TUI display name (UTF-8 / Kanji allowed; Enter to use ASCII name)\n",
        &self_name_str,
    )?;
    let self_display_name = RamenDisplayName::parse_display_name_text(&self_display_str)?;

    let profile_dir_candidate = format!(
        "{}/{}/{}/{}",
        base_clean, RAMEN_PROFILES_DIR_NAME, RAMEN_LOCAL_USERS_DIR_NAME, self_name_str
    );
    let profile_dir =
        validate_setup_path_or_explain_constant("local_user_profile_dir", &profile_dir_candidate)?;

    let toml_candidate = format!("{}/ramen.toml", profile_dir.read_absolute_path_str()?);
    let target_cfg_path =
        validate_setup_path_or_explain_constant("ramen_toml_path", &toml_candidate)?;

    if std::path::Path::new(target_cfg_path.read_absolute_path_str()?).exists() {
        if writeln!(
            out,
            "\nRefusing to overwrite existing profile at {} (protecting existing OTP pads).",
            profile_dir.read_absolute_path_str()?
        )
        .is_err()
        {
            return Err(RamenError::SetupStdoutWriteFailed);
        }
        return Err(RamenError::ProfileAlreadyExists);
    }

    // --- Section 3: Synchronized collaborator ID ---
    if out
            .write_all(RAMEN_SETUP_CLEAR_BLANK_LINES.as_bytes())
            .is_err()
            || writeln!(
                out,
                "=== Synchronized Collaborator ID (1 to 15) ===\n\
                 Each person in your group must pick a DIFFERENT number from 1 to 15\n\
                 and share it with their collaborators alongside their IP and UDP port.\n\
                 - Your ID here (self_id) is sent inside packet headers so peers know which pad to use.\n\
                 - Your collaborators must enter THIS EXACT NUMBER as your ID in their setup\n\
                   (otherwise incoming packets will be dropped as unknown sender, RMN-31).\n"
            )
            .is_err()
        {
            return Err(RamenError::SetupStdoutWriteFailed);
        }

    let self_id_str = prompt_setup_line("Your unique collaborator ID (1 to 15)", "1")?;
    let self_id = RamenCollaboratorId::parse_collaborator_id_decimal_text(&self_id_str)?;

    // --- Section 4: Local network settings (THIS machine only) ---
    if out
        .write_all(RAMEN_SETUP_CLEAR_BLANK_LINES.as_bytes())
        .is_err()
        || writeln!(
            out,
            "=== Local Network Settings (This Machine Only) ===\n\
                 These settings control which local network interface and UDP port\n\
                 Ramen listens on here. (You will enter remote collaborators next.)\n"
        )
        .is_err()
    {
        return Err(RamenError::SetupStdoutWriteFailed);
    }

    let ip_type_str = prompt_setup_line("IP version for this profile (ipv6 or ipv4)", "ipv6")?;
    let ip_family = RamenIpProtocolFamily::parse_ip_type_text(&ip_type_str)?;

    // Sub-questions: stay beneath IP version selection and local-binding guidance only.
    match ip_family {
            RamenIpProtocolFamily::Ipv6 => {
                if writeln!(
                    out,
                    "\nLOCAL LISTEN ADDRESS (on THIS machine):\n\
                     - Press Enter to keep :: (recommended; listens on all local IPv6 interfaces).\n\
                     - Use ::1 only if you are testing both ends on this same machine.\n\
                     - Do NOT enter a remote collaborator's IP here.\n"
                )
                .is_err()
                {
                    return Err(RamenError::SetupStdoutWriteFailed);
                }
            }
            RamenIpProtocolFamily::Ipv4 => {
                if writeln!(
                    out,
                    "\nLOCAL LISTEN ADDRESS (on THIS machine):\n\
                     - Press Enter to keep 0.0.0.0 (recommended; listens on all local IPv4 interfaces).\n\
                     - Use 127.0.0.1 only if you are testing both ends on this same machine.\n\
                     - Do NOT enter your router's public IP or a remote collaborator's IP here.\n"
                )
                .is_err()
                {
                    return Err(RamenError::SetupStdoutWriteFailed);
                }
            }
        }

    let (self_ip_prompt, self_ip_default) = match ip_family {
        RamenIpProtocolFamily::Ipv6 => ("Local listen IPv6 on THIS machine", "::"),
        RamenIpProtocolFamily::Ipv4 => ("Local listen IPv4 on THIS machine", "0.0.0.0"),
    };
    let self_ip_str = prompt_setup_line(self_ip_prompt, self_ip_default)?;
    let self_ip = RamenIpAddress::parse_ip_text_for_family(ip_family, &self_ip_str)?;

    let self_port_str = prompt_setup_line("Local UDP port THIS machine listens on", "41001")?;
    let self_port = RamenUdpPort::parse_udp_port_decimal_text(&self_port_str)?;
    let self_endpoint = RamenEndpoint::assemble_validated_endpoint(self_ip, self_port)?;

    // --- Section 5: Number of remote collaborators ---
    if out
        .write_all(RAMEN_SETUP_CLEAR_BLANK_LINES.as_bytes())
        .is_err()
        || writeln!(out, "=== Remote Collaborators ===\n").is_err()
    {
        return Err(RamenError::SetupStdoutWriteFailed);
    }

    let peer_count_str = prompt_setup_line("Number of remote collaborators (1 to 8)", "1")?;
    let peer_count: usize = match peer_count_str.parse::<usize>() {
        Ok(n) if (1..=RAMEN_MAX_PEERS).contains(&n) => n,
        _ => return Err(RamenError::ConfigPeerCountInvalid),
    };

    let mut roster = RamenPeerRoster::create_empty_ramen_peer_roster();
    let mut share_handoff_notes: Vec<(String, String, String)> = Vec::with_capacity(peer_count);

    for peer_idx in 1..=peer_count {
        // Clear before each collaborator block; keep all fields for this collaborator together.
        if out
            .write_all(RAMEN_SETUP_CLEAR_BLANK_LINES.as_bytes())
            .is_err()
            || writeln!(
                out,
                "=== Remote Collaborator #{} of {} ===\n\n\
                     Enter details for the REMOTE collaborator who you will send packets TO:\n\
                     - their name,\n\
                     - their synchronized-ID,\n\
                     - their reachable IP address, and\n\
                     - the UDP port THEY listen on.\n\n\
                     Your self-ID and their remote-collaborator-ID are in the same system\n\
                     of synchronized Unique-IDs: Each participant on the remote 'team'\n\
                     has one unique-ID, so what you enter as their peer/collaborator ID'\n\
                     and as their user-name (the display name can be anything)\n\
                     must be the same as what they used as their self_id in their setup\n\
                     (and in their config TOML-file).\n",
                peer_idx, peer_count
            )
            .is_err()
        {
            return Err(RamenError::SetupStdoutWriteFailed);
        }
        let default_peer_name = format!("peer{}", peer_idx);
        let peer_name_str = prompt_setup_line("Collaborator ASCII name", &default_peer_name)?;
        let peer_name = RamenIdentityName::parse_identity_name_text(&peer_name_str)?;

        let peer_display_str = prompt_setup_line(
            "\nCollaborator TUI display name (Kana/Kanji/UTF-8 allowed;\nLeave blank (Empty-Enter) to use ASCII name for TUI-Display)",
            &peer_name_str,
        )?;
        let peer_display_name = RamenDisplayName::parse_display_name_text(&peer_display_str)?;

        let suggested_id: usize = peer_idx.saturating_add(1);
        let default_id_str = format!("{}", suggested_id);
        let peer_id_str = prompt_setup_line(
            "\nCollaborator synchronized ID (1 to 15;\n This must match the 'self_id' that they setup with.)",
            &default_id_str,
        )?;
        let peer_id = RamenCollaboratorId::parse_collaborator_id_decimal_text(&peer_id_str)?;

        let peer_ip_prompt = match ip_family {
            RamenIpProtocolFamily::Ipv6 => {
                "Collaborator remote global IPv6 (their address, without brackets, e.g. 2001:db8::2)"
            }
            RamenIpProtocolFamily::Ipv4 => {
                "Collaborator remote IPv4 (their public Internet, VPN, or LAN address)"
            }
        };
        let peer_ip_str = prompt_setup_line(peer_ip_prompt, "")?;
        let peer_ip = RamenIpAddress::parse_ip_text_for_family(ip_family, &peer_ip_str)?;

        let suggested_port: usize = 41001usize.saturating_add(peer_idx);
        let default_port_str = format!("{}", suggested_port);
        let peer_port_str = prompt_setup_line(
            "\nCollaborator remote UDP port (the port THEY listen on)",
            &default_port_str,
        )?;
        let peer_port = RamenUdpPort::parse_udp_port_decimal_text(&peer_port_str)?;
        let peer_endpoint = RamenEndpoint::assemble_validated_endpoint(peer_ip, peer_port)?;

        // Pre-measure path lengths so any overflow produces exact constant-increase guidance,
        // then construct all three canonical paths through ramen_tunnel's single-source-of-truth builders.
        let profile_root_str: &str = profile_dir.read_absolute_path_str()?;
        let send_candidate = format!(
            "{}/{}_to_{}_pad",
            profile_root_str, self_name_str, peer_name_str
        );
        let _checked_send =
            validate_setup_path_or_explain_constant("peer_send_pad_path", &send_candidate)?;
        let send_pad_path = build_canonical_send_pad_path(&profile_dir, &self_name, &peer_name)?;

        let recv_candidate = format!(
            "{}/{}/{}/{}_to_{}_pad",
            profile_root_str,
            RAMEN_REMOTE_COLLAB_DIR_NAME,
            peer_name_str,
            peer_name_str,
            self_name_str
        );
        let _checked_recv =
            validate_setup_path_or_explain_constant("peer_receive_pad_path", &recv_candidate)?;
        let recv_pad_path = build_canonical_receive_pad_path(&profile_dir, &self_name, &peer_name)?;

        let share_candidate = format!(
            "{}/{}/{}/{}/{}/{}_to_{}_pad",
            profile_root_str,
            RAMEN_SHARE_DIR_NAME,
            peer_name_str,
            RAMEN_REMOTE_COLLAB_DIR_NAME,
            self_name_str,
            self_name_str,
            peer_name_str
        );
        let _checked_share =
            validate_setup_path_or_explain_constant("peer_share_pad_path", &share_candidate)?;
        let share_pad_path = build_canonical_share_pad_path(&profile_dir, &self_name, &peer_name)?;

        let pad_size_spec = prompt_and_confirm_peer_pad_size_spec(&mut out, &peer_name_str)?;
        let expected_lines: u64 = pad_size_spec.read_pad_size_total_lines()?;
        let expected_pages: u64 = pad_size_spec.read_pad_size_total_pages()?;
        let expected_files: u64 = pad_size_spec.read_pad_size_total_files_with_share_copy()?;
        let bounds: RamenPadLineIndex = pad_size_spec.read_pad_size_last_inclusive_index()?;

        if writeln!(
            out,
            "\n  Generating {} lines across {} page files ({} files total with share/) for {}...",
            format_ramen_u64_with_commas(expected_lines),
            format_ramen_u64_with_commas(expected_pages),
            format_ramen_u64_with_commas(expected_files),
            peer_name_str
        )
        .is_err()
            || out.flush().is_err()
        {
            return Err(RamenError::SetupStdoutWriteFailed);
        }

        let lines =
            generate_ramen_otp_padset_with_share_copy(&send_pad_path, &share_pad_path, bounds)?;

        if writeln!(
            out,
            "  Created {} lines in:\n    local send: {}\n    share copy: {}",
            format_ramen_u64_with_commas(lines),
            send_pad_path.read_absolute_path_str()?,
            share_pad_path.read_absolute_path_str()?
        )
        .is_err()
        {
            return Err(RamenError::SetupStdoutWriteFailed);
        }

        // Create remote_collab/<peer>/ drop folder so the expected destination is visible.
        let recv_parent_dir = format!(
            "{}/{}/{}",
            profile_root_str, RAMEN_REMOTE_COLLAB_DIR_NAME, peer_name_str
        );
        if std::fs::create_dir_all(&recv_parent_dir).is_err() {
            return Err(RamenError::PadDirectoryCreateFailed);
        }

        share_handoff_notes.push((
            peer_name_str.clone(),
            String::from(share_pad_path.read_absolute_path_str()?),
            String::from(recv_pad_path.read_absolute_path_str()?),
        ));

        let peer_record = RamenPeerConfigRecord::assemble_validated_peer_record(
            peer_name,
            peer_display_name,
            peer_id,
            peer_endpoint,
            send_pad_path,
            recv_pad_path,
        )?;
        roster.append_ramen_peer_record(peer_record)?;
    }

    let app_config = RamenAppConfig::assemble_validated_app_config(
        self_name,
        self_display_name,
        self_id,
        self_endpoint,
        RamenTuiColorPalette::default_ramen_tui_palette(),
        roster,
    )?;
    write_ramen_app_config_to_toml(&target_cfg_path, &app_config)?;

    // --- Section 6: Final summary & handoff instructions ---
    let ip_sharing_and_firewall_note: &str = match ip_family {
        RamenIpProtocolFamily::Ipv6 => {
            "  - Your global IPv6 address (starts with 2... or 3..., NOT fe80:: link-local;\n\
                     check with: ip -6 addr show scope global)\n\
                   - Firewall: allow inbound UDP on your listening port on your host and router firewalls."
        }
        RamenIpProtocolFamily::Ipv4 => {
            "  - Your reachable IPv4 address (public Internet IP, VPN IP, or LAN IP)\n\
                   - Firewall: allow inbound UDP on your listening port (and port-forward if behind NAT)."
        }
    };

    // TODO: The text here and next are too big for TUI, have a 'press enter to continue' after TIP: TUI colors (tui_info_rgb, tui_text_rgb, tui_input_rgb) and UTF-8 display names can be customized anytime by editing ramen.toml..

    if out
        .write_all(RAMEN_SETUP_CLEAR_BLANK_LINES.as_bytes())
        .is_err()
        || writeln!(
            out,
            "=== Saved {} ===\n\n\
                 YOUR VALUES TO SHARE WITH COLLABORATORS:\n\
                   - Collaborator ASCII name: {}\n\
                   - Collaborator ID:         {}  (peers must enter this exact ID for you)\n\
                   - Listening UDP port:      {}\n\
                 {}\n\n\
                 TIP: TUI colors (tui_info_rgb, tui_text_rgb, tui_input_rgb) and UTF-8 display\n\
                 names can be customized anytime by editing ramen.toml.\n",
            target_cfg_path.read_absolute_path_str()?,
            self_name_str,
            self_id_str,
            self_port_str,
            ip_sharing_and_firewall_note
        )
        .is_err()
    {
        return Err(RamenError::SetupStdoutWriteFailed);
    }

    let _continue_ack =
        prompt_setup_line("Press Enter to proceed to pad-handoff instructions", "")?;

    if out
        .write_all(RAMEN_SETUP_CLEAR_BLANK_LINES.as_bytes())
        .is_err()
        || writeln!(
            out,
            "=== Pad Handoff Instructions ===\n\
                 IMPORTANT FOREWARNING (OTP BURN POLICY): Share the pad copies inside\n\
                 {}/{}/ with your collaborators BEFORE booting Ramen.\n\
                   On startup, Ramen automatically zero-overwrites and deletes {}/{}/\n\
                   before starting any OTP network process.\n\n\
                 HANDOFF INSTRUCTIONS:",
            profile_dir.read_absolute_path_str()?,
            RAMEN_SHARE_DIR_NAME,
            profile_dir.read_absolute_path_str()?,
            RAMEN_SHARE_DIR_NAME
        )
        .is_err()
    {
        return Err(RamenError::SetupStdoutWriteFailed);
    }

    for (peer_name, share_path, recv_path) in share_handoff_notes.iter() {
        if writeln!(
            out,
            "  With {}:\n\
             \x20   - Give {} the share copy at:\n\
             \x20       {}\n\
             \x20     ({} saves it inside their profile at remote_collab/{}/{}_to_{}_pad/)\n\
             \x20   - Place the pad {} gives you at:\n\
             \x20       {}",
            peer_name,
            peer_name,
            share_path,
            peer_name,
            self_name_str,
            self_name_str,
            peer_name,
            peer_name,
            recv_path
        )
        .is_err()
        {
            return Err(RamenError::SetupStdoutWriteFailed);
        }
    }

    if is_exe_parent_default {
        if writeln!(out, "After sharing your pads, launch with:\n  ramen").is_err() {
            return Err(RamenError::SetupStdoutWriteFailed);
        }
    } else if writeln!(
        out,
        "\nAfter sharing your pads, launch with:\n  ramen --user-profile {}",
        profile_dir.read_absolute_path_str()?
    )
    .is_err()
    {
        return Err(RamenError::SetupStdoutWriteFailed);
    }

    Ok(())
}

// =============================================================================
// PART 3: RAW TERMINAL DROP GUARD (Tier-3 Recovery on Every Exit Path)
// =============================================================================

/// RAII guard that enters raw mode + alternate screen on creation and
/// unconditionally restores the user's terminal when dropped.
struct RamenRawTerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl RamenRawTerminalGuard {
    /// Initializes raw terminal mode and alternate screen.
    fn enter_raw_terminal_screen() -> Result<RamenRawTerminalGuard, RamenError> {
        if let Err(_err) = enable_raw_mode() {
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: enable_raw_mode failed: {}",
                RamenError::TuiTerminalInitFailed.ramen_error_code(),
                _err
            );
            return Err(RamenError::TuiTerminalInitFailed);
        }
        let mut stdout_handle = io::stdout();
        if execute!(stdout_handle, EnterAlternateScreen).is_err() {
            if let Err(_disable_err) = disable_raw_mode() {
                #[cfg(debug_assertions)]
                eprintln!(
                    "RMN-{}: rollback disable_raw_mode failed: {}",
                    RamenError::TuiTerminalRestoreFailed.ramen_error_code(),
                    _disable_err
                );
            }
            return Err(RamenError::TuiTerminalInitFailed);
        }
        let backend = CrosstermBackend::new(stdout_handle);
        let terminal = match Terminal::new(backend) {
            Ok(t) => t,
            Err(_err) => {
                let mut cleanup_out = io::stdout();
                if let Err(_e) = execute!(cleanup_out, LeaveAlternateScreen) {
                    #[cfg(debug_assertions)]
                    eprintln!(
                        "RMN-{}: LeaveAlternateScreen rollback: {}",
                        RamenError::TuiTerminalRestoreFailed.ramen_error_code(),
                        _e
                    );
                }
                if let Err(_e) = disable_raw_mode() {
                    #[cfg(debug_assertions)]
                    eprintln!(
                        "RMN-{}: disable_raw_mode rollback: {}",
                        RamenError::TuiTerminalRestoreFailed.ramen_error_code(),
                        _e
                    );
                }
                return Err(RamenError::TuiTerminalInitFailed);
            }
        };
        Ok(RamenRawTerminalGuard { terminal })
    }
}

impl Drop for RamenRawTerminalGuard {
    fn drop(&mut self) {
        if let Err(_err) = disable_raw_mode() {
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: Drop disable_raw_mode failed: {}",
                RamenError::TuiTerminalRestoreFailed.ramen_error_code(),
                _err
            );
        }
        if let Err(_err) = execute!(self.terminal.backend_mut(), LeaveAlternateScreen) {
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: Drop LeaveAlternateScreen failed: {}",
                RamenError::TuiTerminalRestoreFailed.ramen_error_code(),
                _err
            );
        }
        if let Err(_err) = self.terminal.show_cursor() {
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: Drop show_cursor failed: {}",
                RamenError::TuiTerminalRestoreFailed.ramen_error_code(),
                _err
            );
        }
    }
}

// =============================================================================
// PART 4: VERTICAL SOBA-YA / MATRIX LANE MODEL
// =============================================================================

/// One placed character cell inside a vertical lane grid.
#[derive(Copy, Clone)]
struct RamenLaneCell {
    cell_char: char,
    placed_at_millis: u64,
    is_wrapped_old: bool,
    is_newest_head: bool,
}

/// Visual state for one vertical channel lane (top-to-bottom, right-to-left).
struct RamenVerticalLane {
    lane_label: String,
    peer_slot_index: Option<usize>,
    grid_columns: Vec<Vec<Option<RamenLaneCell>>>,
    grid_col_count: usize,
    grid_row_count: usize,
    cursor_col_from_right: usize,
    cursor_row: usize,
    reveal_queue: VecDeque<char>,
    last_reveal_millis: u64,
}

impl RamenVerticalLane {
    /// Creates an empty vertical lane with default 80x24 geometry.
    fn create_vertical_lane(
        lane_label: String,
        peer_slot_index: Option<usize>,
    ) -> RamenVerticalLane {
        let mut lane = RamenVerticalLane {
            lane_label,
            peer_slot_index,
            grid_columns: Vec::new(),
            grid_col_count: 0,
            grid_row_count: 0,
            cursor_col_from_right: 0,
            cursor_row: 0,
            reveal_queue: VecDeque::new(),
            last_reveal_millis: 0,
        };
        lane.ensure_lane_grid_dimensions(4, 20);
        lane
    }

    /// Resizes the lane grid cleanly if terminal dimensions change while
    /// preserving already-displayed characters that fit in the new viewport.
    fn ensure_lane_grid_dimensions(&mut self, col_count: usize, row_count: usize) {
        let safe_cols: usize = col_count.max(1);
        let safe_rows: usize = row_count.max(1);
        if self.grid_col_count == safe_cols && self.grid_row_count == safe_rows {
            return;
        }
        let mut new_grid: Vec<Vec<Option<RamenLaneCell>>> = vec![vec![None; safe_rows]; safe_cols];
        let copy_cols: usize = self.grid_col_count.min(safe_cols);
        let copy_rows: usize = self.grid_row_count.min(safe_rows);
        for col_idx in 0..copy_cols {
            if let (Some(old_col), Some(new_col)) =
                (self.grid_columns.get(col_idx), new_grid.get_mut(col_idx))
            {
                for row_idx in 0..copy_rows {
                    if let (Some(old_cell), Some(new_cell)) =
                        (old_col.get(row_idx), new_col.get_mut(row_idx))
                    {
                        *new_cell = *old_cell;
                    }
                }
            }
        }
        self.grid_columns = new_grid;
        self.grid_col_count = safe_cols;
        self.grid_row_count = safe_rows;
        self.cursor_col_from_right = self.cursor_col_from_right.min(safe_cols.saturating_sub(1));
        self.cursor_row = self.cursor_row.min(safe_rows.saturating_sub(1));
    }

    /// Appends sanitized UTF-8 text (plus a full-width space break) into the
    /// 250ms reveal queue, stripping any forbidden terminal control or
    /// bidirectional-override characters as defense in depth.
    fn enqueue_message_text(&mut self, text: &str) {
        if text.is_empty() {
            return;
        }
        let mut pushed_any: bool = false;
        for ch in text.chars() {
            if !is_ramen_forbidden_terminal_char(ch) {
                self.reveal_queue.push_back(ch);
                pushed_any = true;
            }
        }
        if pushed_any {
            self.reveal_queue.push_back('　');
        }
    }

    /// Releases at most one character from `reveal_queue` every `250ms`.
    fn tick_character_reveal(&mut self, now_millis: u64) {
        if self.reveal_queue.is_empty() {
            return;
        }
        let elapsed: u64 = now_millis.saturating_sub(self.last_reveal_millis);
        if elapsed < RAMEN_CHAR_REVEAL_INTERVAL_MILLIS {
            return;
        }
        if let Some(next_char) = self.reveal_queue.pop_front() {
            self.last_reveal_millis = now_millis;
            self.place_character_at_cursor(next_char, now_millis);
        }
    }

    /// Places one sanitized character at `(cursor_col_from_right, cursor_row)`,
    /// moving top-to-bottom, right-to-left, and fading old text to grey on wrap.
    fn place_character_at_cursor(&mut self, ch: char, now_millis: u64) {
        if is_ramen_forbidden_terminal_char(ch) {
            return;
        }

        for col in self.grid_columns.iter_mut() {
            for cell in col.iter_mut().flatten() {
                cell.is_newest_head = false;
            }
        }

        if let Some(col_vec) = self.grid_columns.get_mut(self.cursor_col_from_right)
            && let Some(cell_slot) = col_vec.get_mut(self.cursor_row)
        {
            *cell_slot = Some(RamenLaneCell {
                cell_char: ch,
                placed_at_millis: now_millis,
                is_wrapped_old: false,
                is_newest_head: true,
            });
        }

        let next_row: usize = self.cursor_row.saturating_add(1);
        if next_row >= self.grid_row_count {
            self.advance_to_next_vertical_column();
        } else {
            self.cursor_row = next_row;
        }
    }

    /// Moves cursor to top of next column to the left; wraps to top-right
    /// and marks all existing characters `is_wrapped_old = true` (dim grey).
    fn advance_to_next_vertical_column(&mut self) {
        self.cursor_row = 0;
        let next_col: usize = self.cursor_col_from_right.saturating_add(1);
        if next_col >= self.grid_col_count {
            self.cursor_col_from_right = 0;
            for col in self.grid_columns.iter_mut() {
                for cell in col.iter_mut().flatten() {
                    cell.is_wrapped_old = true;
                    cell.is_newest_head = false;
                }
            }
        } else {
            self.cursor_col_from_right = next_col;
        }
    }

    /// Computes color stage for a cell based on its age, wrap state, and the
    /// configured settled lane-text RGB color from `ramen.toml`.
    fn compute_cell_style(
        cell: &RamenLaneCell,
        now_millis: u64,
        settled_rgb: (u8, u8, u8),
    ) -> Style {
        let (sr, sg, sb) = settled_rgb;
        if cell.is_wrapped_old {
            let old_r: u8 = sr.checked_div(2).unwrap_or(0);
            let old_g: u8 = sg.checked_div(2).unwrap_or(0);
            let old_b: u8 = sb.checked_div(2).unwrap_or(0);
            return Style::default().fg(Color::Rgb(old_r, old_g, old_b));
        }
        if cell.is_newest_head {
            return Style::default()
                .fg(Color::Rgb(255, 255, 185))
                .add_modifier(Modifier::BOLD);
        }
        let age: u64 = now_millis.saturating_sub(cell.placed_at_millis);
        if age < 750 {
            Style::default().fg(Color::Rgb(
                sr.saturating_add(70),
                sg.saturating_add(40),
                sb.saturating_add(70),
            ))
        } else if age < 1_750 {
            Style::default().fg(Color::Rgb(
                sr.saturating_add(30),
                sg.saturating_add(20),
                sb.saturating_add(30),
            ))
        } else {
            Style::default().fg(Color::Rgb(sr, sg, sb))
        }
    }
}

// =============================================================================
// PART 5: BOOT SCREEN ("お目覚めになりましたか")
// =============================================================================

/// Plays the vertical Matrix/Soba-ya boot screen top-to-bottom from the top-right.
/// Any key press skips cleanly to the main tunnel.
fn run_ramen_boot_screen(guard: &mut RamenRawTerminalGuard) -> Result<(), RamenError> {
    let chars: Vec<char> = RAMEN_BOOT_GREETING.chars().collect();
    let total_chars: usize = chars.len();
    let total_reveal_millis: u64 = u64::try_from(total_chars)
        .unwrap_or(11)
        .saturating_mul(RAMEN_BOOT_CHAR_DELAY_MILLIS);
    let total_boot_millis: u64 = total_reveal_millis.saturating_add(RAMEN_BOOT_FADE_MILLIS);
    let boot_start = Instant::now();

    loop {
        let elapsed_millis: u64 = read_monotonic_millis_since(boot_start);
        if elapsed_millis >= total_boot_millis {
            break;
        }

        let revealed_count: usize = usize::try_from(
            elapsed_millis
                .checked_div(RAMEN_BOOT_CHAR_DELAY_MILLIS)
                .unwrap_or(0)
                .saturating_add(1),
        )
        .unwrap_or(total_chars)
        .min(total_chars);

        let fade_elapsed: u64 = elapsed_millis.saturating_sub(total_reveal_millis);

        if guard
            .terminal
            .draw(|frame| {
                let area: Rect = frame.area();
                let buf = frame.buffer_mut();
                let start_x: u16 = area.x.saturating_add(area.width.saturating_sub(4));
                let start_y: u16 = area.y.saturating_add(1);

                for idx in 0..revealed_count {
                    let ch: char = match chars.get(idx) {
                        Some(&c) => c,
                        None => continue,
                    };
                    let row_offset: u16 = u16::try_from(idx).unwrap_or(0);
                    let y: u16 = start_y.saturating_add(row_offset);
                    if y >= area.y.saturating_add(area.height) {
                        break;
                    }
                    let char_birth: u64 = u64::try_from(idx)
                        .unwrap_or(0)
                        .saturating_mul(RAMEN_BOOT_CHAR_DELAY_MILLIS);
                    let style = if fade_elapsed > 0 {
                        let remain_ratio: u64 = RAMEN_BOOT_FADE_MILLIS.saturating_sub(fade_elapsed);
                        let green_u64: u64 = remain_ratio
                            .saturating_mul(190)
                            .checked_div(RAMEN_BOOT_FADE_MILLIS)
                            .unwrap_or(0);
                        let green: u8 = u8::try_from(green_u64).unwrap_or(0);
                        Style::default().fg(Color::Rgb(0, green, 0))
                    } else if idx.saturating_add(1) == revealed_count {
                        Style::default()
                            .fg(Color::Rgb(255, 255, 190))
                            .add_modifier(Modifier::BOLD)
                    } else {
                        let age: u64 = elapsed_millis.saturating_sub(char_birth);
                        if age < 900 {
                            Style::default().fg(Color::Rgb(100, 255, 100))
                        } else {
                            Style::default().fg(Color::Rgb(25, 155, 40))
                        }
                    };
                    let mut utf8_buf: [u8; 4] = [0u8; 4];
                    let ch_str: &str = ch.encode_utf8(&mut utf8_buf);
                    buf.set_stringn(start_x, y, ch_str, 2, style);
                }
            })
            .is_err()
        {
            return Err(RamenError::TuiRenderFrameFailed);
        }

        if let Ok(true) = event::poll(Duration::from_millis(RAMEN_EVENT_POLL_MILLIS))
            && let Ok(Event::Key(key_ev)) = event::read()
            && key_ev.kind == KeyEventKind::Press
        {
            break;
        }
    }
    Ok(())
}

// =============================================================================
// PART 6: UDP NETWORKING (DEDICATED RX THREAD + BOUNDED TX RETRY)
// =============================================================================

/// Bounded event handed from the background UDP receive thread to the TUI thread.
///
/// Diagnostic fields on `WrongLength` and `SocketReadError` are compiled strictly
/// under `#[cfg(debug_assertions)]` so production-release builds carry zero extra
/// metadata or IP addresses on error events.
enum RamenRxThreadEvent {
    Datagram {
        datagram_bytes: [u8; RAMEN_PACKET_SIZE],
        remote_addr: SocketAddr,
    },
    WrongLength {
        #[cfg(debug_assertions)]
        received_bytes: usize,
        #[cfg(debug_assertions)]
        remote_addr: SocketAddr,
    },
    SocketReadError {
        #[cfg(debug_assertions)]
        error_kind: io::ErrorKind,
        #[cfg(debug_assertions)]
        raw_os_error: Option<i32>,
    },
}

/// Stack-only diagnostic detail slot for outbound UDP send failures.
///
/// Compiles to `0` bytes in production-release builds; in debug builds, captures
/// the failing pipeline stage, destination address, OS `ErrorKind`, errno, partial
/// write byte count, and attempt count for `ramen_error.log`.
#[derive(Copy, Clone, Default)]
struct RamenTxSendDebugDetail {
    #[cfg(debug_assertions)]
    stage: &'static str,
    #[cfg(debug_assertions)]
    destination: Option<SocketAddr>,
    #[cfg(debug_assertions)]
    io_error_kind: Option<io::ErrorKind>,
    #[cfg(debug_assertions)]
    raw_os_error: Option<i32>,
    #[cfg(debug_assertions)]
    partial_bytes_written: Option<usize>,
    #[cfg(debug_assertions)]
    attempts_made: u32,
}

#[cfg(debug_assertions)]
impl RamenTxSendDebugDetail {
    fn format_tx_debug_log_context(&self, call_site: &str, peer_slot: usize) -> String {
        let mut out = format!(
            "{} peer={} stage={}",
            call_site,
            peer_slot,
            if self.stage.is_empty() {
                "unknown"
            } else {
                self.stage
            }
        );
        if let Some(dst) = self.destination {
            out.push_str(&format!(" dst={}", dst));
        }
        if self.attempts_made > 0 {
            out.push_str(&format!(" tries={}", self.attempts_made));
        }
        if let Some(kind) = self.io_error_kind {
            out.push_str(&format!(" kind={:?}", kind));
        }
        if let Some(os_code) = self.raw_os_error {
            out.push_str(&format!(" os={}", os_code));
        }
        if let Some(written) = self.partial_bytes_written {
            out.push_str(&format!(" wrote={}/{}", written, RAMEN_PACKET_SIZE));
        }
        out
    }
}

/// Stack-only diagnostic detail slot for dropped inbound UDP datagrams.
///
/// Compiles to `0` bytes in production-release builds; in debug builds, captures
/// the failing pipeline stage, source address, header sender ID, pad index, and
/// circular 12-bit timestamps for `ramen_error.log` (readable live via `tail -f`).
#[derive(Copy, Clone, Default)]
struct RamenRxDropDebugDetail {
    #[cfg(debug_assertions)]
    stage: &'static str,
    #[cfg(debug_assertions)]
    local_ts_mod_4096: u16,
    #[cfg(debug_assertions)]
    packet_ts_mod_4096: Option<u16>,
    #[cfg(debug_assertions)]
    sender_id_u8: Option<u8>,
    #[cfg(debug_assertions)]
    peer_slot: Option<usize>,
    #[cfg(debug_assertions)]
    pad_index_bytes: Option<[u8; 4]>,
    #[cfg(debug_assertions)]
    highest_rx_u32: Option<u32>,
}

#[cfg(debug_assertions)]
impl RamenRxDropDebugDetail {
    fn format_rx_debug_log_context(&self, remote_addr: SocketAddr) -> String {
        let mut out = format!(
            "rx_drop stage={} src={}",
            if self.stage.is_empty() {
                "unknown"
            } else {
                self.stage
            },
            remote_addr
        );
        if let Some(slot) = self.peer_slot {
            out.push_str(&format!(" peer={}", slot));
        }
        if let Some(sender) = self.sender_id_u8 {
            out.push_str(&format!(" sender={}", sender));
        }
        if let Some([n0, pd, pg, ln]) = self.pad_index_bytes {
            out.push_str(&format!(" idx={}/{}/{}/{}", n0, pd, pg, ln));
        }
        if let Some(pkt_ts) = self.packet_ts_mod_4096 {
            out.push_str(&format!(
                " pkt_ts={} local_ts={}",
                pkt_ts, self.local_ts_mod_4096
            ));
        }
        if let Some(highest) = self.highest_rx_u32 {
            out.push_str(&format!(" hi_rx={}", highest));
        }
        out
    }
}

/// Spawns the background UDP receive thread. Runs until `shutdown_flag` is set.
fn spawn_ramen_udp_receive_thread(
    rx_socket: UdpSocket,
    rx_sender: SyncSender<RamenRxThreadEvent>,
    shutdown_flag: Arc<AtomicBool>,
) -> Result<JoinHandle<()>, RamenError> {
    let builder = thread::Builder::new().name(String::from("ramen_udp_rx"));
    match builder.spawn(move || {
        let mut recv_buf: [u8; RAMEN_SOCKET_RECV_BUFFER_BYTES] =
            [0u8; RAMEN_SOCKET_RECV_BUFFER_BYTES];

        while !shutdown_flag.load(Ordering::Relaxed) {
            match rx_socket.recv_from(&mut recv_buf) {
                Ok((byte_count, remote_addr)) => {
                    if byte_count != RAMEN_PACKET_SIZE {
                        let wrong_len_event = RamenRxThreadEvent::WrongLength {
                            #[cfg(debug_assertions)]
                            received_bytes: byte_count,
                            #[cfg(debug_assertions)]
                            remote_addr,
                        };
                        if let Err(TrySendError::Disconnected(_)) =
                            rx_sender.try_send(wrong_len_event)
                        {
                            break;
                        }
                        continue;
                    }
                    let mut exact_pkt: [u8; RAMEN_PACKET_SIZE] = [0u8; RAMEN_PACKET_SIZE];
                    if let Some(src_slice) = recv_buf.get(0..RAMEN_PACKET_SIZE) {
                        for (dst, &src) in exact_pkt.iter_mut().zip(src_slice.iter()) {
                            *dst = src;
                        }
                    }
                    match rx_sender.try_send(RamenRxThreadEvent::Datagram {
                        datagram_bytes: exact_pkt,
                        remote_addr,
                    }) {
                        Ok(()) | Err(TrySendError::Full(_)) => {}
                        Err(TrySendError::Disconnected(_)) => break,
                    }
                }
                Err(io_err) => {
                    if matches!(
                        io_err.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                    ) {
                        continue;
                    }
                    let read_err_event = RamenRxThreadEvent::SocketReadError {
                        #[cfg(debug_assertions)]
                        error_kind: io_err.kind(),
                        #[cfg(debug_assertions)]
                        raw_os_error: io_err.raw_os_error(),
                    };
                    if let Err(TrySendError::Disconnected(_)) = rx_sender.try_send(read_err_event) {
                        break;
                    }
                    thread::sleep(Duration::from_millis(10));
                }
            }
        }
    }) {
        Ok(handle) => Ok(handle),
        Err(_spawn_err) => {
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: spawn_ramen_udp_receive_thread: {}",
                RamenError::ThreadSpawnFailed.ramen_error_code(),
                _spawn_err
            );
            Err(RamenError::ThreadSpawnFailed)
        }
    }
}

/// Sends one already-encoded 118-byte datagram with bounded Tier-1 retry.
fn send_ramen_datagram_with_retry(
    tx_socket: &UdpSocket,
    destination: SocketAddr,
    packet: &[u8; RAMEN_PACKET_SIZE],
    _debug_detail: &mut RamenTxSendDebugDetail,
) -> Result<(), RamenError> {
    let mut last_err: RamenError = RamenError::SocketWriteFailed;
    for attempt in 1..=RAMEN_SOCKET_SEND_MAX_ATTEMPTS {
        #[cfg(debug_assertions)]
        {
            _debug_detail.attempts_made = attempt;
        }
        match tx_socket.send_to(packet, destination) {
            Ok(written) if written == RAMEN_PACKET_SIZE => return Ok(()),
            Ok(_written) => {
                #[cfg(debug_assertions)]
                {
                    _debug_detail.partial_bytes_written = Some(_written);
                    _debug_detail.io_error_kind = None;
                    _debug_detail.raw_os_error = None;
                }
                last_err = RamenError::SocketSendIncomplete;
            }
            Err(_io_err) => {
                #[cfg(debug_assertions)]
                {
                    _debug_detail.io_error_kind = Some(_io_err.kind());
                    _debug_detail.raw_os_error = _io_err.raw_os_error();
                    _debug_detail.partial_bytes_written = None;
                }
                last_err = RamenError::SocketWriteFailed;
            }
        }
        if attempt < RAMEN_SOCKET_SEND_MAX_ATTEMPTS && last_err.is_ramen_error_retryable() {
            thread::sleep(Duration::from_millis(RAMEN_SOCKET_SEND_BACKOFF_MILLIS));
        } else {
            break;
        }
    }
    Err(last_err)
}

// =============================================================================
// PART 7: MAIN RUNTIME STATE, PACKET PIPELINES & RENDERING
// =============================================================================

/// Complete runtime state owned exclusively by the TUI thread (zero Mutexes).
struct RamenTuiRuntime {
    app_config: RamenAppConfig,
    local_ip_family: RamenIpProtocolFamily,
    tui_color_palette: RamenTuiColorPalette,
    tx_socket: UdpSocket,
    rx_receiver: Receiver<RamenRxThreadEvent>,
    peer_active_endpoints: Vec<SocketAddr>,
    peer_sessions: Vec<RamenPeerSessionState>,
    lanes: Vec<RamenVerticalLane>,
    self_lane_index: Option<usize>,
    error_log_path: Option<RamenAbsolutePath>,
    error_log_entries_written: u32,
    input_buffer: String,
    info_bar_message: String,
    command_menu_open: bool,
    origin_instant: Instant,
}

impl RamenTuiRuntime {
    /// Appends one bounded error entry to `<executable_parent>/ramen_error.log`
    /// without touching stderr while the raw terminal screen is active.
    fn record_runtime_error(&mut self, error: RamenError, debug_context: &str) {
        if self.error_log_entries_written >= RAMEN_ERROR_LOG_MAX_ENTRIES_PER_SESSION {
            return;
        }
        if let Some(ref log_path) = self.error_log_path
            && append_ramen_error_log_entry(log_path, error, debug_context).is_ok()
        {
            self.error_log_entries_written = self.error_log_entries_written.saturating_add(1);
        }
    }

    /// Sends one UTF-8 chunk (or empty reset-control packet) to one specific peer.
    fn send_one_packet_to_peer_slot(
        &mut self,
        peer_slot: usize,
        utf8_chunk: &str,
        explicit_control_action: Option<RamenResetAction>,
        _debug_detail: &mut RamenTxSendDebugDetail,
    ) -> Result<(), RamenError> {
        #[cfg(debug_assertions)]
        {
            _debug_detail.stage = "resolve_peer";
        }
        let self_id: RamenCollaboratorId = self.app_config.read_local_self_id()?;
        let peer_record: &RamenPeerConfigRecord = self
            .app_config
            .borrow_remote_peer_roster()
            .borrow_peer_record_at_slot(peer_slot)?;
        let destination: SocketAddr = match self.peer_active_endpoints.get(peer_slot) {
            Some(&addr) => addr,
            None => peer_record
                .borrow_peer_endpoint()
                .read_endpoint_socket_addr()?,
        };
        #[cfg(debug_assertions)]
        {
            _debug_detail.destination = Some(destination);
            _debug_detail.stage = "session_state";
        }
        let send_pad_root: &RamenAbsolutePath = peer_record.borrow_peer_tx_pad_root();

        let (conf_low6, reset_action, conf_rolling): (u8, RamenResetAction, u8) =
            match self.peer_sessions.get(peer_slot) {
                Some(session) => session.read_outbound_confirmation_fields(explicit_control_action),
                None => return Err(RamenError::SessionPeerSlotNotFound),
            };

        #[cfg(debug_assertions)]
        {
            _debug_detail.stage = "clock";
        }
        let ts_mod_4096: u16 = read_current_timestamp_mod_4096_secs()?;

        // Asymmetric sender rule: read 128-byte send_pad line & IMMEDIATELY burn before send.
        #[cfg(debug_assertions)]
        {
            _debug_detail.stage = "consume_tx_pad";
        }
        let mut pad_line: [u8; RAMEN_PAD_LINE_SIZE] = [0u8; RAMEN_PAD_LINE_SIZE];
        let used_pad_index: RamenPadLineIndex =
            consume_next_tx_pad_line_destructive(send_pad_root, &mut pad_line)?;

        let frame_meta = RamenOutboundFrameMeta {
            frame_pad_index: used_pad_index,
            frame_sender_id: self_id,
            frame_timestamp_mod_4096: ts_mod_4096,
            frame_confirmed_index_low6: conf_low6,
            frame_reset_action: reset_action,
            frame_confirmed_rolling_byte: conf_rolling,
        };
        #[cfg(debug_assertions)]
        {
            _debug_detail.stage = "encode_packet";
        }
        let mut wire_packet: [u8; RAMEN_PACKET_SIZE] = [0u8; RAMEN_PACKET_SIZE];
        let zero_padded_payload: [u8; RAMEN_PAYLOAD_LEN] =
            encode_ramen_otp_packet(&frame_meta, utf8_chunk, &pad_line, &mut wire_packet)?;

        #[cfg(debug_assertions)]
        {
            _debug_detail.stage = "record_outbound";
        }
        if let Some(session) = self.peer_sessions.get_mut(peer_slot) {
            session.record_outbound_sent_packet(
                used_pad_index,
                &zero_padded_payload,
                reset_action,
            )?;
        }

        #[cfg(debug_assertions)]
        {
            _debug_detail.stage = "udp_send";
        }
        send_ramen_datagram_with_retry(&self.tx_socket, destination, &wire_packet, _debug_detail)
    }

    /// Broadcasts the current user input bar whole-channel to every configured peer.
    fn broadcast_user_input_line(&mut self) {
        let message_text = self.input_buffer.trim().to_string();
        self.input_buffer.clear();
        if message_text.is_empty() {
            return;
        }

        if let Some(self_idx) = self.self_lane_index
            && let Some(self_lane) = self.lanes.get_mut(self_idx)
        {
            self_lane.enqueue_message_text(&message_text);
        }

        let peer_count: usize = match self
            .app_config
            .borrow_remote_peer_roster()
            .read_ramen_peer_count()
        {
            Ok(n) => n,
            Err(err) => {
                self.record_runtime_error(err, "tx_peer_count");
                self.info_bar_message = format_terse_ramen_error_badge(err);
                return;
            }
        };

        let mut remaining: &str = message_text.as_str();
        for _chunk_num in 0..RAMEN_MAX_CHUNKS_PER_MESSAGE {
            if remaining.is_empty() {
                break;
            }
            let (chunk, tail): (&str, &str) = split_next_utf8_packet_chunk(remaining);
            if chunk.is_empty() {
                break;
            }
            for peer_slot in 0..peer_count {
                let mut tx_debug = RamenTxSendDebugDetail::default();
                if let Err(send_err) =
                    self.send_one_packet_to_peer_slot(peer_slot, chunk, None, &mut tx_debug)
                {
                    #[cfg(debug_assertions)]
                    {
                        let detail =
                            tx_debug.format_tx_debug_log_context("tx_send_to_peer", peer_slot);
                        self.record_runtime_error(send_err, &detail);
                    }
                    #[cfg(not(debug_assertions))]
                    {
                        self.record_runtime_error(send_err, "");
                    }
                    self.info_bar_message = format_terse_ramen_error_badge(send_err);
                }
            }
            remaining = tail;
        }
    }

    /// Drains pending inbound datagrams and socket notices from the RX channel.
    fn drain_inbound_datagrams(&mut self, now_millis: u64) {
        for _step in 0..RAMEN_RX_CHANNEL_CAPACITY {
            match self.rx_receiver.try_recv() {
                Ok(RamenRxThreadEvent::Datagram {
                    datagram_bytes,
                    remote_addr,
                }) => {
                    let mut rx_debug = RamenRxDropDebugDetail::default();
                    if let Err(drop_err) = self.process_one_inbound_datagram(
                        &datagram_bytes,
                        remote_addr,
                        now_millis,
                        &mut rx_debug,
                    ) {
                        #[cfg(debug_assertions)]
                        {
                            let detail = rx_debug.format_rx_debug_log_context(remote_addr);
                            self.record_runtime_error(drop_err, &detail);
                        }
                        #[cfg(not(debug_assertions))]
                        {
                            self.record_runtime_error(drop_err, "");
                        }
                    }
                }
                Ok(RamenRxThreadEvent::WrongLength {
                    #[cfg(debug_assertions)]
                    received_bytes,
                    #[cfg(debug_assertions)]
                    remote_addr,
                }) => {
                    #[cfg(debug_assertions)]
                    {
                        let detail = format!(
                            "rx_wrong_length src={} bytes={} expected={}",
                            remote_addr, received_bytes, RAMEN_PACKET_SIZE
                        );
                        self.record_runtime_error(RamenError::PacketWrongLength, &detail);
                    }
                    #[cfg(not(debug_assertions))]
                    {
                        self.record_runtime_error(RamenError::PacketWrongLength, "");
                    }
                }
                Ok(RamenRxThreadEvent::SocketReadError {
                    #[cfg(debug_assertions)]
                    error_kind,
                    #[cfg(debug_assertions)]
                    raw_os_error,
                }) => {
                    #[cfg(debug_assertions)]
                    {
                        let detail =
                            format!("rx_socket_read kind={:?} os={:?}", error_kind, raw_os_error);
                        self.record_runtime_error(RamenError::SocketReadFailed, &detail);
                    }
                    #[cfg(not(debug_assertions))]
                    {
                        self.record_runtime_error(RamenError::SocketReadFailed, "");
                    }
                }
                Err(TryRecvError::Empty) | Err(TryRecvError::Disconnected) => break,
            }
        }
    }

    /// Processes one 118-byte datagram through fail-fast validation, Poly1305 auth,
    /// authenticated endpoint roaming, asymmetric post-auth pad burn, and escrow delivery.
    fn process_one_inbound_datagram(
        &mut self,
        datagram: &[u8; RAMEN_PACKET_SIZE],
        remote_addr: SocketAddr,
        now_millis: u64,
        _debug_detail: &mut RamenRxDropDebugDetail,
    ) -> Result<(), RamenError> {
        #[cfg(debug_assertions)]
        {
            _debug_detail.stage = "clock";
            if let Some([i0, i1, i2, i3, s0, s1]) = datagram.get(0..6) {
                let packed_u16: u16 = u16::from_be_bytes([*s0, *s1]);
                _debug_detail.pad_index_bytes = Some([*i0, *i1, *i2, *i3]);
                _debug_detail.sender_id_u8 = u8::try_from(packed_u16.wrapping_shr(12)).ok();
                _debug_detail.packet_ts_mod_4096 = Some(packed_u16 & 0x0FFF);
            }
        }
        let local_now_mod_4096: u16 = read_current_timestamp_mod_4096_secs()?;
        #[cfg(debug_assertions)]
        {
            _debug_detail.local_ts_mod_4096 = local_now_mod_4096;
            _debug_detail.stage = "header_parse";
        }
        let header = parse_ramen_packet_header_fail_fast(datagram, local_now_mod_4096)?;
        #[cfg(debug_assertions)]
        {
            _debug_detail.stage = "find_peer_slot";
        }
        let peer_slot: usize = self
            .app_config
            .borrow_remote_peer_roster()
            .find_peer_slot_by_collaborator_id(header.header_sender_id)?;
        #[cfg(debug_assertions)]
        {
            _debug_detail.peer_slot = Some(peer_slot);
            _debug_detail.stage = "lookback_check";
        }

        match self.peer_sessions.get(peer_slot) {
            Some(session) => {
                #[cfg(debug_assertions)]
                {
                    _debug_detail.highest_rx_u32 =
                        Some(session.read_highest_authenticated_rx_u32());
                }
                session.check_inbound_index_within_lookback(header.header_pad_index)?
            }
            None => return Err(RamenError::SessionPeerSlotNotFound),
        }

        #[cfg(debug_assertions)]
        {
            _debug_detail.stage = "read_rx_pad";
        }
        let recv_pad_root: RamenAbsolutePath = self
            .app_config
            .borrow_remote_peer_roster()
            .borrow_peer_record_at_slot(peer_slot)?
            .borrow_peer_rx_pad_root()
            .clone();
        let mut recv_pad_line: [u8; RAMEN_PAD_LINE_SIZE] = [0u8; RAMEN_PAD_LINE_SIZE];
        read_rx_pad_line_nondestructive(
            &recv_pad_root,
            header.header_pad_index,
            &mut recv_pad_line,
        )?;

        #[cfg(debug_assertions)]
        {
            _debug_detail.stage = "poly1305_auth";
        }
        let decoded = authenticate_and_decode_ramen_packet(datagram, header, &recv_pad_line)?;
        #[cfg(debug_assertions)]
        {
            _debug_detail.stage = "burn_and_deliver";
        }

        // Authenticated Endpoint Roaming: strictly AFTER Poly1305 verification succeeds,
        // update the peer's active reply address if the address family matches.
        // Handles IPv6 Privacy Extension temporary source addresses without spoofing risk.
        let family_matches: bool = match self.local_ip_family {
            RamenIpProtocolFamily::Ipv4 => remote_addr.is_ipv4(),
            RamenIpProtocolFamily::Ipv6 => remote_addr.is_ipv6(),
        };
        if family_matches && let Some(active_ep) = self.peer_active_endpoints.get_mut(peer_slot) {
            *active_ep = remote_addr;
        }

        let delivery_batch = {
            let session = match self.peer_sessions.get_mut(peer_slot) {
                Some(s) => s,
                None => return Err(RamenError::SessionPeerSlotNotFound),
            };
            let batch = session.evaluate_authenticated_inbound_packet(decoded, now_millis)?;
            let highest_u32: u32 = session.read_highest_authenticated_rx_u32();
            burn_authenticated_rx_pad_line_and_prune(
                &recv_pad_root,
                header.header_pad_index,
                highest_u32,
                session.borrow_rx_prune_cursor_mut(),
            )?;
            batch
        };

        self.apply_delivery_batch_to_tui(peer_slot, delivery_batch);
        Ok(())
    }

    /// Polls every peer's delay escrow for expired gaps.
    fn poll_all_peer_escrows(&mut self, now_millis: u64) {
        let peer_count: usize = self.peer_sessions.len();
        for peer_slot in 0..peer_count {
            let poll_result = self
                .peer_sessions
                .get_mut(peer_slot)
                .map(|session| session.poll_expired_escrow_packets(now_millis));
            match poll_result {
                Some(Ok(batch)) => {
                    if batch.read_delivery_batch_len() > 0 {
                        self.apply_delivery_batch_to_tui(peer_slot, batch);
                    }
                }
                Some(Err(escrow_err)) => {
                    self.record_runtime_error(escrow_err, "rx_escrow_poll");
                    self.info_bar_message = format_terse_ramen_error_badge(escrow_err);
                }
                None => {}
            }
        }
    }

    /// Routes delivered chat messages and reset markers onto the peer's vertical lane.
    fn apply_delivery_batch_to_tui(&mut self, peer_slot: usize, batch: RamenDeliveryBatch) {
        let peer_name_copy: String = self
            .lanes
            .get(peer_slot)
            .map(|l| l.lane_label.clone())
            .unwrap_or_else(|| String::from("peer"));

        let mut need_send_confirm: bool = false;
        let event_count: usize = batch.read_delivery_batch_len();
        for idx in 0..event_count {
            if let Some(event) = batch.read_delivery_event_at(idx) {
                match event {
                    RamenSessionDeliveryEvent::ChatMessage(pkt) => {
                        match pkt.read_decoded_message_str() {
                            Ok(text) => {
                                if let Some(lane) = self.lanes.get_mut(peer_slot) {
                                    lane.enqueue_message_text(text);
                                }
                            }
                            Err(utf8_err) => {
                                self.record_runtime_error(utf8_err, "rx_decode_str");
                                self.info_bar_message = format_terse_ramen_error_badge(utf8_err);
                            }
                        }
                    }
                    RamenSessionDeliveryEvent::PeerRequestedReset => {
                        if let Some(lane) = self.lanes.get_mut(peer_slot) {
                            lane.enqueue_message_text("──再確認──");
                        }
                        self.info_bar_message = format!(
                            "{} requests reset; discuss; if agree, use Esc-menu [{}].",
                            peer_name_copy,
                            peer_slot.saturating_add(1)
                        );
                    }
                    RamenSessionDeliveryEvent::ResetCompleted => {
                        if let Some(lane) = self.lanes.get_mut(peer_slot) {
                            lane.enqueue_message_text("──RESET OK──");
                        }
                        self.info_bar_message =
                            format!("{} Packet-chain reset confirmed: OK!", peer_name_copy);
                    }
                    RamenSessionDeliveryEvent::ResetCompletedSendConfirm => {
                        if let Some(lane) = self.lanes.get_mut(peer_slot) {
                            lane.enqueue_message_text("──RESET OK──");
                        }
                        self.info_bar_message =
                            format!("{} mutual reset complete (Green).", peer_name_copy);
                        need_send_confirm = true;
                    }
                }
            }
        }

        if need_send_confirm {
            let mut tx_debug = RamenTxSendDebugDetail::default();
            if let Err(err) = self.send_one_packet_to_peer_slot(
                peer_slot,
                "",
                Some(RamenResetAction::ConfirmTrafficLightReset),
                &mut tx_debug,
            ) {
                #[cfg(debug_assertions)]
                {
                    let detail =
                        tx_debug.format_tx_debug_log_context("tx_reset_confirm", peer_slot);
                    self.record_runtime_error(err, &detail);
                }
                #[cfg(not(debug_assertions))]
                {
                    self.record_runtime_error(err, "");
                }
                self.info_bar_message = format_terse_ramen_error_badge(err);
            }
        }
    }

    /// Executes user's `Esc -> [1..N]` selection to initiate or confirm reset.
    fn trigger_peer_reset_from_menu(&mut self, peer_slot: usize) {
        let directive = match self.peer_sessions.get_mut(peer_slot) {
            Some(session) => session.initiate_or_confirm_local_reset(),
            None => return,
        };
        let peer_name: String = self
            .lanes
            .get(peer_slot)
            .map(|l| l.lane_label.clone())
            .unwrap_or_else(|| String::from("peer"));

        let action = match directive {
            RamenResetControlDirective::SendResetRequest => {
                self.info_bar_message = format!("Reset requested for {} (Amber).", peer_name);
                RamenResetAction::RequestTrafficLightReset
            }
            RamenResetControlDirective::SendResetConfirmAndAnnounce => {
                if let Some(lane) = self.lanes.get_mut(peer_slot) {
                    lane.enqueue_message_text("──RESET OK──");
                }
                self.info_bar_message =
                    format!("Packet-Chain Reset confirmed for {} (OK!)", peer_name);
                RamenResetAction::ConfirmTrafficLightReset
            }
        };

        let mut tx_debug = RamenTxSendDebugDetail::default();
        if let Err(err) =
            self.send_one_packet_to_peer_slot(peer_slot, "", Some(action), &mut tx_debug)
        {
            #[cfg(debug_assertions)]
            {
                let detail = tx_debug.format_tx_debug_log_context("tx_reset_menu", peer_slot);
                self.record_runtime_error(err, &detail);
            }
            #[cfg(not(debug_assertions))]
            {
                self.record_runtime_error(err, "");
            }
            self.info_bar_message = format_terse_ramen_error_badge(err);
        }
    }

    /// Renders the complete Ramen TUI frame.
    ///
    /// In debug builds (`#[cfg(debug_assertions)]`), reserves Row 0 for an orange
    /// debug-binary warning banner so an operator never unknowingly runs a debug
    /// build in place of a production-release build. In production-release builds,
    /// that row and banner string are compiled out completely.
    fn render_ramen_frame(&mut self, frame: &mut Frame, now_millis: u64) {
        let full_area: Rect = frame.area();

        #[cfg(debug_assertions)]
        let main_area: Rect = {
            let debug_split = Layout::default()
                .direction(Direction::Vertical)
                .constraints([Constraint::Length(1), Constraint::Min(0)])
                .split(full_area);
            let debug_banner_area: Rect = debug_split.first().copied().unwrap_or(full_area);
            let debug_banner_widget = Paragraph::new(RAMEN_DEBUG_MODE_BANNER_TEXT).style(
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::Rgb(235, 125, 0))
                    .add_modifier(Modifier::BOLD),
            );
            frame.render_widget(debug_banner_widget, debug_banner_area);
            debug_split.get(1).copied().unwrap_or(full_area)
        };

        #[cfg(not(debug_assertions))]
        let main_area: Rect = full_area;

        let vertical_chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Min(4),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
            ])
            .split(main_area);

        let lights_area: Rect = vertical_chunks.first().copied().unwrap_or(main_area);
        let lanes_area: Rect = vertical_chunks.get(1).copied().unwrap_or(main_area);
        let names_area: Rect = vertical_chunks.get(2).copied().unwrap_or(main_area);
        let info_area: Rect = vertical_chunks.get(3).copied().unwrap_or(main_area);
        let input_area: Rect = vertical_chunks.get(4).copied().unwrap_or(main_area);

        let lane_count: usize = self.lanes.len().max(1);
        let lane_width_u16: u16 = lanes_area
            .width
            .checked_div(u16::try_from(lane_count).unwrap_or(1))
            .unwrap_or(lanes_area.width)
            .max(4);

        let settled_lane_rgb: (u8, u8, u8) = match self
            .tui_color_palette
            .read_lane_text_settled_rgb()
            .and_then(|c| c.read_rgb_channels())
        {
            Ok(rgb) => rgb,
            Err(err) => {
                self.record_runtime_error(err, "render_lane_rgb");
                RAMEN_DEFAULT_TUI_TEXT_RGB
            }
        };
        let (info_r, info_g, info_b): (u8, u8, u8) = match self
            .tui_color_palette
            .read_info_bar_fg_rgb()
            .and_then(|c| c.read_rgb_channels())
        {
            Ok(rgb) => rgb,
            Err(err) => {
                self.record_runtime_error(err, "render_info_rgb");
                RAMEN_DEFAULT_TUI_INFO_RGB
            }
        };
        let (info_bg_r, info_bg_g, info_bg_b): (u8, u8, u8) = match self
            .tui_color_palette
            .read_info_bar_bg_rgb()
            .and_then(|c| c.read_rgb_channels())
        {
            Ok(rgb) => rgb,
            Err(err) => {
                self.record_runtime_error(err, "render_info_bg_rgb");
                RAMEN_DEFAULT_TUI_INFO_BG_RGB
            }
        };
        let (input_r, input_g, input_b): (u8, u8, u8) = match self
            .tui_color_palette
            .read_input_bar_fg_rgb()
            .and_then(|c| c.read_rgb_channels())
        {
            Ok(rgb) => rgb,
            Err(err) => {
                self.record_runtime_error(err, "render_input_rgb");
                RAMEN_DEFAULT_TUI_INPUT_RGB
            }
        };

        let buf = frame.buffer_mut();

        for lane_idx in 0..self.lanes.len() {
            let x_offset: u16 = u16::try_from(lane_idx)
                .unwrap_or(0)
                .saturating_mul(lane_width_u16);
            let lane_x: u16 = lanes_area.x.saturating_add(x_offset);
            if lane_x >= lanes_area.x.saturating_add(lanes_area.width) {
                break;
            }
            let remaining_w: u16 = lanes_area
                .x
                .saturating_add(lanes_area.width)
                .saturating_sub(lane_x);
            let this_w: u16 = lane_width_u16.min(remaining_w);
            let inner_w: usize = usize::from(this_w.saturating_sub(1));
            let vcols: usize = inner_w
                .checked_div(RAMEN_VERTICAL_CHAR_CELL_WIDTH)
                .unwrap_or(1)
                .max(1);
            let vrows: usize = usize::from(lanes_area.height).max(1);

            let peer_slot_opt: Option<usize> = self
                .lanes
                .get(lane_idx)
                .and_then(|lane| lane.peer_slot_index);

            let (light_text, light_style): (&'static str, Style) = match peer_slot_opt {
                Some(peer_slot) => {
                    let st = self
                        .peer_sessions
                        .get(peer_slot)
                        .map(|s| s.read_peer_traffic_light_state())
                        .unwrap_or(RamenTrafficLightState::Untested);
                    match st {
                        RamenTrafficLightState::Untested => {
                            ("·", Style::default().fg(Color::DarkGray))
                        }
                        RamenTrafficLightState::Healthy => (
                            "■",
                            Style::default()
                                .fg(Color::Green)
                                .add_modifier(Modifier::BOLD),
                        ),
                        RamenTrafficLightState::Broken => (
                            "✕",
                            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                        ),
                        RamenTrafficLightState::ResetRequestedBySelf
                        | RamenTrafficLightState::ResetRequestedByPeer => (
                            "▲",
                            Style::default()
                                .fg(Color::Yellow)
                                .add_modifier(Modifier::BOLD),
                        ),
                    }
                }
                None => ("[天丼]", Style::default().fg(Color::Rgb(80, 170, 90))),
            };
            buf.set_stringn(
                lane_x,
                lights_area.y,
                light_text,
                usize::from(this_w),
                light_style,
            );

            if let Some(lane) = self.lanes.get_mut(lane_idx) {
                lane.ensure_lane_grid_dimensions(vcols, vrows);

                for col_from_right in 0..lane.grid_col_count {
                    let right_edge: u16 = lane_x.saturating_add(this_w.saturating_sub(1));
                    let col_shift: u16 = u16::try_from(
                        col_from_right
                            .saturating_add(1)
                            .saturating_mul(RAMEN_VERTICAL_CHAR_CELL_WIDTH),
                    )
                    .unwrap_or(2);
                    let cell_x: u16 = right_edge.saturating_sub(col_shift);
                    if cell_x < lane_x {
                        continue;
                    }

                    if let Some(col_vec) = lane.grid_columns.get(col_from_right) {
                        for (row_idx, cell_opt) in col_vec.iter().enumerate() {
                            if let Some(cell) = cell_opt {
                                let cell_y: u16 = lanes_area
                                    .y
                                    .saturating_add(u16::try_from(row_idx).unwrap_or(0));
                                if cell_y >= lanes_area.y.saturating_add(lanes_area.height) {
                                    break;
                                }
                                let style = RamenVerticalLane::compute_cell_style(
                                    cell,
                                    now_millis,
                                    settled_lane_rgb,
                                );
                                let mut ch_buf: [u8; 4] = [0u8; 4];
                                let ch_str: &str = cell.cell_char.encode_utf8(&mut ch_buf);
                                if is_double_width_cjk_char(cell.cell_char) {
                                    buf.set_stringn(cell_x, cell_y, ch_str, 2, style);
                                } else {
                                    let mut padded = String::with_capacity(2);
                                    padded.push(cell.cell_char);
                                    padded.push(' ');
                                    buf.set_stringn(cell_x, cell_y, &padded, 2, style);
                                }
                            }
                        }
                    }
                }

                if lane_idx.saturating_add(1) < lane_count {
                    let divider_x: u16 = lane_x.saturating_add(this_w.saturating_sub(1));
                    let div_style = Style::default().fg(Color::Rgb(30, 50, 30));
                    for r in 0..lanes_area.height {
                        buf.set_stringn(
                            divider_x,
                            lanes_area.y.saturating_add(r),
                            "│",
                            1,
                            div_style,
                        );
                    }
                }

                let name_style = Style::default()
                    .fg(Color::Rgb(130, 210, 130))
                    .add_modifier(Modifier::BOLD);
                buf.set_stringn(
                    lane_x,
                    names_area.y,
                    &lane.lane_label,
                    usize::from(this_w.saturating_sub(1)),
                    name_style,
                );
            }
        }

        let info_line = format!("(Esc->Menu) {}", self.info_bar_message);
        let info_widget = Paragraph::new(info_line).style(
            Style::default()
                .fg(Color::Rgb(info_r, info_g, info_b))
                .bg(Color::Rgb(info_bg_r, info_bg_g, info_bg_b)),
        );
        frame.render_widget(info_widget, info_area);

        let input_line = format!("麺> {}_", self.input_buffer);
        let input_widget = Paragraph::new(input_line)
            .style(Style::default().fg(Color::Rgb(input_r, input_g, input_b)));
        frame.render_widget(input_widget, input_area);

        if self.command_menu_open {
            self.render_noodle_shop_command_menu(frame, main_area);
        } else {
            let cursor_x: u16 = compute_ramen_input_cursor_x(input_area, &self.input_buffer);
            frame.set_cursor_position((cursor_x, input_area.y));
        }
    }

    /// Renders the centered `Esc` noodle-shop command menu overlay.
    fn render_noodle_shop_command_menu(&self, frame: &mut Frame, full_area: Rect) {
        let menu_w: u16 = full_area.width.min(54);
        let peer_count_u16: u16 = u16::try_from(self.peer_sessions.len()).unwrap_or(1);
        let menu_h: u16 = full_area.height.min(peer_count_u16.saturating_add(10));
        let menu_x: u16 = full_area.x.saturating_add(
            full_area
                .width
                .saturating_sub(menu_w)
                .checked_div(2)
                .unwrap_or(0),
        );
        let menu_y: u16 = full_area.y.saturating_add(
            full_area
                .height
                .saturating_sub(menu_h)
                .checked_div(2)
                .unwrap_or(0),
        );
        let popup_rect = Rect::new(menu_x, menu_y, menu_w, menu_h);

        let mut lines: Vec<Line> = vec![
            Line::from(Span::styled(
                "  海老天そば — \"Two, two, four... and noodles!\"",
                Style::default().fg(Color::Yellow),
            )),
            Line::from(""),
            Line::from("  [Enter] / [Esc]  Return to Ramen Tunnel"),
            Line::from("  [R]              Redraw / Resize terminal"),
            Line::from("  [Q]              Quit cleanly"),
            Line::from(""),
            Line::from("  Traffic-Light Reset (press peer #):"),
        ];

        for (slot_idx, session) in self.peer_sessions.iter().enumerate() {
            let num_1based: usize = slot_idx.saturating_add(1);
            let name: &str = self
                .lanes
                .get(slot_idx)
                .map(|l| l.lane_label.as_str())
                .unwrap_or("peer");
            let status_label: &str = match session.read_peer_traffic_light_state() {
                RamenTrafficLightState::Untested => "· Untested",
                RamenTrafficLightState::Healthy => "■ Green (OK)",
                RamenTrafficLightState::Broken => "✕ Red (Request Reset)",
                RamenTrafficLightState::ResetRequestedBySelf => "▲ Amber (Waiting on peer)",
                RamenTrafficLightState::ResetRequestedByPeer => "▲ Amber (PRESS TO CONFIRM)",
            };
            lines.push(Line::from(format!(
                "    [{}] {:<12} {}",
                num_1based, name, status_label
            )));
        }

        let block = Block::default()
            .title(" お品書き / RAMEN MENU ")
            .borders(Borders::ALL)
            .border_style(Style::default().fg(Color::Green));
        let menu_paragraph = Paragraph::new(lines).block(block).style(
            Style::default()
                .fg(Color::Rgb(190, 255, 190))
                .bg(Color::Black),
        );

        frame.render_widget(Clear, popup_rect);
        frame.render_widget(menu_paragraph, popup_rect);
    }
}

// =============================================================================
// PART 7B: DEBUG-ONLY POSIX LOG VIEWER (`tail -f ramen_error.log`)
// =============================================================================

/// Ordered list of common Linux and BSD graphical terminal emulators and the
/// exact argv prefix each uses to execute a command directly without a shell.
#[cfg(all(debug_assertions, unix, not(target_os = "macos")))]
const RAMEN_DEBUG_POSIX_TERMINAL_CANDIDATES: &[(&str, &[&str])] = &[
    ("ptyxis", &["--"]),
    ("kgx", &["--"]),
    ("gnome-terminal", &["--"]),
    ("konsole", &["-e"]),
    ("xfce4-terminal", &["-x"]),
    ("alacritty", &["-e"]),
    ("kitty", &["--"]),
    ("foot", &["--"]),
    ("ghostty", &["-e"]),
    ("x-terminal-emulator", &["-e"]),
    ("xterm", &["-e"]),
];

/// Ensures the debug `ramen_error.log` file exists as a regular, non-symlink file
/// before launching `tail -f`, without truncating existing log entries.
#[cfg(all(debug_assertions, unix, not(target_os = "macos")))]
fn ensure_debug_error_log_file_exists_non_symlink(
    log_path: &RamenAbsolutePath,
) -> Result<(), RamenError> {
    let path_str: &str = log_path.read_absolute_path_str()?;
    match std::fs::symlink_metadata(path_str) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                eprintln!(
                    "RMN-{}: ensure_debug_error_log_file_exists_non_symlink rejected symlink or non-file",
                    RamenError::ErrorLogWriteFailed.ramen_error_code()
                );
                return Err(RamenError::ErrorLogWriteFailed);
            }
            Ok(())
        }
        Err(io_err) if io_err.kind() == io::ErrorKind::NotFound => {
            if let Err(_open_err) = OpenOptions::new().create(true).append(true).open(path_str) {
                eprintln!(
                    "RMN-{}: failed to create debug error log file: {:?}",
                    RamenError::ErrorLogWriteFailed.ramen_error_code(),
                    _open_err.kind()
                );
                return Err(RamenError::ErrorLogWriteFailed);
            }
            Ok(())
        }
        Err(_meta_err) => {
            eprintln!(
                "RMN-{}: failed to inspect debug error log metadata: {:?}",
                RamenError::ErrorLogWriteFailed.ramen_error_code(),
                _meta_err.kind()
            );
            Err(RamenError::ErrorLogWriteFailed)
        }
    }
}

/// Launches a separate POSIX graphical terminal window running
/// `tail -f <ramen_error.log>` for live debug inspection.
///
/// ## Project Context
/// Compiled only in debug builds on non-macOS POSIX systems. Silently returns
/// `Ok(None)` when no graphical session (`WAYLAND_DISPLAY` or `DISPLAY`) or
/// supported terminal emulator is present so headless and Secure Shell debug runs
/// proceed normally. Standard input, output, and error of the spawned terminal
/// are redirected to null so toolkit messages cannot corrupt Ramen's raw screen.
#[cfg(all(debug_assertions, unix, not(target_os = "macos")))]
fn spawn_debug_posix_error_log_viewer(
    log_path: &RamenAbsolutePath,
) -> Result<Option<Child>, RamenError> {
    let has_graphical_session: bool = std::env::var_os("WAYLAND_DISPLAY")
        .is_some_and(|val| !val.is_empty())
        || std::env::var_os("DISPLAY").is_some_and(|val| !val.is_empty());
    if !has_graphical_session {
        return Ok(None);
    }

    ensure_debug_error_log_file_exists_non_symlink(log_path)?;
    let log_path_str: &str = log_path.read_absolute_path_str()?;

    for &(terminal_bin, exec_prefix) in RAMEN_DEBUG_POSIX_TERMINAL_CANDIDATES.iter() {
        let mut command = Command::new(terminal_bin);
        command
            .args(exec_prefix)
            .args(["tail", "-f", log_path_str])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());

        match command.spawn() {
            Ok(child) => return Ok(Some(child)),
            Err(spawn_err) if spawn_err.kind() == io::ErrorKind::NotFound => continue,
            Err(_spawn_err) => continue,
        }
    }

    Ok(None)
}

// =============================================================================
// PART 8: TOP-LEVEL ENTRY POINT CALLED BY `main.rs`
// =============================================================================

/// Entry point for the Ramen OTP-UDP Tunnel application.
pub fn run_ramen_tunnel_application() -> Result<(), RamenError> {
    let cli_options = parse_ramen_cli_arguments()?;
    if cli_options.show_help_menu {
        return print_ramen_help_menu();
    }

    if cli_options.run_setup_wizard {
        return run_ramen_interactive_setup_wizard();
    }

    let active_profile_dir: RamenAbsolutePath =
        resolve_active_local_user_profile_directory(cli_options.explicit_user_profile_path)?;

    // Load and validate ramen.toml before wiping share/ so a broken config file
    // does not destroy unshared pads prematurely; share/ is still wiped strictly
    // before binding any UDP socket or starting any network activity.
    let config_path: RamenAbsolutePath = build_profile_config_toml_path(&active_profile_dir)?;
    let app_config: RamenAppConfig = load_ramen_app_config_from_toml(&config_path)?;

    clean_profile_share_directory_or_prompt_on_error(&active_profile_dir)?;

    let error_log_path: Option<RamenAbsolutePath> = match build_default_error_log_path() {
        Ok(path) => Some(path),
        Err(_log_path_err) => {
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: build_default_error_log_path failed; continuing without file error log",
                _log_path_err.ramen_error_code()
            );
            None
        }
    };
    let local_ip_family: RamenIpProtocolFamily = app_config.read_local_ip_protocol_family()?;
    let tui_color_palette: RamenTuiColorPalette = app_config.read_tui_color_palette()?;
    let self_addr: SocketAddr = app_config
        .borrow_local_self_endpoint()
        .read_endpoint_socket_addr()?;

    let tx_socket: UdpSocket = match UdpSocket::bind(self_addr) {
        Ok(sock) => sock,
        Err(_bind_err) => {
            if let Some(ref log_path) = error_log_path {
                #[cfg(debug_assertions)]
                let bind_log_ctx = format!(
                    "startup_udp_bind addr={} kind={:?} os={:?}",
                    self_addr,
                    _bind_err.kind(),
                    _bind_err.raw_os_error()
                );
                #[cfg(not(debug_assertions))]
                let bind_log_ctx = "";
                match append_ramen_error_log_entry(
                    log_path,
                    RamenError::SocketBindFailed,
                    &bind_log_ctx,
                ) {
                    Ok(()) => {}
                    Err(_log_err) => {
                        #[cfg(debug_assertions)]
                        eprintln!(
                            "RMN-{}: startup_udp_bind: failed to append error log",
                            _log_err.ramen_error_code()
                        );
                    }
                }
            }
            #[cfg(debug_assertions)]
            eprintln!(
                "RMN-{}: UdpSocket::bind({}) failed: {:?} \
                 (hint: self_ip6 should be :: or a local IPv6; self_ip4 should be 0.0.0.0 or a local IPv4)",
                RamenError::SocketBindFailed.ramen_error_code(),
                self_addr,
                _bind_err.kind()
            );
            return Err(RamenError::SocketBindFailed);
        }
    };

    let rx_socket: UdpSocket = match tx_socket.try_clone() {
        Ok(sock) => sock,
        Err(_) => return Err(RamenError::SocketCloneFailed),
    };
    if rx_socket
        .set_read_timeout(Some(Duration::from_millis(RAMEN_RX_SOCKET_TIMEOUT_MILLIS)))
        .is_err()
    {
        return Err(RamenError::SocketSetTimeoutFailed);
    }

    let roster = app_config.borrow_remote_peer_roster();
    let peer_count: usize = roster.read_ramen_peer_count()?;
    let mut peer_active_endpoints: Vec<SocketAddr> = Vec::with_capacity(peer_count);
    let mut peer_sessions: Vec<RamenPeerSessionState> = Vec::with_capacity(peer_count);
    let mut lanes: Vec<RamenVerticalLane> = Vec::with_capacity(peer_count.saturating_add(1));
    let mut missing_rx_pad_detected: bool = false;

    for slot_idx in 0..peer_count {
        let peer_rec = roster.borrow_peer_record_at_slot(slot_idx)?;
        peer_active_endpoints.push(
            peer_rec
                .borrow_peer_endpoint()
                .read_endpoint_socket_addr()?,
        );
        let initial_rx_cursor: u32 =
            match find_first_available_ramen_pad_index(peer_rec.borrow_peer_rx_pad_root())? {
                Some(idx) => idx.read_pad_index_u32()?,
                None => {
                    missing_rx_pad_detected = true;
                    0
                }
            };
        peer_sessions.push(RamenPeerSessionState::create_initial_peer_session_state(
            initial_rx_cursor,
        ));
        let peer_label = String::from(
            peer_rec
                .borrow_peer_display_name()
                .read_display_name_str()?,
        );
        lanes.push(RamenVerticalLane::create_vertical_lane(
            peer_label,
            Some(slot_idx),
        ));
    }

    let self_lane_index: Option<usize> = if peer_count < RAMEN_MAX_PEERS {
        let self_label = String::from(
            app_config
                .borrow_local_self_display_name()
                .read_display_name_str()?,
        );
        let idx = lanes.len();
        lanes.push(RamenVerticalLane::create_vertical_lane(self_label, None));
        Some(idx)
    } else {
        None
    };

    let shutdown_flag = Arc::new(AtomicBool::new(false));
    let (rx_sender, rx_receiver) =
        mpsc::sync_channel::<RamenRxThreadEvent>(RAMEN_RX_CHANNEL_CAPACITY);
    let rx_thread_handle =
        spawn_ramen_udp_receive_thread(rx_socket, rx_sender, Arc::clone(&shutdown_flag))?;

    #[cfg(all(debug_assertions, unix, not(target_os = "macos")))]
    let debug_log_viewer_child: Option<Child> = match error_log_path.as_ref() {
        Some(log_path) => match spawn_debug_posix_error_log_viewer(log_path) {
            Ok(child_opt) => child_opt,
            Err(_viewer_err) => {
                eprintln!(
                    "RMN-{}: debug POSIX log viewer skipped",
                    _viewer_err.ramen_error_code()
                );
                None
            }
        },
        None => None,
    };

    let mut terminal_guard = RamenRawTerminalGuard::enter_raw_terminal_screen()?;

    if !cli_options.skip_boot_screen {
        run_ramen_boot_screen(&mut terminal_guard)?;
    }

    let initial_info_message = if missing_rx_pad_detected {
        format!(
            "{} (receive pad empty)",
            format_terse_ramen_error_badge(RamenError::PadLineNotFound)
        )
    } else {
        String::from("Ready.")
    };

    let mut runtime = RamenTuiRuntime {
        app_config,
        local_ip_family,
        tui_color_palette,
        tx_socket,
        rx_receiver,
        peer_active_endpoints,
        peer_sessions,
        lanes,
        self_lane_index,
        error_log_path,
        error_log_entries_written: 0,
        input_buffer: String::new(),
        info_bar_message: initial_info_message,
        command_menu_open: false,
        origin_instant: Instant::now(),
    };

    if missing_rx_pad_detected {
        runtime.record_runtime_error(RamenError::PadLineNotFound, "startup_rx_pad_empty");
    }

    let mut should_exit: bool = false;
    while !should_exit {
        let now_millis: u64 = read_monotonic_millis_since(runtime.origin_instant);

        runtime.drain_inbound_datagrams(now_millis);
        runtime.poll_all_peer_escrows(now_millis);
        for lane in runtime.lanes.iter_mut() {
            lane.tick_character_reveal(now_millis);
        }

        if terminal_guard
            .terminal
            .draw(|frame| runtime.render_ramen_frame(frame, now_millis))
            .is_err()
        {
            runtime.record_runtime_error(RamenError::TuiRenderFrameFailed, "tui_draw");
            runtime.info_bar_message =
                format_terse_ramen_error_badge(RamenError::TuiRenderFrameFailed);
        }

        let first_event_ready: bool =
            match event::poll(Duration::from_millis(RAMEN_EVENT_POLL_MILLIS)) {
                Ok(ready) => ready,
                Err(_) => {
                    runtime.record_runtime_error(RamenError::TuiEventPollFailed, "event_poll");
                    runtime.info_bar_message =
                        format_terse_ramen_error_badge(RamenError::TuiEventPollFailed);
                    false
                }
            };

        if first_event_ready {
            for event_step in 0..RAMEN_MAX_EVENTS_PER_TICK {
                if event_step > 0 {
                    match event::poll(Duration::ZERO) {
                        Ok(true) => {}
                        Ok(false) => break,
                        Err(_) => {
                            runtime.record_runtime_error(
                                RamenError::TuiEventPollFailed,
                                "event_poll_drain",
                            );
                            runtime.info_bar_message =
                                format_terse_ramen_error_badge(RamenError::TuiEventPollFailed);
                            break;
                        }
                    }
                }
                match event::read() {
                    Ok(Event::Key(key_ev))
                        if matches!(key_ev.kind, KeyEventKind::Press | KeyEventKind::Repeat) =>
                    {
                        if runtime.command_menu_open {
                            match key_ev.code {
                                KeyCode::Esc | KeyCode::Enter => {
                                    runtime.command_menu_open = false;
                                }
                                KeyCode::Char('r' | 'R' | 'ｒ' | 'Ｒ') => {
                                    runtime.command_menu_open = false;
                                    if terminal_guard.terminal.clear().is_err() {
                                        runtime.record_runtime_error(
                                            RamenError::TuiRenderFrameFailed,
                                            "menu_redraw_clear",
                                        );
                                        runtime.info_bar_message = format_terse_ramen_error_badge(
                                            RamenError::TuiRenderFrameFailed,
                                        );
                                    } else {
                                        runtime.info_bar_message =
                                            String::from("Terminal redrawn.");
                                    }
                                }
                                KeyCode::Char('q' | 'Q' | 'ｑ' | 'Ｑ') => {
                                    should_exit = true;
                                }
                                KeyCode::Char(digit_ch) => {
                                    if let Some(slot_idx) =
                                        map_ramen_esc_menu_peer_digit_to_slot(digit_ch)
                                        && slot_idx < runtime.peer_sessions.len()
                                    {
                                        runtime.trigger_peer_reset_from_menu(slot_idx);
                                        runtime.command_menu_open = false;
                                    }
                                }
                                _ => {}
                            }
                        } else {
                            match key_ev.code {
                                KeyCode::Esc => {
                                    runtime.command_menu_open = true;
                                }
                                KeyCode::Enter => {
                                    runtime.broadcast_user_input_line();
                                }
                                KeyCode::Backspace => {
                                    let _ = runtime.input_buffer.pop();
                                }
                                KeyCode::Char(ch)
                                    if is_ramen_input_bar_key_char_allowed(
                                        ch,
                                        key_ev.modifiers,
                                    ) && runtime.input_buffer.chars().count()
                                        < RAMEN_INPUT_MAX_CHARS =>
                                {
                                    runtime.input_buffer.push(ch);
                                }
                                _ => {}
                            }
                        }
                    }
                    Ok(Event::Resize(_, _)) => {
                        if terminal_guard.terminal.clear().is_err() {
                            runtime.record_runtime_error(
                                RamenError::TuiRenderFrameFailed,
                                "event_resize_clear",
                            );
                            runtime.info_bar_message =
                                format_terse_ramen_error_badge(RamenError::TuiRenderFrameFailed);
                        }
                    }
                    Ok(_) => {}
                    Err(_) => {
                        runtime.record_runtime_error(RamenError::TuiEventPollFailed, "event_read");
                        runtime.info_bar_message =
                            format_terse_ramen_error_badge(RamenError::TuiEventPollFailed);
                        break;
                    }
                }
                if should_exit {
                    break;
                }
            }
        }
    }

    shutdown_flag.store(true, Ordering::Relaxed);
    drop(terminal_guard);
    if rx_thread_handle.join().is_err() {
        #[cfg(debug_assertions)]
        eprintln!("RMN: RX thread join returned Err on shutdown");
    }
    #[cfg(all(debug_assertions, unix, not(target_os = "macos")))]
    if let Some(mut viewer_child) = debug_log_viewer_child
        && let Err(_wait_err) = viewer_child.try_wait()
    {
        eprintln!("RMN: debug log viewer try_wait failed: {}", _wait_err);
    }
    Ok(())
}

// =============================================================================
// PART 9: TUI UNIT TESTS (TEST MODE ONLY)
// =============================================================================

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
mod ramen_tui_tests {
    use super::*;

    #[test]
    fn rmn_vertical_lane_wraps_and_marks_previous_cells_old() {
        let mut lane = RamenVerticalLane::create_vertical_lane(String::from("bob"), Some(0));
        lane.ensure_lane_grid_dimensions(2, 2);

        lane.enqueue_message_text("あいうえ");
        lane.tick_character_reveal(250);
        lane.tick_character_reveal(500);
        lane.tick_character_reveal(750);
        lane.tick_character_reveal(1000);

        assert!(lane.grid_columns[0][0].unwrap().is_wrapped_old);
        assert_eq!(lane.grid_columns[0][0].unwrap().cell_char, 'あ');
        assert_eq!(lane.grid_columns[1][1].unwrap().cell_char, 'え');
    }

    #[test]
    fn rmn_double_width_cjk_detection_distinguishes_kana_kanji_from_ascii() {
        assert!(is_double_width_cjk_char('お'));
        assert!(is_double_width_cjk_char('ラ'));
        assert!(is_double_width_cjk_char('麺'));
        assert!(!is_double_width_cjk_char('A'));
        assert!(!is_double_width_cjk_char('5'));
    }

    #[test]
    fn rmn_vertical_lane_resize_preserves_existing_cells_and_clamps_cursor() {
        let mut lane = RamenVerticalLane::create_vertical_lane(String::from("麺客"), Some(0));
        lane.ensure_lane_grid_dimensions(2, 2);

        lane.enqueue_message_text("あいう");
        lane.tick_character_reveal(250);
        lane.tick_character_reveal(500);
        lane.tick_character_reveal(750);

        // Expand viewport: all placed cells and cursor remain intact.
        lane.ensure_lane_grid_dimensions(4, 5);
        assert_eq!(lane.grid_col_count, 4);
        assert_eq!(lane.grid_row_count, 5);
        assert_eq!(lane.grid_columns[0][0].unwrap().cell_char, 'あ');
        assert_eq!(lane.grid_columns[0][1].unwrap().cell_char, 'い');
        assert_eq!(lane.grid_columns[1][0].unwrap().cell_char, 'う');
        assert_eq!(lane.cursor_col_from_right, 1);
        assert_eq!(lane.cursor_row, 1);

        // Shrink viewport: surviving cell stays intact and cursor clamps safely.
        lane.ensure_lane_grid_dimensions(1, 1);
        assert_eq!(lane.grid_columns[0][0].unwrap().cell_char, 'あ');
        assert_eq!(lane.cursor_col_from_right, 0);
        assert_eq!(lane.cursor_row, 0);
    }

    #[test]
    fn rmn_setup_clear_blank_lines_has_exact_24_newlines() {
        assert_eq!(RAMEN_SETUP_CLEAR_BLANK_LINES.len(), 24);
        assert!(RAMEN_SETUP_CLEAR_BLANK_LINES.bytes().all(|b| b == b'\n'));
    }

    #[test]
    fn rmn_terse_error_badge_formats_code_without_leaking_details() {
        assert_eq!(
            format_terse_ramen_error_badge(RamenError::PacketPoly1305AuthFailed),
            "RMN-34"
        );
        assert_eq!(
            format_terse_ramen_error_badge(RamenError::ConfigColorRgbInvalid),
            "RMN-128"
        );
    }

    #[test]
    fn rmn_compute_cell_style_scales_from_configured_settled_rgb() {
        let settled_rgb = (80u8, 215u8, 95u8);
        let settled_cell = RamenLaneCell {
            cell_char: '麺',
            placed_at_millis: 0,
            is_wrapped_old: false,
            is_newest_head: false,
        };
        assert_eq!(
            RamenVerticalLane::compute_cell_style(&settled_cell, 5_000, settled_rgb).fg,
            Some(Color::Rgb(80, 215, 95))
        );

        let wrapped_cell = RamenLaneCell {
            is_wrapped_old: true,
            ..settled_cell
        };
        assert_eq!(
            RamenVerticalLane::compute_cell_style(&wrapped_cell, 5_000, settled_rgb).fg,
            Some(Color::Rgb(40, 107, 47))
        );

        let head_cell = RamenLaneCell {
            is_newest_head: true,
            ..settled_cell
        };
        assert_eq!(
            RamenVerticalLane::compute_cell_style(&head_cell, 5_000, settled_rgb).fg,
            Some(Color::Rgb(255, 255, 185))
        );
    }

    #[test]
    fn rmn_setup_number_and_byte_size_formatters_render_accurately() {
        assert_eq!(format_ramen_u64_with_commas(0), "0");
        assert_eq!(format_ramen_u64_with_commas(256), "256");
        assert_eq!(format_ramen_u64_with_commas(65_536), "65,536");
        assert_eq!(format_ramen_u64_with_commas(1_048_576), "1,048,576");

        assert_eq!(format_ramen_byte_size_estimate(128), "128 B");
        assert_eq!(format_ramen_byte_size_estimate(4_096), "4.0 KiB");
        assert_eq!(format_ramen_byte_size_estimate(65_536 * 128), "8.0 MiB");
        assert_eq!(format_ramen_byte_size_estimate(65_536 * 4_096), "256.0 MiB");
        assert_eq!(format_ramen_byte_size_estimate(262_144 * 4_096), "1.0 GiB");
    }

    #[test]
    fn rmn_parse_setup_u64_non_negative_accepts_digits_and_rejects_invalid_with_code_173() {
        assert_eq!(parse_setup_u64_non_negative("0").unwrap(), 0);
        assert_eq!(parse_setup_u64_non_negative(" 64 ").unwrap(), 64);

        for bad in ["", "   ", "-1", "+1", "12a", "1.5"] {
            let err = parse_setup_u64_non_negative(bad).unwrap_err();
            assert_eq!(err, RamenError::PadSizeSpecInvalid);
            assert_eq!(err.ramen_error_code(), 173);
        }

        let ovf_err = parse_setup_u64_non_negative("99999999999999999999999999").unwrap_err();
        assert_eq!(ovf_err, RamenError::PadSizeExceedsSetupLimit);
        assert_eq!(ovf_err.ramen_error_code(), 174);
    }

    #[test]
    fn rmn_network_debug_detail_structs_are_zero_sized_in_release_and_verbose_in_debug() {
        #[cfg(not(debug_assertions))]
        {
            assert_eq!(std::mem::size_of::<RamenTxSendDebugDetail>(), 0);
            assert_eq!(std::mem::size_of::<RamenRxDropDebugDetail>(), 0);
        }

        #[cfg(debug_assertions)]
        {
            let dst: SocketAddr = "[2001:db8::2]:41002".parse().unwrap();
            let tx_detail = RamenTxSendDebugDetail {
                stage: "udp_send",
                destination: Some(dst),
                io_error_kind: Some(io::ErrorKind::PermissionDenied),
                raw_os_error: Some(13),
                partial_bytes_written: None,
                attempts_made: 3,
            };
            let tx_line = tx_detail.format_tx_debug_log_context("tx_send_to_peer", 0);
            assert!(tx_line.contains("stage=udp_send"));
            assert!(tx_line.contains("dst=[2001:db8::2]:41002"));
            assert!(tx_line.contains("kind=PermissionDenied"));
            assert!(tx_line.contains("os=13"));

            let rx_detail = RamenRxDropDebugDetail {
                stage: "header_parse",
                local_ts_mod_4096: 1255,
                packet_ts_mod_4096: Some(1200),
                sender_id_u8: Some(2),
                peer_slot: Some(0),
                pad_index_bytes: Some([0, 0, 1, 7]),
                highest_rx_u32: None,
            };
            let rx_line = rx_detail.format_rx_debug_log_context(dst);
            assert!(rx_line.contains("stage=header_parse"));
            assert!(rx_line.contains("sender=2"));
            assert!(rx_line.contains("idx=0/0/1/7"));
            assert!(rx_line.contains("pkt_ts=1200 local_ts=1255"));
        }
    }

    #[test]
    fn rmn_esc_menu_peer_digit_maps_ascii_and_fullwidth_digits_to_slots() {
        let ascii_digits = ['1', '2', '3', '4', '5', '6', '7', '8'];
        let fullwidth_digits = ['１', '２', '３', '４', '５', '６', '７', '８'];

        for (expected_slot, (&ascii_ch, &fw_ch)) in
            ascii_digits.iter().zip(fullwidth_digits.iter()).enumerate()
        {
            assert_eq!(
                map_ramen_esc_menu_peer_digit_to_slot(ascii_ch),
                Some(expected_slot)
            );
            assert_eq!(
                map_ramen_esc_menu_peer_digit_to_slot(fw_ch),
                Some(expected_slot)
            );
        }

        for non_peer_ch in ['0', '０', '9', '９', 'q', 'ｑ', 'r', 'ｒ', '麺'] {
            assert_eq!(map_ramen_esc_menu_peer_digit_to_slot(non_peer_ch), None);
        }
    }

    #[test]
    fn rmn_input_cursor_x_tracks_ascii_and_cjk_widths_and_clamps_to_bounds() {
        let normal_bar = Rect::new(0, 23, 80, 1);
        assert_eq!(compute_ramen_input_cursor_x(normal_bar, ""), 4);
        assert_eq!(compute_ramen_input_cursor_x(normal_bar, "abc"), 7);
        assert_eq!(compute_ramen_input_cursor_x(normal_bar, "あa麺"), 9);

        let offset_bar = Rect::new(5, 23, 20, 1);
        assert_eq!(compute_ramen_input_cursor_x(offset_bar, ""), 9);
        assert_eq!(
            compute_ramen_input_cursor_x(offset_bar, &"麺".repeat(30)),
            24
        );

        let zero_width_bar = Rect::new(5, 23, 0, 1);
        assert_eq!(compute_ramen_input_cursor_x(zero_width_bar, "あ"), 5);
    }

    #[cfg(debug_assertions)]
    #[test]
    fn rmn_debug_mode_banner_text_is_present_in_debug_builds() {
        assert!(RAMEN_DEBUG_MODE_BANNER_TEXT.contains("DEBUG"));
    }

    #[test]
    fn rmn_input_bar_key_filter_blocks_modifiers_and_control_characters() {
        assert!(is_ramen_input_bar_key_char_allowed('a', KeyModifiers::NONE));
        assert!(is_ramen_input_bar_key_char_allowed(
            'A',
            KeyModifiers::SHIFT
        ));
        assert!(is_ramen_input_bar_key_char_allowed(
            '麺',
            KeyModifiers::NONE
        ));
        assert!(is_ramen_input_bar_key_char_allowed(
            '　',
            KeyModifiers::NONE
        ));

        assert!(!is_ramen_input_bar_key_char_allowed(
            'c',
            KeyModifiers::CONTROL
        ));
        assert!(!is_ramen_input_bar_key_char_allowed('x', KeyModifiers::ALT));
        assert!(!is_ramen_input_bar_key_char_allowed(
            '\x1b',
            KeyModifiers::NONE
        ));
        assert!(!is_ramen_input_bar_key_char_allowed(
            '\t',
            KeyModifiers::NONE
        ));
        assert!(!is_ramen_input_bar_key_char_allowed(
            '\n',
            KeyModifiers::NONE
        ));
        assert!(!is_ramen_input_bar_key_char_allowed(
            '\u{009B}',
            KeyModifiers::NONE
        ));
        assert!(!is_ramen_input_bar_key_char_allowed(
            '\u{202E}',
            KeyModifiers::NONE
        ));
    }

    #[test]
    fn rmn_vertical_lane_enqueue_strips_forbidden_control_and_bidi_characters() {
        let mut lane = RamenVerticalLane::create_vertical_lane(String::from("bob"), Some(0));
        lane.enqueue_message_text("\x1b[31mあ\n\t\u{202E}い\x07");
        let queued: String = lane.reveal_queue.iter().collect();
        assert_eq!(queued, "[31mあい　");

        let mut empty_lane = RamenVerticalLane::create_vertical_lane(String::from("bob"), Some(0));
        empty_lane.enqueue_message_text("\x1b\x07\n\u{009B}\u{202E}");
        assert!(empty_lane.reveal_queue.is_empty());
    }

    #[cfg(all(debug_assertions, unix, not(target_os = "macos")))]
    #[test]
    fn rmn_debug_posix_log_viewer_creates_regular_file_preserves_contents_and_rejects_symlink() {
        assert!(!RAMEN_DEBUG_POSIX_TERMINAL_CANDIDATES.is_empty());
        for &(bin_name, exec_prefix) in RAMEN_DEBUG_POSIX_TERMINAL_CANDIDATES.iter() {
            assert!(!bin_name.is_empty());
            assert!(!exec_prefix.is_empty());
        }

        let test_dir = std::env::temp_dir().join(format!(
            "ramen_debug_log_viewer_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&test_dir);
        std::fs::create_dir_all(&test_dir).unwrap();

        let log_file = test_dir.join("ramen_error.log");
        let log_abs =
            RamenAbsolutePath::parse_absolute_path_text(log_file.to_str().unwrap()).unwrap();

        // Missing file is created cleanly.
        ensure_debug_error_log_file_exists_non_symlink(&log_abs).unwrap();
        assert!(log_file.is_file());

        // Existing contents are preserved without truncation.
        std::fs::write(&log_file, b"existing_entry\n").unwrap();
        ensure_debug_error_log_file_exists_non_symlink(&log_abs).unwrap();
        assert_eq!(std::fs::read(&log_file).unwrap(), b"existing_entry\n");

        // Symlink target is rejected with RMN-308 and left untouched.
        let target_file = test_dir.join("protected_target.txt");
        std::fs::write(&target_file, b"KEEP_SAFE").unwrap();
        let symlink_log = test_dir.join("symlink_ramen_error.log");
        std::os::unix::fs::symlink(&target_file, &symlink_log).unwrap();
        let symlink_abs =
            RamenAbsolutePath::parse_absolute_path_text(symlink_log.to_str().unwrap()).unwrap();

        let err = ensure_debug_error_log_file_exists_non_symlink(&symlink_abs).unwrap_err();
        assert_eq!(err, RamenError::ErrorLogWriteFailed);
        assert_eq!(err.ramen_error_code(), 308);
        assert_eq!(std::fs::read(&target_file).unwrap(), b"KEEP_SAFE");

        let _ = std::fs::remove_dir_all(&test_dir);
    }
}
