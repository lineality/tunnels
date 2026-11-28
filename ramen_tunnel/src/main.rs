//! # Ramen OTP-UDP Tunnel — Process Entry & Error Boundary (`main.rs`)
//!
//! File: `src/main.rs`
//!
//! Minimal crate root following the two-flat-module layout:
//! - `ramen_tunnel`: std-only, zero-heap-per-packet OTP-UDP core, Poly1305, config,
//!   padset management, delay escrow, and two-party reset state machine.
//! - `ramen_tui`: `ratatui` + `crossterm` vertical Soba-ya TUI frontend,
//!   `--help`, interactive `--setup` wizard, and UDP thread wiring.

/*
To Permit the UDP port on each laptop's firewall
(for example, `sudo ufw allow 41001/udp` on `cat` and
`sudo ufw allow 41004/udp` on `alice`) and launch both sides.
Have both sides send a message within a few seconds of each
other so both stateful IPv6 firewalls open the return path.
*/

#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::indexing_slicing,
        clippy::string_slice,
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation,
        clippy::let_underscore_must_use,
        unused_must_use,
    )
)]

mod ramen_tui;
mod ramen_tunnel;

#[cfg(not(debug_assertions))]
use crate::ramen_tunnel::RAMEN_ERROR_CODE_MAX_DIGITS;
use crate::ramen_tunnel::{RAMEN_EXIT_STATUS_FAILURE, RamenError};
#[cfg(not(debug_assertions))]
use std::io::Write;

/// Process boundary: installs silent panic hook in production-release builds,
/// runs the Ramen tunnel application, and renders any fatal startup error as
/// terse `RMN-<code>` (no heap, no PII) before exiting with status 1.
fn main() {
    #[cfg(not(debug_assertions))]
    std::panic::set_hook(Box::new(|_panic_info| {}));

    if let Err(fatal_error) = ramen_tui::run_ramen_tunnel_application() {
        render_fatal_boundary_error(fatal_error);
        std::process::exit(RAMEN_EXIT_STATUS_FAILURE);
    }
}

/// Single stderr boundary renderer for startup/fatal `RamenError` values.
fn render_fatal_boundary_error(fatal_error: RamenError) {
    #[cfg(debug_assertions)]
    {
        eprintln!("{}", fatal_error);
    }

    #[cfg(not(debug_assertions))]
    {
        let mut digit_buf: [u8; RAMEN_ERROR_CODE_MAX_DIGITS] = [0u8; RAMEN_ERROR_CODE_MAX_DIGITS];
        let code_str: &str = match fatal_error.render_ramen_error_code_decimal(&mut digit_buf) {
            Ok(digits) => digits,
            Err(_) => "?",
        };
        if writeln!(std::io::stderr(), "RMN-{}", code_str).is_err() {
            // Nowhere left to report stderr failure at process exit.
        }
    }
}
