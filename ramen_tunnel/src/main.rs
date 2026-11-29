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

麺 = Noodles (men)

"vita incerta"

"Are you awake?" or "Did you wake up?"　お目覚めになりましたか
(a polite way to ask in Japanese, often used by hotel staff, caregivers, or hosts).

To Permit the UDP port on each laptop's firewall
```

```

not needed on linux

sudo firewall-cmd --state
sudo firewall-cmd --add-port=41004/udp



Shade	RGB	Hex	Best TUI Use Case
Base Color	80, 215, 95	#50D75F	Primary active text or highlights
10% Darker	72, 194, 86	#48C256	Subtle hover or secondary emphasis
15% Darker	68, 183, 81	#44B751	Standard body text (reduces eye strain on dark backgrounds)
20% Darker	64, 172, 76	#40AC4C	Subheadings or unselected tabs
25% Darker	60, 161, 71	#3CA147	Borders, dividers, or status indicators
30% Darker	56, 150, 66	#389642	Muted or inactive text
40% Darker	48, 129, 57	#308139	Disabled items or subtle background accents

# To view log
tail -f ramen_error.log


tui_info_bg_rgb = "18,8,28"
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
