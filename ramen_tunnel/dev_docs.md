
# OTP for UDP:

1. Each pair of remote collaborators (obviously) has a separate pad-system.

2. Pad-lines are the same as UPD-line byte size (e.g. 128-bytes), so one line = one UDP (no runover to next pad-section); pad-index is more meaningful

3. Pad index is therefore also replay-attack protection: that pad-line does not exist anymore for the recipient (a dropped packet)

4. Adding another 'known-plaintext attack' tamper-protection-layer: MAC key (for a Carter-Wegman / Poly1305 tag)
- Bytes 0..96 -> XOR encryption pad
- Bytes 96..128 -> one-time MAC key (for a Carter-Wegman / Poly1305 tag over header || ciphertext)
- A simpler 'hash' guards against 'blind tampering' but not known-plaintext attacks: 

5. Time-Delayed delivery attack:
Delayed-Delivery Protection (w/ Small u16 Timestamp Solves)
E.g. attacker captures Alice's line_007 before Bob receives (so line_007 is still on Bob's disk), then (the attacker) holds it for 2 hrs to release later so the old "Yes!" message appears after a different question.

Two-byte encrypted timestamp: packet_timestamp_mod_65536_secs ((unix_seconds % 65536) as u16, wrapping every 18.2 hours):

Bob computes (circular) distance between Bob's current now_u16 and packet_timestamp_mod_65536_secs.escrow
If distance exceeds 30 sec, then Bob drops packet (this works accurately for ~18 hours).
Cost: 2 bytes inside the encrypted body (instead of 8).


6. Sequence-Delayed delivery attack (index lookback guard).
Another similar protection idea is to block any pad-index lower by N from the current pad index (e.g. anything very old), while still allowing a buffer for recent messages to arrive out of order and be re-ordered). 

This allows 'old in terms of exchanges' (but maybe not time-old) messages to be blocked.

E.g. alice says 'yes' in line_003, and 10 messages later (but only 28 sec later) the attacker tries to re-insert the 'yes'; blocking older >=8 easily catches this.


(and costs nothing in UDP-space)




## otp layout...
plain OTP-index, OTP packet (including text, timestamp, OPT-index, maybe some checkbyte), quick-checkbyte(?)

(quick-check not needed?)
abbreviated time-stamp?)

 
look at current OTP module...https://github.com/lineality/padnet_otp/blob/main/src/main.rs 


7. Chain-sequence & escrow:

It is probably NOT needed to have a separate (rolling) chain-sequence byte (or part of byte) to help sequence packets in case they arrive out of order.

The pad index is usually a proxy for sequence (an internal error rarely results in disposing of/skipping a line/page). 

The rolling check_byte confirms in another way if anything is missing.

Use a delay escrow (e.g. 3-5 sec) if a seemingly out of sequence packet arrives. (e.g. a non-broken earlier packet might arrive later, this isn't a missing packet or broken packet issue, it's a delivery-sequence issue...)




Note: 7-16 should be big enough for user-ID (in terms of how many people can realistically be in a conversation (8 for MVP, possibly expanded)


---


## UPD Fields: v9

Unencrypted:

otp_pad_line_index, 4 bytes

sender_id_and_packet_timestamp, 2 bytes
one nibble for ID
14 bits for seconds
(2^14)/60/60 = 4.56 hrs



Encrypted:


confirmation_index_and_reset_action, 1 byte

- Upper 6 bits (0..=63): confirmed_peer_pad_index_low6 (low 6 bits of peer's otp_pad_line_index being confirmed).

- Lower 2 bits (0..=3): traffic_light_reset_action:
```
0 = no packet received from peer yet
1 = normal confirmation populated
2 = user requests traffic-light reset (amber)
3 = user confirms traffic-light reset (green)
```

confirmed_peer_rolling_check_byte, 1 byte

utf8_message_payload_zero_padded, 93 bytes (31-kanji/kana)

poly1305_auth_tag, 16 bytes



---

(Note: where 'unsafe-block' prevents some compile-time and run-time safeguards; where does having a separate unsafe module allow the same safeguards to hold outside of that module (for Rust)?)

# Ramen Tui: Over the internet tunnel

'Ramen' is the nickname for the kata-kana (or kana-kanji) vertical-channels version of a text-tunnel (likely MVP will use various 3rd party crates)

The idea here is (unlike other related projects) to focus more on the user-interface side.


The backend will probably use an OTP-UPD system (where the two parties need to first 'out of band' share a pad (or collaborate on a shared-construction pad)

1. Q&A to set-up (like other ascii tunnel, but also including making/pointing to OTP)
- potentially multi-party config file
- OPT (for each pair)

2. The Ramen TUI:
- Raw terminal, highly customized (not minimal straight terminal)

- TUI separated into vertical lanes, up to 8 (I think) lanes

- All messages are 'whole channel'

- Display is ~'Matrix'-like / Green-Japanese, (Soba-ya-Shop Menu-board style), with characters top to bottom, right to left. 

- Dynamic color: When characters first appear they are... yellow? (or white-green?) and fade in N stages to a general green.

- Time-Spaced per-character delay, static or (Optional) dynamic timing. Lines of text do not appear all at once, but char-by-char (with the color dynamic reflecting if the character is new or not). MPV-1 is probably static timing at .25 sec per char. ( I did this years ago in python, where characters are randomly time-spaced to simulate being manually typed in.)

- Text 'wraps' from bottom left to top right. When new wrap starts, text for 

that virtual line fades to (barely) legible grey.

- the front-most new character stays brighter (until it is replaced)

- the 'esc'-key is used to enter 'command window': 
1. Q for quit
2. empty enter to return
3. number of collaborator to restart that conversation
4. (maybe) add remote-collaborator 

(Stretch goal for menu: make it look like a noodle-shop menu with food entries, including the Shrimp (ebi) dish from bladerunner)

- ideally or eventually, there should be a missed-packet 'traffic light' at the top, showing a red-X for packet-confirmation-chain broken. 

- user enters their text in the bottom-row, left to right.

- size: for MVP-1, default terminal size 80x24; but to future proof design to be configurable.

- Boot screen: print "お目覚めになりましたか" characters with half sec delay top to bottom from top right of TUI. Fade to green to black.

Maybe collaborator names left to right at the bottom of each vertical laine. 

Note: one possible difference in OTP policy is that while a user's pad is destroyed whenever accessed, whether that use was successful or not (never re-use a pad to send, strictly), the pad for the remote-collaborator is only deleted-from if there is a valid message received. (e.g. a blank-drone message not really using a real pad will not cause a real pad to be deleted)


Input-Modes/Options: 
Plan-A: direct UTF-8 single char (which might be kana-kanji)
(possible future feature, romaji to kana auto-convert mode; this may be more or less equivalent to kana-nibble-encoding)

## Code Files:

- main.rs (lite 'launcher' 'head' for module, allows module to be easily mixed with other projects)

- ramen_tunnel.rs (core module)

- ramen_tui.rs (TUI module, separate so that different TUI's can be used cleanly)


# OTP workflow, setup, startup, wizards, config-files

### Profiles: two types of 'user/role' profiles
- local_users
- remote_collaborators


E.g. Paths:

The parent directory for these can default to parent-of-exe or be set with --user-profile

```
# (all 'profiles' that can be booted, e.g. local-user is Alice vs. local-user is Bob)
profiles/local_users/ 

# for pads to share with remote-collaborators (per profile)
...share/

# for remote-collaborator data (per profile)
...remote_collab/


# Each user-profile contains a self-contained suite of config and remote-collaborator files)
profiles/local_users/alice/

profiles/local_users/alice/ramen.toml 

profiles/local_users/alice/alice_to_bob_pad/padnest_0_000/

profiles/local_users/alice/remote_collab/bob/bob_to_alice_pad/padnest_0_000/
```

#### Path Buffer Sizes

The policy here is that each user can and should adjust their build of Ramen-Tunnel for that hardware/software setup.

Abstractly: Make sure RAMEN_ABSOLUTE_PATH_MAX_BYTES = N, and RAMEN_LINE_FILE_PATH_MAX_BYTES = N, are big enough, e.g. 256 might not be big enough, 512+ may be needed.

In practice, who does this (when, and by how much)?

It is better to NOT concretely waste memory on everyone's systems for the goal of not possibly, theoretically, ideologically, 'inconvenencing' a tiny minority of users (who have longer than normal paths) with one additional setup step. That would be the wrong tradeoff.

As long as an error message is clear/trace-able, and more likely (as long as) a setup-step is clearly articulated it is better to start smaller and then give the user a clear setup wizard message of what constants to increase to what if a path constant is not large enough. It should be easy to compare a user's input abs[solute] path length to the current constant, and (before an error occurs) if that constant needs to be increased (or the user's path needs to be less bloated) tell the user:

```
For {VARIABLE_NAME}, the path-string /{BLAHBLAHBLAH} is {N1} characters/bytes long; the {CONSTANT_NAME} constant is {N2}. If you want to use this path, increase the value of this constant to {N3} (in the {FILE_NAME} file) and rebuild (or, you might be able to use a shorter path). 
```



E.g. For reference, this...

```
profiles/local_users/alice/remote_collab/bob/bob_to_alice_pad/padnest_0_000/
```
is 76 char bytes.


```
/home/oops/code/tunnels/ramen_tunnel/profiles/local_users/alice/remote_collab/bob/bob_to_alice_pad/padnest_0_000/
```
is 113 char bytes.



```
/home/oops/code/tunnels/ramen_tunnel/target/debug/profiles/local_users/alice/remote_collab/bob/bob_to_alice_pad/padnest_0_000/
```
is 126 char bytes.



```
E.g. Alice will give this to Bob:
```
profiles/local_users/alice/share/bob/remote_collab/alice/alice_to_bob_pad/padnest_0_000/
```

Where Bob (in his local-user files) will save it as:
```
profiles/local_users/bob/remote_collab/alice/alice_to_bob_pad/padnest_0_000/
```

#### Setup/Wizard:
When you set up a new profile for yourself as the local_user, you pick a name (a short one (must be ascii) 
[ Note: probably for MVP-1, ascii name (or as much as fits) is used for Ramen-TUI,
two future options are:
1. Have (optionally non-ascii) display-name fields in the ramen.toml
2. Force-convert (lossy) to katakana ]


After local-user network setup (ip, port), make a pad-set for each remote_collaborator,

Also makes the 2nd copy of the pad to share:
```
profiles/local_users/alice/share/bob/remote_collab/alice/alice_to_bob_pad/padnest_0_000/
```



---

#### Cleaning

Plan A:

With forewarning in instructions in the setup Wizard:

- The user should share the generated share-pad-sets before trying to run an OTP-Tunnel (a somewhat pragmatically-obvious choice).

- For hygiene and consistent with the 'burn-policy' for OTP, the share-directory in the booted file-system will be "emptied"/"deleted" as an automatic part of bootstrap-initialization before any OTP-network process starts.

If, due to an error, share/ is not or cannot be emptied, Q&A ask the user if they want to exit or proceed. 

The user can manually delete the "share" files, but those files should be automatically "emptied"/"deleted" (unless there is some edge case for a custom file path setup...)

To be more specific, "emptied"/"deleted" means: zero-overwritten (reusing fn securely_delete_pad_line_file) before "removing" the files and subdirectories.

If the user deletes their pads before they are shared, that is the action that user chose to take; this a feature, not a bug.

Prevent stray symlink in share/ dir from overwriting files outside that profile dir.

---

Note: a more elaborate pad-making process could be used, where both parties contribute and share half (or 1/N) of the entropy for each pad-set, which is then assembled by each local-user, so that there is no single 'pad in transit' (and ideally no single mode of transit) that could be intercepted.

With a deterministic process and two entropy-blobs to interleave, it should be possible to repeatedly generate the pad.


---


### cli arguments

"--user-profile" is the only way to specify a profile

A. if there is only one profile directory, then the user does not need to choose which one to use

B. if there are multiple profile directories (in exe-parent dir), tautologically, the user must manually choose which to use

C. since the ramen.toml config file lives in each local-user profile dir, there should not be a need to separately specify 1. path to config and 2. path to other data files

D. Only if setup puts a profile in the exe-parent dir can initialization identify that there is one profile and use that without any cli-arg or Q&A for the user.

E. If there are no (populated) profiles/ dir in exe-parent dir, there is no ramen.toml in the cli-arg provided parent path, then give a message to the user (see below: If no user-profile found, Tell User). 


#### Dev & Clean

Especially since cargo-clean removes target/files, being able to specify a dir not tied to executible-parent-dir is practical. 

Wizard choices:

1. use exe-parent path
2. use CWD (which for dev will be the crate path, parent of src/), or if the user wants some other dir that may be the CWD already
3. input a custom abs path

A note in the wizard during setup, only the exe-parent path default can be expected to work expectedly (e.g. the application can search exe-parent for profile-config files; forcing an exotic location will require that location to be specified later during boot)


#### Default Boot
Standard Ramen-Tunnel initialization includes:
- clean/empty /share/ directory (if there is one)
- if there is one local-user profile -> use that
- if there are multiple local-user profiles -> Interactive Q&A
- if there are no local-user profiles -> give a blurb explaining:

### If no user-profile found, Tell User:
- No local-user profile was found.
- Ramen needs a local-user profile to run
- Ramen looks in the exe-parent dir by default
- Use --setup to set up (e.g. to create a local-user profile)
- Use --user-profile to point to a profile
- Use --help to see a menu
