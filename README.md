# Licour Community AOT Profiles

Anonymous, code-free hot-function profiles (`.licourprofile.json`) for the **Licour Live AOT Recompiler** on Apple Silicon (`arm64 + FEX`).

## What is inside a `.licourprofile.json`?
**Only integer offsets (RVAs) and a PE SHA-256 hash:**
- `pe_sha256` — exact SHA-256 of the game's PE binary (ensures profiles never apply to mismatched game updates)
- `module_name` — basename only (e.g., `Spider-Man.exe`, `UnityPlayer.dll`)
- `hot_rvas` — hexadecimal function offsets discovered during gameplay
- `quarantined_rvas` — offsets automatically quarantined by the crash watchdog (propagates safety across the community)

**Never included:**
- No game binary bytes or disassembly
- No compiled ARM64EC `.dll` / `.o` / `.c` machine code
- No local file paths, SteamIDs, usernames, or hardware IDs

When Licour downloads a profile from this repository, it **compiles native ARM64EC code locally** from the user's own installed game binary, validated against the PE `.pdata` table and safety verifier.

## How to Contribute
1. Play a game in Licour (`0.4.0+`) with **Live AOT Recompiler** enabled.
2. Open **Diagnostics → Live AOT Recompiler** and click **Share on GitHub…** (or **Export Profile…**).
3. Submit via a Pull Request or the **Submit Community AOT Profile** issue template. Automated CI validates that every profile is strictly anonymous, schema-compliant, and keeps quarantined RVAs out of `hot_rvas`.
