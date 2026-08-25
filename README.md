# TAYF Password Guardian

A privacy-first password security platform. Every calculation — strength
scoring, entropy estimation, pattern detection, and password generation —
runs entirely inside your browser. Nothing is uploaded, logged, or stored.

## Overview

TAYF Password Guardian helps you:

- Check password strength in real time
- Estimate password entropy (bits of guessing resistance)
- Detect weak, common, and patterned passwords
- Generate cryptographically secure passwords
- Generate memorable password combinations
- Learn practical password security habits

## Features

- **Password Strength Analyzer** — real-time score (0–100), strength label,
  a dynamic requirements checklist, and contextual recommendations.
- **Entropy Analyzer** — estimated entropy in bits with a labeled meter.
- **Pattern Detection** — sequential runs (`123`, `abc`), keyboard walks
  (`qwerty`, `asdfgh`), repeated characters, and repeated blocks.
- **Common Password Detection** — checks against a local list of well-known
  weak passwords and simple variations, without exposing that list in the UI.
- **Secure Password Generator** — adjustable length (8–128), selectable
  character categories, ambiguous-character avoidance, and guaranteed
  representation of every selected category.
- **Password Suggestions** — Memorable, Random, and Maximum Security modes.
- **Optional Breach Check** — k-anonymity lookup against the Have I Been
  Pwned Pwned Passwords range API. Only a 5-character hash prefix is ever
  sent; the full password and full hash never leave your browser.
- **Dark / light themes**, responsive layout, and reduced-motion support.

## Technologies

- HTML5, CSS3, vanilla JavaScript (ES6+)
- Web Crypto API (`crypto.getRandomValues`, `crypto.subtle.digest`)
- No frameworks, no build step, no backend

## Security Architecture

This is a **client-only** application. There is no backend for password
analysis or generation, and none is needed. Specifically, the application
never:

- Sends a plaintext password to a server
- Stores a password in a database, `localStorage`, `sessionStorage`, or a
  cookie
- Places a password in a URL
- Logs a password or prints one to the console
- Sends a password to analytics or any third-party API

The only network request the app can make is the **optional** breach check,
which sends a 5-character hash prefix — never the password or the full hash.

## Privacy Model

Analysis and generation happen synchronously in the page's own JavaScript.
Closing or reloading the tab discards everything that was typed or
generated; nothing persists. The only value TAYF stores locally is your
light/dark theme preference.

## Password Scoring Methodology

The 0–100 score is a weighted composite, not a length-only measure:

| Factor | Weight |
|---|---|
| Length (caps out at 20 characters) | up to 40 pts |
| Character-category diversity (upper/lower/number/symbol) | up to 30 pts |
| Unique-character ratio (penalizes repetition) | up to 15 pts |
| Entropy bonus | up to 15 pts |

Penalties are then subtracted for: matching a common password (−45),
sequential characters (−15), keyboard-walk patterns (−15), repeated
characters (−10), and repeated blocks (−10). The result is clamped to
0–100.

Strength labels: **0–20 Very Weak · 21–40 Weak · 41–60 Moderate ·
61–80 Strong · 81–100 Very Strong.**

## Entropy Explanation

Entropy is estimated as `length × log2(character pool size)`, where the
pool size is the sum of the character categories actually present in the
password (26 lowercase, 26 uppercase, 10 digits, 33 symbols). Passwords
matching the common-password list are capped at a low entropy value,
since their real-world guessability is far higher than the raw formula
suggests.

**Entropy is an estimate, not a guarantee of security.** It approximates
resistance to brute-force guessing; it says nothing about how a password
was reused, phished, or leaked elsewhere.

Entropy bands: **<28 bits Very Weak · 28–59 Weak · 60–79 Good ·
80–99 Strong · 100+ Very Strong.**

## Password Generation Methodology

1. Build a character pool from the selected categories (uppercase,
   lowercase, numbers, symbols), optionally removing ambiguous characters
   (`0`, `O`, `I`, `l`, `1`).
2. Guarantee at least one character from each selected category.
3. Fill the remaining length from the combined pool.
4. Securely shuffle the full result with a Fisher–Yates shuffle driven by
   `crypto.getRandomValues()`.

`Math.random()` is never used for anything password-related.

## Web Crypto API Usage

- `crypto.getRandomValues()` — the sole source of randomness for generated
  passwords and shuffling. Values are drawn with rejection sampling to
  avoid modulo bias.
- `crypto.subtle.digest('SHA-1', …)` — used only for the optional local
  breach check, to compute a hash prefix before any network request.

## How to Run

No build step is required.

```
tayf-password-guardian/
  index.html
  style.css
  script.js
  README.md
```

Open `index.html` directly in a modern browser, or serve the folder with
any static file server, e.g.:

```bash
npx serve tayf-password-guardian
```

## Security Limitations

- Entropy and scoring are heuristic estimates, not formal guarantees.
- The common-password list is small and local; it will not catch every
  breached or predictable password.
- The optional breach check depends on a third-party API and requires
  network access; it will not function offline.
- This tool evaluates the password itself — it cannot detect phishing,
  keyloggers, reused passwords across services, or compromised devices.

## Future Improvements

- Passphrase generator
- Password manager integration
- Secure password export
- Advanced breach monitoring
- Security reports
- Browser extension
- Multi-language support
- Enterprise password auditing

---

© 2026 TAYF Password Guardian. Built with privacy and security in mind.
