# URL-EYE

**URL-EYE** is a first-semester C++ phishing detection system with a graphical user interface (`gui_window.h`) that analyzes URLs using a 3-stage, rule-based heuristic pipeline rather than machine learning. It evaluates links, calculates a risk score from `0` to `100`, assigns a verdict, and generates a detailed reasoning report.

## Features

- **GUI Integration:** Launches an interactive window via `showPhishGuiWindow(analyzeUrlForGui)` to scan URLs and display formatted reports.
- **Stage 1 — Static & Lexical Analysis (`runStage1`):**
  - Detects raw IPv4 addresses used as hosts.
  - Flags `@` userinfo tricks in URLs and `@` characters in paths/queries.
  - Checks for excessive subdomains (`>= 3`), long URLs (`> 75` and `> 100` chars), multiple hyphens (`>= 3`), punycode (`xn--`), insecure `http://` schemes, and non-standard ports.
  - Scans for multiple credential-bait keywords (`login`, `signin`, `verify`, `secure`, `account`, `update`, `confirm`, `banking`, `password`, `wallet`).
  - Performs **brand impersonation & typosquatting detection** (`checkBrandAbuse`) against major brands (PayPal, Google, Netflix, Amazon, Microsoft, Apple, Facebook, Instagram, GitHub, WhatsApp, Outlook, Bank), including look-alike normalization (`0→o`, `1→l`, `3→e`, `5/$→s`, `rn→m`) and 1-character typo checks (`isOneCharTypo`).
- **Stage 2 — Network, Redirect & TLS Analysis (`runStage2`):**
  - Evaluates DNS resolution, TLS/SSL validity, redirect hop counts (`>= 3` and `>= 5`), cross-domain redirects, HTTPS-to-HTTP downgrades, and redirects ending on raw IPs.
  - Runs in an **offline-safe mode** by default in the current build (no live socket calls).
- **Stage 3 — HTML DOM & Form Inspection (`runStage3`):**
  - Scans HTML content for `<form>` tags containing `<input type="password">` fields.
  - Checks form `action` targets for external domains, raw IP addresses, HTTPS-to-HTTP downgrades, `javascript:`, `data:`, and `mailto:` handlers.
  - Detects password fields outside `<form>` tags and hidden `<iframe>` elements (`display:none`) alongside password forms.
- **Risk Scoring & Verdict (`calculateScore`, `formatFinalReport`):**
  - **0–29:** `LOW (no strong indicators)`
  - **30–59:** `MEDIUM (suspicious)`
  - **60–100:** `HIGH (likely phishing)` (capped at `100`)

## Project Structure

- `PhishingDetectionSystem.cpp` — Core URL parser, 3-stage detection engine, scoring logic, report formatter, and `main()` entry point.
- `gui_window.h` — GUI window wrapper required to compile and run the interface (must be present in the same directory/include path).

## How to Build & Run

Compile with a C++11+ compiler alongside `gui_window.h` (and any GUI framework dependencies required by your header):

```bash
g++ -std=c++11 PhishingDetectionSystem.cpp -o url-eye
./url-eye
```

*(If using Visual Studio, open the project with `PhishingDetectionSystem.cpp` and `gui_window.h`, then build and run.)*

## Usage

1. Launch the application.
2. Enter a target URL (e.g., `http://login.paypa1.com.evil.net/verify`). If no scheme is provided, `http://` is automatically prepended.
3. Click **Scan URL** to view the risk score, verdict, triggered findings with point weights, and analysis notes.

## Notes

- **Rule-Based Engine:** URL-EYE uses deterministic string parsing, keyword matching, and heuristic scoring rather than machine learning.
- **Offline Mode:** Stage 2 uses offline-safe demo metadata and Stage 3 is skipped automatically when no HTML sample is supplied.



> **Disclaimer:** The original concept, architecture, and workflow for **URL-EYE** are my own idea. The C++ implementation code was written with the assistance of AI.
