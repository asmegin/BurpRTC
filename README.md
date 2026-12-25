# BurpRTC, WebRTC Security Analyzer

**One-line summary:** WebRTC security testing for Burp Suite — instruments browser calls, audits SDP/ICE/DTLS and STUN/TURN, tests signaling and DataChannel access control, and reports findings as Burp issues.

**Version 1.4.0** · JDK 21 · Burp Montoya API 2026.7 · [Apache 2.0](LICENSE)

> **Authorized testing only.** Every active action is gated on Burp **Target scope**,
> the host allow-list and the agent switch.

## What it does

- **Passive evidence** — SDP, ICE, DTLS/SRTP, certificates, DataChannels, getStats and signaling from an injected browser agent.
- **Access control** — replays captured requests, meeting links and documents across customer / advisor sessions.
- **Active tests** — SDP mutation and fuzzing, DataChannel fuzzing and a paired-session DataChannel runner, XSS canaries.
- **Infrastructure** — built-in STUN/TURN and TLS checks; no extra install needed.
- **Reporting** — a test checklist, evidence report and deduplicated Burp issues.

## Install

1. Download `burprtc-all.jar` from [Releases](../../releases), or build it:
   `cmd.exe /c "gradlew.bat shadowJar --offline --console=plain --no-daemon"` → `build/libs/burprtc-all.jar`.
2. Burp → Extensions → Add → type **Java** → select the jar. A **BurpRTC** tab appears.
3. Add the app to Burp **Target scope**. In **Settings → General** (Ctrl+2), enter
   its hostname or paste the URL and confirm the suggested hostname.
4. Enable agent injection, reload the app through Burp and join a call.
5. In **Scan All** (Ctrl+1), review the selected checks and click **Scan selected**.

## Finding settings

Type a screen name in **Filter screens** and press Enter. Escape clears the filter.
**Settings** holds agent and bridge options, identities, TLS defaults, server
overrides, scenarios, browser preferences and DataChannel defaults. General and
Identities save automatically. Use the section's Save button elsewhere.
The video banking preset adds a checklist without resetting your choices.

Leave the browser path and proxy blank for automatic detection. **TLS tests**
refreshes the list of observed endpoints when opened. Pick and save the intended
listener there. Session-specific inputs and live controls stay on the test screens.

## Good to know

- While the agent is enabled, the Content-Security-Policy of allow-listed pages is
  relaxed in the proxied browser so the agent can run. Other Burp tools see the
  original response.
- If Chrome asks to let the site reach your local network, allow it. The agent
  reports to a bridge on your own machine.
- STUN/TURN and TLS checks connect directly from your machine, not through Burp's
  upstream proxy.
- Browser-runner identities support cookies for the start URL. For header-based
  accounts, sign in through the browser. Payload and bridge log file paths must
  be selected again when a project reopens.
- Credentials are shown and exported in full; treat reports and exports as sensitive.
- Raw media (RTP/SRTP) testing is left to external tools; the **External commands**
  tab generates the commands.

Full reference and release history: **[DOCS.md](DOCS.md)**.
