"use strict";

const PRIVACY_POLICY_HTML = `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>JITER Privacy Policy</title>
  <style>
    :root { color-scheme: dark; }
    body {
      margin: 0;
      padding: 2rem 1.25rem 4rem;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: #0b1117;
      color: #e6edf3;
      line-height: 1.65;
    }
    main { max-width: 740px; margin: 0 auto; }
    h1 { color: #38e8ff; margin-bottom: 0.25rem; }
    h2 { color: #8be9fd; margin-top: 2rem; font-size: 1.15rem; }
    .meta { color: #8b949e; font-size: 0.9rem; margin-bottom: 1.5rem; }
    .card {
      background: #121b24;
      border: 1px solid #22303e;
      border-radius: 12px;
      padding: 1rem 1.25rem;
      margin: 1rem 0;
    }
    a { color: #38e8ff; }
    ul { padding-left: 1.25rem; }
  </style>
</head>
<body>
  <main>
    <h1>JITER Privacy Policy</h1>
    <p class="meta">Effective Date: November 29, 2026 &middot; Package: <code>com.jiter.app</code></p>

    <div class="card">
      <strong>Zero-Log Architecture:</strong> JITER is engineered to stabilize network latency and
      prevent bufferbloat without collecting, storing, selling, or sharing personal data, browsing
      history, DNS queries, or traffic contents.
    </div>

    <h2>1. How JITER Uses Android VpnService</h2>
    <p>
      JITER uses the Android <code>VpnService</code> API as its core functionality to create a
      device-level TUN interface for adaptive network stabilization:
    </p>
    <ul>
      <li><strong>Mode B (Local Traffic Shaper):</strong> Prioritizes real-time traffic (games,
      DNS, voice) ahead of background downloads directly on your device using an in-app native
      network stack. Traffic exits directly through your normal ISP connection.</li>
      <li><strong>Mode A (Encrypted Edge Relay):</strong> When Smart Hybrid routing selects an edge
      relay or when you explicitly enable Full Internet Tunnel / Privacy mode, packets are
      encrypted end-to-end using ephemeral ECDHE P-256 key exchange and ChaCha20-Poly1305 AEAD
      before leaving your device.</li>
    </ul>

    <h2>2. Data Not Collected</h2>
    <ul>
      <li>No accounts, emails, phone numbers, advertising IDs, or analytics SDKs.</li>
      <li>No logging of destination websites, IP traffic contents, DNS queries, or packet payloads.</li>
      <li>All session state, RTT/jitter telemetry, and relay routing tables live strictly in
      volatile RAM and are wiped immediately when you tap STOP or close a session.</li>
    </ul>

    <h2>3. Control Plane Bootstrap Requests</h2>
    <p>
      When starting a session in Auto mode, JITER sends a minimal HTTPS bootstrap request
      (containing only app version, general transport type such as Wi-Fi/Mobile, and optional
      preferred region) to discover available relay nodes. In-memory rate limiting protects the
      service from abuse and does not persist user IP logs to disk or databases.
    </p>

    <h2>4. Optional Permissions</h2>
    <ul>
      <li><strong>Usage Access (<code>PACKAGE_USAGE_STATS</code>, Optional &amp; Off by Default):</strong>
      Used exclusively on-device to detect which foreground app category (Game, Streaming, Browser,
      Download) is active so QoS weights adapt automatically. App usage data never leaves your
      device. JITER works without granting this permission via packet-level flow classification.</li>
      <li><strong>Notifications (<code>POST_NOTIFICATIONS</code>):</strong> Displays the active
      foreground VPN status notification required by Android.</li>
    </ul>

    <h2>5. Third-Party Sharing &amp; Children</h2>
    <p>
      JITER does not integrate third-party advertising networks, trackers, or data brokers, and does
      not knowingly collect personal information from children or adults.
    </p>

    <h2>6. Contact &amp; Source Transparency</h2>
    <p>
      Questions or security reports can be filed via our project repository:
      <a href="https://github.com/LoOp575/Jiter">https://github.com/LoOp575/Jiter</a>.
    </p>
  </main>
</body>
</html>
`;

module.exports = { PRIVACY_POLICY_HTML };
