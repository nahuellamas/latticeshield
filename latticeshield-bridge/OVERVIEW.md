# latticeshield-bridge — What It Does

## In Plain English

This is the server-side gateway — like a security guard at the entrance of a building. It sits in front of your existing backend service and intercepts all incoming connections. It checks the identity of connecting clients, negotiates a shared secret (that means: the two parties agree on a private code that only they know), and then relays the encrypted traffic to your backend without your backend needing to know anything about encryption. Standard web browsers and command-line tools can also connect to it directly over regular secure web connections.

## What It Does For You

- Acts as a transparent (that means: invisible and requiring no changes) security layer in front of any existing service.
- Accepts connections from three types of clients: the LatticeShield agent, standard HTTPS web clients like browsers or curl, and QUIC (that means: a newer, faster connection protocol used by modern browsers) clients — all on separate ports.
- Publishes live metrics (that means: a real-time count of connections, bytes, and errors) to a monitoring endpoint so you can watch what is happening.
- Generates and manages its own signing keys so it can prove its identity to connecting clients.
- Reports its status to a management server (that means: a central service that tracks all deployed gateways) periodically, and every report carries a digital signature so the management server can confirm it came from the real bridge.
- Issues one-time secure download links so new client operators can safely obtain the server's digital ID card without manual file transfers.
- Accepts a one-time onboarding code (that means: a short secret issued by the management server) during first registration so only authorized bridges can join the fleet.
- Communicates with the management server using quantum-resistant encryption (that means: even a future quantum computer cannot read the traffic between the bridge and the cloud).
- Carries the end of each direction of a connection, not only its bytes. When a program finishes sending but still wants to read the answer (a "half-close"), the other side sees exactly that, and the answer arrives whole.
- Tells a connection that finished from one that was cut. If the tunnel is broken before the client said it was done, your service gets an error instead of a normal end, the log says the session was truncated, and a counter goes up.
- Executes operational commands from the management server, such as rotating encryption keys across all active client sessions.

## How It Fits Together

latticeshield-bridge is the server half of the system. It depends on latticeshield-crypto for all security math and exposes a library interface (that means: a set of functions other programs can call) used by latticeshield-cli to generate keys without starting the full server. latticeshield-client connects to it from the user's machine to establish an encrypted tunnel (that means: a private channel through which data flows safely). The backend service sits behind the bridge and never sees raw internet traffic. The bridge also phones home (that means: sends periodic status updates) to a cloud management server to report its health and receive operational instructions — this connection is now protected with the same quantum-resistant math used between client and bridge.

## How a Session Ends

On the TCP listener (the one the LatticeShield agent uses) and on the WebSocket listener (the one browsers use) each direction of a session ends on its own, with the authenticated END record of the encrypted channel:

- When the backend finishes sending, the bridge sends everything it read and then one END. When an END arrives from the client, the bridge gives the backend everything that came before it and then closes only its sending side of that connection. The other direction keeps working in both cases, key rotations included.
- Clean end: both directions finished with END. The log says `sesion finalizada: los dos sentidos terminaron con END` with the listener name, and nothing is counted.
- Truncation: the tunnel ended before both ENDs were exchanged (the client's received, the bridge's own written). The log says `sesion truncada` with the listener name and the cause, and `latticeshield_truncated_sessions_total` goes up by one. An agent that does not take the bridge's END for 10 minutes counts as this too.
- Protocol error (a record after the END, a bad or missing record): the backend connection is reset too, and `latticeshield_channel_errors_total` goes up by one, as before.
- Backend error: what the backend had sent still goes to the client, and then the tunnel closes without an END, so the client reports a truncation. The bridge does not count it. A backend that is cut with a normal close cannot be told apart from one that finished.
- Idle: one direction had finished and no byte of data moved in either direction for `[server].half_close_idle_timeout_secs` (600 by default, 0 turns the limit off). The log says `sesion medio cerrada sin actividad`; nothing is counted. Data that waits for a side that does not accept it is not movement, and neither is a key rotation.
- Stalled: nothing new could come (both directions had finished, or the tunnel had ended), and the backend accepted no byte of what was left for it during 10 minutes. Its connection is reset, the log says `sesion cortada: el backend no acepta datos` with the listener name, and `latticeshield_stalled_sessions_total` goes up by one. It is never counted as a truncation, not even when the tunnel was cut too. The agent may already have reported a clean end.

The agent has the same limit, but waits 5 seconds longer before it ends the session itself. It sees its user finish slightly before the bridge does, so without the margin it would always be first, and nothing in the protocol says "idle": whoever ends the session, the other side only sees the tunnel close. With equal limits, then, the bridge ends the session and logs it as idle, and the agent logs at info level that it assumes so (`assuming that the bridge ended the idle half-closed session`). The exception: if the bridge's limit is higher than the agent's plus 5 seconds, the agent ends it first, logs `half-closed session idle`, and the bridge logs `sesion truncada` and counts a truncated session. If the agent's limit is the higher one, or 0, the bridge ends the session as idle and the agent logs `tunnel truncated`, because its own limit had not passed. When the backend had finished first and the user stays silent, the bridge ends the idle session after its own END: the user keeps its clean end, and the agent warns `bridge left after its END`.

The backend sees a normal end of file only after the client's END. In every other case, also when the bridge itself stops, its connection is reset. Before a reset the bridge waits until the backend's machine has every verified byte, for at most 10 seconds (Linux and macOS; elsewhere a fixed 0.1 seconds): a backend that takes longer can lose the end of the data, never the error. If the bridge process stops there is no such wait.

A direction that finished starts no key rotation and answers none. The 10 minutes of a stalled session are fixed: they apply whatever the idle limit is, also when it is 0, and start again with every byte that is accepted. They are that long because a slow reader looks like a stopped one: an operating system makes room for new data in large steps. Measured on macOS with default buffers, a program that reads 1 KB per second accepts nothing for about 268 seconds at a time, so 10 minutes tolerate a reader of about 1 KB per second. A slower one can still lose the end of the data, always with an error. After a failure of the agent's or the backend's connection, the bridge waits at most 10 seconds without progress for the other one to end. The bridge notices the end of the tunnel only after it has handed over what came before it: with a backend that stopped reading and more than the last record waiting, only the idle limit applies. There is no limit for a session whose two directions are open.

The admin listener does not use END.

### On the WebSocket Listener

The rules, limits and counters are the same as on the TCP listener; the log lines say `listener=ws`, and "the agent" above is the browser. A WebSocket adds this:

- After a clean end the bridge closes the WebSocket with a normal closure (code 1000). It does not wait for the browser's answer. After a backend error it closes it with the same code but without an END; in every other case it drops the connection without a close frame, which a browser reports as code 1006. Only the END says that the data is complete, never the code.
- A close frame from the browser ends both directions, because a WebSocket has no half-close of its own. Before both ENDs it is a truncation, whatever its code is, also if the browser had sent its END: the reply it did not wait for was cut. Nothing more is sent to it.
- A browser tab that is closed, or a page that is left, sends no END. That is a truncation too: `latticeshield_truncated_sessions_total` counts every visitor who leaves with a session open, so on this listener the number is not by itself a sign of an attack.
- Pings are answered during the whole session, also when one direction has finished. They are not data: they do not put off the idle limit.
- An empty WebSocket message carries no data and ends nothing.
- A record for a browser counts as accepted when the operating system has taken all of it, not byte by byte. With a large `max_frame_size`, a browser that needs more than 10 minutes for the last record loses it, with an error.

## What Changed in This Release

- The TCP and WebSocket listeners carry half-closes and report truncated sessions (see "How a Session Ends"). Bridge and agent, and bridge and browser SDK, must both be from this version: with an older agent every session is reported as truncated, and an older SDK fails when the backend finishes.
- When the handshake fails on the browser's side, the log names the reason the browser gave (`peer reported ...`).

- The bridge now checks that every WebSocket origin entry in the config is a real URL with a scheme. If any entry is malformed the bridge refuses to start and tells you exactly which entry is wrong — you find out immediately on restart, not during the first real connection.
- Two origins that point to the same place are now always treated as the same: for example, `https://app.example.com` and `https://app.example.com:443` are equivalent. Before this change they would be treated as different, silently rejecting valid connections.
- The list of one-time download tokens for the server identity card is now capped at 1000 active entries. If that limit is ever reached, new requests get a clear "too many requests" response instead of the bridge quietly consuming more and more memory. The cap is adjustable via the `LATTICE_VK_TOKEN_MAX` environment variable.
- The connection timer that protects against slow clients who never finish the opening handshake now only covers the handshake itself. Before this change the same timer covered the entire session, which meant long-lived transfers could be cut off unexpectedly. Transfers can now run as long as needed.
- When the bridge starts with client authentication turned off, it now logs a warning that says so clearly. Before this change, running in open-access mode was completely silent.
- The bridge now logs the protocol it speaks (`protocol = "v2"`) at startup alongside the version number, so operators can confirm which cryptographic protocol version is running.

---
*Last updated: 2026-12-30 — pqc-hardening-v2 (T4.3g3)*
