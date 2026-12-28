# NTYDO Sky | Private passkey pilot

A tiny single-owner, opt-in WebAuthn verification service. It uses the maintained py_webauthn library for cryptographic verification; no fingerprint, face image, password, GitHub token, private key or device inventory is collected. Authenticators may use a PIN instead of biometrics; verification does not prove device identity, hardware attestation, or the biometric method used. No production security review, OS unlock, SSH control, Sky access grant or quantum-resistance claim.

## Run locally on Ubuntu

Extract the archive into a directory you own (one small source tree). Use existing Python 3.10+ and uv. The Python environment is about tens of MB; use an external volume if disk space is too low. No sudo required. Use a private writable location, not a Git checkout containing unrelated personal files.

```sh
cd /path/to/ntydo-passkey-gate
uv venv --python /usr/bin/python3 .venv
uv pip install --no-cache --python .venv/bin/python -r requirements.txt
.venv/bin/python -m unittest -v test_gate
.venv/bin/python gate.py
```

Open http://localhost:8766 in Brave. Click Enroll another device and enter the one-time code displayed in your local terminal. Confirm the passkey on your own device. Then Verify with passkey. The server checks the origin, relying party, challenge, public-key signature and user verification flag. Challenges expire after 2 minutes and are single-use. Each successful enrollment rotates the one-time code; restart locally to renew an expired code. A successful verification grants only a five-minute in-memory status session. Stop with Ctrl+C; nothing starts in the background.

The local credential store holds public verification keys and counters in an owner-only SQLite file under your XDG state directory. Back it up privately, not in GitHub. Preserve your working sign-in/recovery methods. This pilot is not an account recovery tool. Losing all authenticators requires the lab owner to enroll a new one via physical terminal access; do not share enrollment codes.

## Optional: privately verify on phones

Do not use Funnel, public ports, or a publicly exposed server. Review your tailnet access rules and existing configuration first:

```sh
tailscale status --self
tailscale serve status
```

After the owner approves a dedicated, unused HTTPS listener and restricts access to intended devices, run the Python pilot with `--origin https://YOUR_NODE.YOUR_TAILNET.ts.net:8443`, substituting the exact HTTPS origin. In a second terminal run Tailscale Serve for that unused port only (check official docs and existing listeners before enabling):

```sh
tailscale serve --https=8443 http://127.0.0.1:8766
```

This is foreground sharing; Ctrl+C stops it. If an HTTPS setup prompt appears, review its implications before accepting. Tailscale HTTPS certificates can make the node DNS name visible in public certificate transparency logs. The backend stays loopback-only. The tailnet origin uses a separate credential DB; passkeys from localhost will not transfer automatically. On each authorized Motorola or iPhone, open the exact private URL and enroll using the one-time terminal code. Synced passkeys may not uniquely identify a physical device. Older Mac hardware can use a supported phone/security key via the browser. Smart TVs without WebAuthn or private network support cannot enroll directly; a phone verification is not attestation of a TV. Existing devices are not removed or blocked.

Official docs: https://tailscale.com/docs/features/tailscale-serve and https://tailscale.com/docs/reference/tailscale-cli/serve

## GitHub

Never commit the credential database, terminal output, or credentials. Source, requirements and tests are safe to review. Once a repository is chosen, add the source and a CI test in a separate review branch, not main. CI can test synthetic WebAuthn signatures; physical fingerprint or face confirmation must remain on an actual device. GitHub account authentication uses its own passkey settings (https://github.com/settings/security); credentials for this pilot do not sign in to github.com.

## Verification

Six tests create synthetic P-256 WebAuthn credentials and confirm real registration and signature verification, replay rejection, required user verification, origin binding, invalid signature rejection, enrollment-code rotation, and no access without verified credentials. The HTTP smoke test checks the page, challenge generation and rejection of a wrong Origin. No physical phone, TV or the lab Mac has been enrolled or tested.
