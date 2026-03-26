# Token2 FIDO2 Setup Verifier

A command-line tool that verifies your [Token2 PIN+ Bio3](https://www.token2.com/shop/product/token2-pin-bio3-fido2-security-key-with-biometric-authentication) FIDO2 security key is correctly configured for secure use, including FIDO2 hardening, GPG commit signing, and SSH authentication.

Forked from [Nexus2k/yubikey-setup-verifier](https://github.com/Nexus2k/yubikey-setup-verifier).

## What it checks

1. **Device detection** — finds the Token2 FIDO2 key via CTAP2/HID
2. **FIDO2/CTAP2 capabilities** — CTAP version, extensions (hmac-secret, credProtect), resident key support, biometric support, alwaysUv
3. **PIN status** — FIDO2 PIN is configured, remaining retries
4. **Biometric enrollment** — fingerprints are enrolled on the device
5. **Available signing keys** — discovers GPG keys on the OpenPGP card and SSH keys in the agent
6. **Git commit signing config** — `commit.gpgsign`, `gpg.format`, and `user.signingkey` are set correctly
7. **Signing key verification** — cross-references the git signing key against the hardware (GPG card slot or FIDO2 SSH key in agent)
8. **OpenPGP touch policy (UIF)** — sign, decrypt, and auth slots all require physical touch
9. **Test signature** — performs an actual GPG signature to verify the full pipeline end-to-end

Supports both **GPG (OpenPGP)** and **SSH (FIDO2 sk)** signing workflows.

## Requirements

- Python 3.10+
- `gpg` (GnuPG 2.4+ recommended)
- [python-fido2](https://github.com/Yubico/python-fido2) — for FIDO2 hardware checks
- A Token2 PIN+ Bio3 (or compatible FIDO2 key with OpenPGP support)

## Installation

```bash
brew install gnupg
pip install fido2
```

## Usage

```bash
python3 verify.py
```

Exit code `0` means all checks passed. Any non-zero exit code indicates one or more failures — review the output for details and suggested fixes.

## Example output

```
=== Token2 PIN+ Bio3 FIDO2 Setup Verifier ===

1. Device detection
✓ Device found: FIDO2 device

2. FIDO2/CTAP2 capabilities
  Versions      : U2F_V2, FIDO_2_0, FIDO_2_1, FIDO_2_1_PRE
✓ CTAP 2.1 supported
  Extensions    : credBlob, credProtect, hmac-secret, largeBlobKey, minPinLength
✓ hmac-secret extension available
✓ credProtect extension available
✓ Resident keys (discoverable credentials) supported
✓ User verification (biometric) supported
✓ Client PIN supported
✓ Biometric enrollment supported
✓ alwaysUv is enabled

3. PIN status
✓ PIN is set

4. Biometric enrollment
✓ Biometric data is enrolled

5. Available signing keys
✓ OpenPGP card detected via gpg --card-status
  sign      : 4FB0640B13A0989E
  encrypt   : 7AF066259692BB29
  auth      : FEEB8F502A019B00

6. Git commit signing config
✓ commit.gpgsign = true
✓ gpg.format = openpgp (default)
✓ user.signingkey = A62B41EBA9B19936B7E41FD94FB0640B13A0989E

7. Signing key verification
✓ Signing key matches card sign slot — hardware-bound

8. OpenPGP touch policy (UIF)
✓ Sign      : touch required (on)
✓ Decrypt   : touch required (on)
✓ Auth      : touch required (on)
✓ All operations require physical touch

9. Test signature
  Signing test data with GPG key — touch your key if prompted...
✓ Test signature successful — full signing pipeline works

Summary
✓ All checks passed
```

## Security hardening checklist

After running the verifier, ensure:

- **FIDO2 PIN** is set (not the default)
- **Biometrics enrolled** for passwordless authentication
- **alwaysUv enabled** — forces user verification even when relying parties don't request it
  ```
  fido2-manage -uvs -device 0
  ```
- **OpenPGP PINs changed** from defaults (`123456` / `12345678`)
  ```
  gpg --card-edit → admin → passwd
  ```
- **UIF (touch policy) enabled** on all OpenPGP slots
  ```
  gpg --card-edit → admin → uif 1 on → uif 2 on → uif 3 on
  ```
