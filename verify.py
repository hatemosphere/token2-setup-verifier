#!/usr/bin/env python3
"""Verify Token2 PIN+ Bio3 FIDO2 security key setup."""

import re
import subprocess
import sys
from typing import Optional

try:
    from fido2.hid import CtapHidDevice
    from fido2.ctap2 import Ctap2, ClientPin

    FIDO2_AVAILABLE = True
except ImportError:
    FIDO2_AVAILABLE = False


RESET = "\033[0m"
RED = "\033[31m"
GREEN = "\033[32m"
YELLOW = "\033[33m"
BOLD = "\033[1m"


def ok(msg: str) -> str:
    return f"{GREEN}✓{RESET} {msg}"


def fail(msg: str) -> str:
    return f"{RED}✗{RESET} {msg}"


def warn(msg: str) -> str:
    return f"{YELLOW}!{RESET} {msg}"


def header(msg: str) -> str:
    return f"\n{BOLD}{msg}{RESET}"


def run(cmd: list) -> tuple:
    result = subprocess.run(cmd, capture_output=True, text=True)
    return result.returncode, result.stdout, result.stderr


def get_git_config(key: str) -> Optional[str]:
    code, out, _ = run(["git", "config", "--global", key])
    return out.strip() if code == 0 and out.strip() else None


def find_token2_device():
    """Find a Token2 FIDO2 device. Returns (device, Ctap2) or (None, None)."""
    if not FIDO2_AVAILABLE:
        return None, None
    for dev in CtapHidDevice.list_devices():
        try:
            ctap = Ctap2(dev)
            info = ctap.info
            # Token2 devices have "Token2" in their product name or known AAGUIDs
            aaguid = info.aaguid.hex() if info.aaguid else ""
            # Check descriptor for Token2 or accept any FIDO2 device with biometric
            product = getattr(dev.descriptor, "product_string", "") or ""
            if "token2" in product.lower() or "bio" in product.lower():
                return dev, ctap
            # If only one device is connected, use it (user explicitly ran this tool)
            devices = list(CtapHidDevice.list_devices())
            if len(devices) == 1:
                return dev, ctap
        except Exception:
            continue
    return None, None


def check_ctap_info(ctap: Ctap2) -> int:
    """Check CTAP2 capabilities. Returns number of failures."""
    failures = 0
    info = ctap.info

    # CTAP versions
    versions = info.versions
    print(f"  Versions      : {', '.join(versions)}")
    if "FIDO_2_1" in versions or "FIDO_2_1_PRE" in versions:
        print(ok("CTAP 2.1 supported"))
    elif "FIDO_2_0" in versions:
        print(ok("CTAP 2.0 supported"))
    else:
        print(fail("No FIDO2 support detected"))
        failures += 1

    # Extensions
    extensions = info.extensions or []
    print(f"  Extensions    : {', '.join(extensions) if extensions else 'none'}")
    if "hmac-secret" in extensions:
        print(ok("hmac-secret extension available"))
    else:
        print(warn("hmac-secret extension not available"))

    if "credProtect" in extensions:
        print(ok("credProtect extension available"))

    # Options
    options = info.options or {}
    print(f"  Options       : {', '.join(f'{k}={v}' for k, v in options.items())}")

    if options.get("rk"):
        print(ok("Resident keys (discoverable credentials) supported"))
    else:
        print(fail("Resident keys not supported"))
        failures += 1

    if options.get("uv"):
        print(ok("User verification (biometric) supported"))
    else:
        print(warn("User verification not reported as supported"))

    if options.get("clientPin"):
        print(ok("Client PIN supported"))

    if options.get("bioEnroll") is not None:
        print(ok("Biometric enrollment supported"))

    if options.get("alwaysUv"):
        print(ok("alwaysUv is enabled"))
    else:
        print(warn("alwaysUv is not enabled — user verification can be skipped by relying parties"))
        print("  Fix: fido2-manage -uvs -device 0")

    # Credential capacity
    max_creds = info.max_creds_in_list
    remaining = info.remaining_disc_creds
    if max_creds:
        print(f"  Max creds/list: {max_creds}")
    if remaining is not None:
        print(f"  Remaining slots: {remaining}")

    return failures


def check_pin_status(ctap: Ctap2) -> int:
    """Check if a PIN is configured. Returns number of failures."""
    options = ctap.info.options or {}
    if options.get("clientPin"):
        print(ok("PIN is set"))
        try:
            client_pin = ClientPin(ctap)
            retries = client_pin.get_pin_retries()
            print(f"  PIN retries remaining: {retries[0]}")
        except Exception:
            pass
        return 0
    else:
        print(fail("PIN is not set — configure one for full FIDO2 functionality"))
        print("  Set a PIN via your browser's security key settings or a FIDO2 management tool")
        return 1


def check_bio_enrollment(ctap: Ctap2) -> int:
    """Check biometric enrollment status. Returns number of failures."""
    options = ctap.info.options or {}

    if options.get("bioEnroll") is None and "bioEnroll" not in options:
        print(warn("Device does not report biometric enrollment capability"))
        return 0

    if not options.get("clientPin"):
        print(warn("Cannot check biometric enrollment — PIN must be set first"))
        return 1

    # We can't enumerate fingerprints without a PIN token, but we can check
    # if bioEnroll is true (fingerprints enrolled) or false (none enrolled)
    bio_enrolled = options.get("bioEnroll")
    if bio_enrolled is True:
        print(ok("Biometric data is enrolled"))
    elif bio_enrolled is False:
        print(fail("No biometric data enrolled — enroll fingerprints for passwordless auth"))
        print("  Enroll via your OS security key settings or Token2 management tool")
        return 1
    else:
        print(warn("Biometric enrollment status unknown"))

    # Check UV retries if available
    try:
        client_pin = ClientPin(ctap)
        uv_retries = client_pin.get_uv_retries()
        print(f"  UV (biometric) retries remaining: {uv_retries[0]}")
    except Exception:
        pass

    return 0


def get_gpg_card_status() -> tuple[dict[str, str], dict[str, str], str]:
    """Get key IDs and UIF from GPG card. Returns (key_ids, uif_settings, raw_output)."""
    code, out, err = run(["gpg", "--card-status"])
    if code != 0:
        return {}, {}, ""
    keys: dict[str, str] = {}
    patterns = {
        "sign": r"Signature key\s*\.+:\s*([0-9A-F ]{40,})",
        "encrypt": r"Encryption key\s*\.+:\s*([0-9A-F ]{40,})",
        "auth": r"Authentication key\s*:\s*([0-9A-F ]{40,})",
    }
    for slot, pattern in patterns.items():
        m = re.search(pattern, out, re.IGNORECASE)
        if m:
            fp = m.group(1).replace(" ", "").upper()
            if len(fp) >= 16 and not all(c == "0" for c in fp):
                keys[slot] = fp[-16:]
    # Parse UIF setting line: "UIF setting ......: Sign=off Decrypt=off Auth=off"
    uif: dict[str, str] = {}
    uif_match = re.search(r"UIF setting\s*\.+:\s*(.*)", out)
    if uif_match:
        uif_line = uif_match.group(1)
        for pair in uif_line.split():
            if "=" in pair:
                k, v = pair.split("=", 1)
                uif[k.lower()] = v.lower()
    return keys, uif, out


def get_ssh_agent_keys() -> list[dict]:
    """Get keys from ssh-agent. Returns list of {fingerprint, type, comment, line}."""
    code, out, _ = run(["ssh-add", "-l"])
    if code != 0 or not out.strip():
        return []
    keys = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 3:
            continue
        keys.append({
            "bits": parts[0],
            "fingerprint": parts[1],
            "comment": " ".join(parts[2:-1]) if len(parts) > 3 else parts[2],
            "type": parts[-1].strip("()") if parts else "",
            "is_sk": "sk-" in line.lower(),
            "line": line,
        })
    return keys


def get_signing_key_fingerprint(signing_key: str) -> Optional[str]:
    """Read an SSH public key file and return its fingerprint via ssh-keygen."""
    path = signing_key
    if path.startswith("~"):
        home = subprocess.check_output(["sh", "-c", "echo $HOME"], text=True).strip()
        path = path.replace("~", home, 1)
    # If it's a literal key string (starts with "ssh-" or "sk-"), write to temp
    if signing_key.startswith("ssh-") or signing_key.startswith("sk-") or signing_key.startswith("ecdsa-"):
        code, out, _ = run(["sh", "-c", f"echo '{signing_key}' | ssh-keygen -l -f -"])
        if code == 0 and out.strip():
            return out.split()[1] if len(out.split()) >= 2 else None
        return None
    # It's a file path
    code, out, _ = run(["ssh-keygen", "-l", "-f", path])
    if code == 0 and out.strip():
        return out.split()[1] if len(out.split()) >= 2 else None
    return None


def check_commit_signing_e2e() -> int:
    """
    End-to-end check: discover keys on device, check git config,
    verify the signing key is backed by the security key.
    """
    failures = 0

    # ── Discover what's available ───────────────────────────────────────────
    print(header("5. Available signing keys"))

    # GPG card keys
    card_keys, card_uif, _ = get_gpg_card_status()
    if card_keys:
        print(ok("OpenPGP card detected via gpg --card-status"))
        for slot, kid in card_keys.items():
            print(f"  {slot:10s}: {kid}")
    else:
        print(warn("No OpenPGP keys found on card (gpg --card-status)"))

    # SSH agent keys
    agent_keys = get_ssh_agent_keys()
    sk_keys = [k for k in agent_keys if k["is_sk"]]
    other_keys = [k for k in agent_keys if not k["is_sk"]]

    if sk_keys:
        print(ok(f"FIDO2 SSH key(s) in agent: {len(sk_keys)}"))
        for k in sk_keys:
            print(f"  {k['fingerprint']}  {k['comment']}  ({k['type']})")
    elif other_keys:
        print(ok(f"SSH key(s) in agent: {len(other_keys)} (none are FIDO2 sk type)"))
        for k in other_keys:
            print(f"  {k['fingerprint']}  {k['comment']}  ({k['type']})")
    else:
        code, _, _ = run(["ssh-add", "-l"])
        if code == 2:
            print(warn("SSH agent not running"))
        else:
            print(warn("No SSH keys loaded in agent"))

    if not card_keys and not agent_keys:
        print(fail("No signing keys found — neither on GPG card nor in SSH agent"))
        print("  Option A (GPG): move GPG subkeys to card via gpg --edit-key <id> → keytocard")
        print("  Option B (SSH): ssh-keygen -t ed25519-sk -O resident -O verify-required")
        return 1

    # ── Check git config ────────────────────────────────────────────────────
    print(header("6. Git commit signing config"))

    sign_commits = get_git_config("commit.gpgsign")
    if sign_commits and sign_commits.lower() in ("true", "1", "yes"):
        print(ok("commit.gpgsign = true"))
    else:
        print(fail("commit.gpgsign is not enabled"))
        print("  Fix: git config --global commit.gpgsign true")
        failures += 1

    signing_key = get_git_config("user.signingkey")
    if not signing_key:
        print(fail("user.signingkey is not set"))
        if card_keys:
            sign_id = card_keys.get("sign", list(card_keys.values())[0])
            print(f"  Suggested: git config --global user.signingkey {sign_id}")
        if sk_keys:
            print("  Or for SSH: git config --global gpg.format ssh")
            print("              git config --global user.signingkey ~/.ssh/id_ed25519_sk.pub")
        return failures + 1

    gpg_format = get_git_config("gpg.format")
    print(ok(f"gpg.format = {gpg_format or 'openpgp (default)'}"))
    print(ok(f"user.signingkey = {signing_key}"))

    # ── Cross-reference: does signing key match what's on the device? ──────
    print(header("7. Signing key verification"))

    if gpg_format == "ssh":
        # SSH signing — check key is in agent and is sk type
        key_fp = get_signing_key_fingerprint(signing_key)
        if key_fp:
            agent_match = [k for k in agent_keys if k["fingerprint"] == key_fp]
            if agent_match:
                k = agent_match[0]
                print(ok(f"Signing key is loaded in SSH agent: {k['comment']}"))
                if k["is_sk"]:
                    print(ok("Key is FIDO2-backed (sk type) — hardware-bound"))
                else:
                    print(warn("Key is loaded but NOT FIDO2-backed (not sk type)"))
            else:
                print(fail("Signing key not found in SSH agent"))
                print(f"  Key fingerprint: {key_fp}")
                print("  Load it: ssh-add -K  (for resident keys)")
                failures += 1
        else:
            print(warn(f"Could not read signing key to verify: {signing_key}"))
    else:
        # GPG signing — check key is on the card
        normalized = signing_key.lstrip("0x").lstrip("0X").upper()
        matched_slot = None
        for slot, card_id in card_keys.items():
            if card_id.endswith(normalized) or normalized.endswith(card_id):
                matched_slot = slot
                break
        if matched_slot:
            print(ok(f"Signing key matches card {matched_slot} slot — hardware-bound"))
        elif card_keys:
            print(fail("Signing key does NOT match any key on the card"))
            print(f"  Git key : {signing_key}")
            print(f"  Card keys: {', '.join(f'{s}={k}' for s, k in card_keys.items())}")
            failures += 1
        else:
            # No card keys but GPG key exists — check if it's at least in keyring
            code, out, _ = run(["gpg", "--list-keys", "--keyid-format", "long", signing_key])
            if code == 0:
                print(ok("Signing key found in GPG keyring"))
                print(warn("Could not verify key is on hardware (card not readable)"))
            else:
                print(fail(f"Signing key {signing_key} not found in GPG keyring"))
                failures += 1

    # ── UIF (touch policy) for OpenPGP ────────────────────────────────────
    if card_keys and card_uif:
        print(header("8. OpenPGP touch policy (UIF)"))
        uif_slots = {"sign": "Sign", "decrypt": "Decrypt", "auth": "Auth"}
        all_on = True
        for slot, label in uif_slots.items():
            policy = card_uif.get(slot)
            if policy is None:
                print(warn(f"{label:10s}: not reported"))
                all_on = False
            elif policy in ("on", "fixed", "cached", "cached-fixed"):
                print(ok(f"{label:10s}: touch required ({policy})"))
            else:
                print(fail(f"{label:10s}: touch NOT required ({policy})"))
                print(f"  Fix: gpg --card-edit → admin → uif {list(uif_slots).index(slot) + 1} on")
                all_on = False
                failures += 1
        if all_on:
            print(ok("All operations require physical touch"))

    # ── Test signature ─────────────────────────────────────────────────────
    if signing_key and not failures:
        print(header("9. Test signature"))
        if gpg_format == "ssh":
            print(warn("SSH test signature not implemented"))
        else:
            print("  Signing test data with GPG key — touch your key if prompted...")
            result = subprocess.run(
                ["gpg", "--local-user", signing_key, "--clearsign"],
                input="verify-test", capture_output=True, text=True,
            )
            code, out, err = result.returncode, result.stdout, result.stderr
            if code == 0:
                print(ok("Test signature successful — full signing pipeline works"))
            else:
                err_msg = err.strip().split("\n")[-1] if err.strip() else "unknown error"
                print(fail(f"Test signature failed: {err_msg}"))
                failures += 1

    return failures


def main() -> int:
    exit_code = 0

    print(header("=== Token2 PIN+ Bio3 FIDO2 Setup Verifier ==="))

    # ── 1. Device detection ─────────────────────────────────────────────────
    print(header("1. Device detection"))

    if not FIDO2_AVAILABLE:
        print(fail("python-fido2 library not installed"))
        print("  Install: pip install fido2")
        print("\nSkipping hardware checks, continuing with git/SSH checks...\n")
        ctap = None
    else:
        dev, ctap = find_token2_device()
        if ctap is None:
            print(fail("No FIDO2 security key detected — is it plugged in?"))
            print("\nSkipping hardware checks, continuing with git/SSH checks...\n")
        else:
            product = getattr(dev.descriptor, "product_string", "FIDO2 device") or "FIDO2 device"
            print(ok(f"Device found: {product}"))

    # ── 2. CTAP2 capabilities ───────────────────────────────────────────────
    if ctap:
        print(header("2. FIDO2/CTAP2 capabilities"))
        exit_code += check_ctap_info(ctap)

        # ── 3. PIN status ───────────────────────────────────────────────────
        print(header("3. PIN status"))
        exit_code += check_pin_status(ctap)

        # ── 4. Biometric enrollment ─────────────────────────────────────────
        print(header("4. Biometric enrollment"))
        exit_code += check_bio_enrollment(ctap)

    # ── 5–7. Signing keys, git config, and verification ───────────────────
    exit_code += check_commit_signing_e2e()

    # ── Summary ─────────────────────────────────────────────────────────────
    print(header("Summary"))
    if exit_code == 0:
        print(ok("All checks passed"))
    else:
        print(fail("One or more checks failed — review output above"))

    return min(exit_code, 1)


if __name__ == "__main__":
    sys.exit(main())
