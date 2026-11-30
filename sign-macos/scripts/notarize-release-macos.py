# /// script
# requires-python = ">=3.12"
# dependencies = ["boto3"]
#
# [tool.uv]
# no-build = true
# ///
"""Submit signed macOS executables to Apple's notarization service.

Apple scans software for malware and signing issues. On acceptance, it publishes
tickets that Gatekeeper can retrieve online when users run the binaries.
Standalone executables cannot have tickets stapled to them, so these releases
rely on that online lookup even when distributed in wheels or archives.

This script uploads all signed macOS targets and waits for Apple's result.
It authenticates to the Notary API using Azure Key Vault by default, or an
explicitly configured signer-service key, without exporting the private key.
"""

import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

NOTARY_URL = "https://appstoreconnect.apple.com/notary/v2/submissions"


def signer_signature(digest: bytes) -> bytes:
    """Use the pinned signer-client to authenticate, verify the key, and sign."""
    try:
        result = subprocess.run(
            [
                os.environ["SIGNER_CLIENT_PATH"],
                "--endpoint",
                os.environ["SIGNER_SERVICE_ENDPOINT"],
                "--purpose",
                os.environ["NOTARIZATION_SIGNER_SERVICE_PURPOSE"],
                "--key-id",
                os.environ["NOTARIZATION_SIGNER_SERVICE_KEY_ID"],
                "--spki-sha256",
                os.environ["NOTARIZATION_SIGNER_SERVICE_SPKI_SHA256"],
            ],
            input=digest,
            capture_output=True,
            check=True,
            timeout=35,
        )
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError("Signer-client request failed") from None
    if len(result.stdout) != 64:
        raise ValueError("Signer-client returned an invalid ES256 signature")
    return result.stdout


@dataclass(frozen=True, kw_only=True)
class NotarizationKey:
    """Apple account metadata and the selected remote signing backend."""

    # Versioned Azure Key Vault URL used for signing. Azure CLI authenticates
    # requests using the workflow's existing Azure login.
    url: str
    # App Store Connect identifiers used in the JWT header and claims.
    key_id: str
    issuer: str
    # When set, signer-service signs JWTs; Azure still supplies Apple account metadata.
    use_signer_client: bool = False


def base64url(value: bytes) -> str:
    """Encode a JWT component without padding."""
    return base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")


def azure_json(*arguments: str) -> dict:
    """Run an Azure CLI request without printing key-vault details to CI logs."""
    try:
        result = subprocess.run(
            ["az", *arguments, "--output", "json", "--only-show-errors"],
            check=True,
            capture_output=True,
            text=True,
        )
    except subprocess.CalledProcessError:
        raise RuntimeError("Azure Key Vault request failed") from None
    return json.loads(result.stdout)


def notarization_key() -> NotarizationKey:
    """Resolve Apple metadata, pinned to an exact version for signer-service."""
    vault = os.environ["AZURE_KEYVAULT_NAME"]
    name = os.environ["APPLE_NOTARIZATION_AKV_KEY_NAME"]
    backend = os.environ.get("APPLE_NOTARIZATION_BACKEND", "azure")
    if backend not in {"azure", "signer-service"}:
        raise ValueError("Invalid notarization backend")
    use_signer_client = backend == "signer-service"
    version = (
        os.environ["APPLE_NOTARIZATION_AKV_KEY_VERSION"].lower()
        if use_signer_client
        else ""
    )
    if use_signer_client and not re.fullmatch(r"[0-9a-f]{32}", version):
        raise ValueError("Notarization requires an exact Azure metadata key version")
    key = azure_json(
        "keyvault",
        "key",
        "show",
        "--vault-name",
        vault,
        "--name",
        name,
        *(("--version", version) if use_signer_client else ()),
        "--query",
        '{url:key.kid,key_id:tags."apple-key-id",issuer:tags."apple-issuer-id"}',
    )
    return NotarizationKey(
        url=key["url"],
        key_id=key["key_id"],
        issuer=key["issuer"],
        use_signer_client=use_signer_client,
    )


def apple_token(key: NotarizationKey) -> str:
    """Sign a short-lived Notary API token without exporting the Apple private key."""
    now = int(time.time())
    header = {"alg": "ES256", "kid": key.key_id, "typ": "JWT"}
    claims = {
        "iss": key.issuer,
        "iat": now,
        "exp": now + 15 * 60,
        "aud": "appstoreconnect-v1",
        "scope": ["/notary/v2"],
    }
    signing_input = ".".join(
        base64url(json.dumps(value, separators=(",", ":")).encode())
        for value in (header, claims)
    )
    digest = hashlib.sha256(signing_input.encode("ascii")).digest()
    if key.use_signer_client:
        signature = signer_signature(digest)
        return f"{signing_input}.{base64url(signature)}"
    signature = azure_json(
        "rest",
        "--method",
        "post",
        "--url",
        f"{key.url}/sign?api-version=7.4",
        "--resource",
        "https://vault.azure.net",
        "--headers",
        "Content-Type=application/json",
        "--body",
        json.dumps(
            {
                "alg": "ES256",
                "value": base64url(digest),
            }
        ),
    )
    if signature["kid"] != key.url:
        raise ValueError("Azure signed with an unexpected notarization key")
    if len(base64.urlsafe_b64decode(signature["value"] + "==")) != 64:
        raise ValueError("Azure returned an invalid ES256 signature")
    return f"{signing_input}.{signature['value']}"


def apple_json(token: str, suffix: str = "", body: dict | None = None) -> dict:
    """Send a JSON request to Apple's notary service."""
    request = urllib.request.Request(
        NOTARY_URL + suffix,
        data=json.dumps(body).encode() if body is not None else None,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
        method="POST" if body is not None else "GET",
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return json.load(response)
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"Apple Notary API returned HTTP {error.code}") from None


def notarize(signed: Path) -> None:
    """Submit all targets' signed binaries together and wait for Apple's acceptance."""
    key = notarization_key()
    with tempfile.TemporaryDirectory(dir=os.environ.get("RUNNER_TEMP")) as temporary:
        # Apple requires a supported container: ZIP, disk image, or signed flat
        # installer package. This ZIP is only for submission; distribution uses
        # the wheels and release archives assembled later.
        # https://developer.apple.com/documentation/security/customizing-the-notarization-workflow
        archive = Path(temporary) / "notarization.zip"
        with ZipFile(archive, "w", compression=ZIP_DEFLATED) as output:
            for target in sorted(signed.iterdir()):
                for path in sorted(target.rglob("*")):
                    if not path.is_file() or path == target / "certificate.pem":
                        continue
                    path.chmod(0o755)
                    output.write(path, path.relative_to(signed))

        # Include upload time in the budget so polling uses an unexpired token.
        deadline = time.monotonic() + 600
        token = apple_token(key)
        submission = apple_json(
            token,
            body={
                "submissionName": archive.name,
                "sha256": hashlib.sha256(archive.read_bytes()).hexdigest(),
            },
        )["data"]
        submission_id = submission["id"]
        upload = submission["attributes"]
        print(f"Uploading Apple notarization submission {submission_id}", flush=True)
        s3 = boto3.client(
            "s3",
            aws_access_key_id=upload["awsAccessKeyId"],
            aws_secret_access_key=upload["awsSecretAccessKey"],
            aws_session_token=upload["awsSessionToken"],
            config=Config(s3={"use_accelerate_endpoint": True}),
        )
        try:
            s3.upload_file(str(archive), upload["bucket"], upload["object"])
        except (BotoCoreError, ClientError):
            raise RuntimeError("Apple notarization upload failed") from None

        while True:
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Apple notarization timed out: {submission_id}")
            status = apple_json(token, f"/{submission_id}")["data"]["attributes"][
                "status"
            ]
            if status != "In Progress":
                log_url = apple_json(token, f"/{submission_id}/logs")["data"][
                    "attributes"
                ]["developerLogUrl"]
                if not log_url.startswith("https://"):
                    raise ValueError("Apple returned an invalid notarization log URL")
                with urllib.request.urlopen(log_url, timeout=60) as response:
                    log = json.load(response)
                for issue in log.get("issues") or []:
                    print(
                        f"Apple notarization {issue['severity']}: "
                        f"{issue['path']}: {issue['message']}",
                        file=sys.stderr,
                    )
                if status != "Accepted":
                    raise ValueError(f"Apple notarization {status}: {submission_id}")
                print(f"Apple notarization accepted: {submission_id}")
                return
            time.sleep(10)


def main() -> None:
    """Notarize the signed executables from the protected release job."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("signed", type=Path)
    args = parser.parse_args()
    try:
        notarize(args.signed)
    except (
        KeyError,
        OSError,
        TypeError,
        ValueError,
        RuntimeError,
        TimeoutError,
    ) as error:
        parser.exit(1, f"{error}\n")


if __name__ == "__main__":
    main()
