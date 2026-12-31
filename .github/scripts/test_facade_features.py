#!/usr/bin/env python3
# Licensed to the Apache Software Foundation (ASF) under one
# or more contributor license agreements.  See the NOTICE file
# distributed with this work for additional information
# regarding copyright ownership.  The ASF licenses this file
# to you under the Apache License, Version 2.0 (the
# "License"); you may not use this file except in compliance
# with the License.  You may obtain a copy of the License at
#
#   http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing,
# software distributed under the License is distributed on an
# "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
# KIND, either express or implied.  See the License for the
# specific language governing permissions and limitations
# under the License.

"""Build and behavior-test every facade service feature in isolation.

Each probe is a downstream package built with only the facade feature under
test. Each service runs in its own Cargo invocation, so feature resolution is
not unified with another service. With `default-crypto`, the probe exercises
the actual crypto operations selected by the facade mapping; without it, the
probe verifies that the service feature alone does not pull the crypto backend.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tomllib

from facade_features import NON_SERVICE_FEATURES, SERVICE_ALGORITHMS

ROOT = Path(__file__).resolve().parents[2]
FACADE_MANIFEST = ROOT / "reqsign/Cargo.toml"
RSA_FIXTURE = ROOT / "crypto/rustcrypto/tests/fixtures/rsa_pkcs8.pem"

PROBE_MAIN = r'''
#[cfg(feature = "default-crypto")]
use std::env;

#[cfg(feature = "default-crypto")]
use reqsign::{ErrorKind, rustcrypto};

#[cfg(feature = "default-crypto")]
const RSA_PKCS8: &[u8] = include_bytes!("rsa_pkcs8.pem");

#[cfg(feature = "default-crypto")]
fn check<T>(result: reqsign::Result<T>, enabled: bool, operation: &str) {
    match result {
        Ok(_) => assert!(enabled, "{operation} unexpectedly available"),
        Err(err) => {
            assert!(!enabled, "{operation} failed: {err}");
            assert_eq!(err.kind(), ErrorKind::ConfigInvalid);
        }
    }
}

#[cfg(feature = "default-crypto")]
fn main() {
    let service = env::var("REQSIGN_PROBE_SERVICE").expect("service name");
    let expected_raw = env::var("REQSIGN_PROBE_EXPECTED").expect("expected features");
    let expected: Vec<&str> = if expected_raw.is_empty() {
        Vec::new()
    } else {
        expected_raw.split(',').collect()
    };
    let provider = rustcrypto::default_provider();

    // The base provider includes SHA-1 and SHA-256 with their HMACs.
    provider.sha1(b"abc").expect("SHA-1 must always work");
    provider.sha256(b"abc").expect("SHA-256 must always work");
    provider
        .hmac_sha1(b"key", b"message")
        .expect("HMAC-SHA1 must always work");
    provider
        .hmac_sha256(b"key", b"message")
        .expect("HMAC-SHA256 must always work");
    provider.fill_random(&mut [0; 16]).expect("native randomness must always work");
    check(provider.hmac_sha512(b"key", b"message"), expected.contains(&"hmac-sha512"), "HMAC-SHA512");
    check(provider.rsa_pkcs1v15_sha256_sign(RSA_PKCS8, b"message"), expected.contains(&"rsa"), "RS256");
    check(provider.rsa_pss_sha256_sign(RSA_PKCS8, b"message"), expected.contains(&"rsa"), "PS256");
    check(provider.ecdsa_p256_sha256_sign(&[7; 32], b"message"), expected.contains(&"p256"), "ECDSA");
    check(provider.aes_gcm_encrypt(&[0; 16], &[0; 12], b"", b"message"), expected.contains(&"aes-gcm"), "AES-GCM");

    println!("{service}: ok ({expected_raw})");
}

#[cfg(not(feature = "default-crypto"))]
fn main() {
    println!("service alone builds without the crypto backend");
}
'''


def cargo(args: list[str], cwd: Path, target_dir: Path, env: dict | None = None) -> str:
    process_env = os.environ.copy()
    process_env["CARGO_TARGET_DIR"] = str(target_dir)
    if env:
        process_env.update(env)
    result = subprocess.run(
        ["cargo", *args],
        cwd=cwd,
        env=process_env,
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        print(result.stdout, file=sys.stderr)
        print(result.stderr, file=sys.stderr)
        raise subprocess.CalledProcessError(result.returncode, result.args)
    return result.stdout + result.stderr


def facade_features() -> dict[str, list[str]]:
    with FACADE_MANIFEST.open("rb") as file:
        return tomllib.load(file)["features"]


def service_features(features: dict[str, list[str]]) -> list[str]:
    names = sorted(set(features) - NON_SERVICE_FEATURES)
    missing = sorted(set(names) - set(SERVICE_ALGORITHMS))
    extra = sorted(set(SERVICE_ALGORITHMS) - set(names))
    assert not missing, f"add algorithm expectations for new facade features: {missing}"
    assert not extra, f"remove algorithm expectations for removed features: {extra}"
    return names


def expected_algorithms(name: str) -> set[str]:
    if name == "full":
        algorithms: set[str] = set()
        for mapping in SERVICE_ALGORITHMS.values():
            algorithms.update(mapping)
        return algorithms
    return SERVICE_ALGORITHMS[name]


def write_probe(probe: Path, features: dict[str, list[str]]) -> None:
    (probe / "src").mkdir(parents=True)
    shutil.copyfile(RSA_FIXTURE, probe / "src/rsa_pkcs8.pem")
    (probe / "src/main.rs").write_text(PROBE_MAIN)

    forwarded = []
    for name in sorted(features):
        if name == "default":
            continue
        forwarded.append(f'"{name}" = ["reqsign/{name}"]')
    manifest = f'''[package]
name = "reqsign-facade-feature-probe"
version = "0.0.0"
edition = "2024"
publish = false

[dependencies]
reqsign = {{ path = "{ROOT / "reqsign"}", default-features = false }}

[features]
default = []
{os.linesep.join(forwarded)}
'''
    (probe / "Cargo.toml").write_text(manifest)


def run_probe(
    probe: Path,
    target_dir: Path,
    service: str,
    expected: set[str],
) -> None:
    def dependencies(features: str) -> set[str]:
        tree = cargo(
            [
                "tree",
                "--no-default-features",
                "--features",
                features,
                "--edges",
                "normal",
                "--prefix",
                "none",
            ],
            cwd=probe,
            target_dir=target_dir,
        )
        return {line.partition(" ")[0] for line in tree.splitlines()}

    expected_text = ",".join(sorted(expected))

    cargo(
        [
            "run",
            "--quiet",
            "--no-default-features",
            "--features",
            f"default-crypto,{service}",
        ],
        cwd=probe,
        target_dir=target_dir,
        env={
            "REQSIGN_PROBE_SERVICE": service,
            "REQSIGN_PROBE_EXPECTED": expected_text,
        },
    )

    packages = dependencies(f"default-crypto,{service}")
    assert "md-5" not in packages, (
        f"unexpected md-5 dependency selection for default-crypto,{service}"
    )

    cargo(
        ["check", "--quiet", "--no-default-features", "--features", service],
        cwd=probe,
        target_dir=target_dir,
    )
    leaked = dependencies(service) & {
        "reqsign-crypto-rustcrypto",
        "md-5",
        "rsa",
        "p256",
        "aes-gcm",
    }
    assert not leaked, f"{service} alone pulled crypto dependencies: {leaked}"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--service",
        action="append",
        help="probe only this facade feature (repeatable; default: all)",
    )
    args = parser.parse_args(argv[1:])

    features = facade_features()
    services = service_features(features)
    if args.service:
        unknown = sorted(set(args.service) - set(services) - {"full"})
        assert not unknown, f"unknown facade features: {unknown}"
        selected = args.service
    else:
        selected = services + ["full"]

    with tempfile.TemporaryDirectory(prefix="reqsign-facade-features-") as temp:
        temp_path = Path(temp)
        probe = temp_path / "probe"
        target_dir = temp_path / "target"
        write_probe(probe, features)
        for service in selected:
            print(f"probing {service}...", flush=True)
            run_probe(probe, target_dir, service, expected_algorithms(service))
    print("all facade service features are isolated and mapped correctly")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
