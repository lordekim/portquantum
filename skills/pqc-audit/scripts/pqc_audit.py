#!/usr/bin/env python3
"""
PortQuantum Cryptographic Auditor & CycloneDX 1.6 CBOM Generator.

Zero-dependency static scanner that discovers quantum-vulnerable classical
cryptography (Shor-vulnerable asymmetric primitives, Grover-weakened symmetric
ciphers/hashes, pre-FIPS draft PQC identifiers, legacy TLS/SSH/JWT configs) as
well as quantum-safe NIST PQC primitives across source code and infrastructure
configurations.

Usage:
    python scripts/pqc_audit.py <target_path> \
        --cbom pqc-cbom.cdx.json \
        --report pqc-migration-report.md \
        --fail-on high
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import ssl
import sys
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

SCAN_EXTENSIONS = {
    # Source code
    ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs",
    ".go", ".rs", ".java", ".kt", ".kts", ".scala",
    ".cs", ".fs", ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp",
    ".rb", ".php", ".swift", ".m", ".mm", ".dart", ".ex", ".exs",
    # Configs, Schemas & IaC
    ".conf", ".cnf", ".cfg", ".ini", ".nginx", ".haproxy",
    ".yaml", ".yml", ".toml", ".json", ".tf", ".hcl", ".xml",
    ".properties", ".env", ".sh", ".ps1", ".sql", ".prisma",
    # Public key / certificate metadata headers
    ".pem", ".crt", ".cer", ".pub",
}

SCAN_FILENAMES = {
    "Dockerfile", "Caddyfile", "Makefile", "sshd_config", "ssh_config",
    "openssl.cnf", "nginx.conf", "haproxy.cfg", "Cargo.toml", "go.mod",
    "package.json", "requirements.txt", "pyproject.toml", "pom.xml",
}

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "venv", ".venv", "env",
    "__pycache__", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "dist", "build", "out", "target", "vendor", ".next", ".nuxt",
    "coverage", ".idea", ".vscode", "bin", "obj",
    # Installed AI agent skill / customization folders inside target workspaces
    ".agents", "_agents", ".agent", "_agent", ".claude", ".gemini", ".codex", ".cursor",
}

IGNORE_MARKER_RE = re.compile(r"(?:pqc-audit|portquantum)\s*:\s*ignore", re.IGNORECASE)
PQC_KEM_RE = re.compile(
    r"(?:ml[-_]?kem|mlkem|sntrup761|hqc[-_]?\d+)",
    re.IGNORECASE,
)
PQC_SIG_RE = re.compile(
    r"(?:ml[-_]?dsa|mldsa|slh[-_]?dsa|slhdsa|fn[-_]?dsa)",
    re.IGNORECASE,
)
HYBRID_WINDOW_LINES = 35

SEVERITY_RANK = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "SAFE": 0,
}


@dataclass(frozen=True)
class CryptoRule:
    rule_id: str
    name: str
    algorithm_family: str
    primitive: str  # kem, pke, signature, kex, aead, block-cipher, stream-cipher, hash, protocol
    severity: str   # CRITICAL, HIGH, MEDIUM, SAFE
    hndl_exposure: bool
    quantum_level: int  # NIST quantum security category (0 = vulnerable, 1..5 = PQC safe)
    pattern: re.Pattern[str]
    replacement: str
    rationale: str
    require_no_pqc_on_line: bool = False


@dataclass
class Finding:
    rule_id: str
    name: str
    algorithm_family: str
    primitive: str
    severity: str
    hndl_exposure: bool
    quantum_level: int
    file: str
    line: int
    snippet: str
    replacement: str
    rationale: str


RULES: List[CryptoRule] = [
    # --- CRITICAL: HNDL Key Exchange & Asymmetric Encryption (Shor-broken) ---
    CryptoRule(
        rule_id="PQC-ASYM-001",
        name="RSA Key Generation / Encryption (Shor-Vulnerable)",
        algorithm_family="RSA",
        primitive="pke",
        severity="CRITICAL",
        hndl_exposure=True,
        quantum_level=0,
        pattern=re.compile(
            r"\b(?:rsa\.generate_private_key|RSA\.generate|RSA\.Create|RSACryptoServiceProvider|"
            r"crypto/rsa|rsa\.GenerateKey|RSA_OAEP|RSA-OAEP|PKCS1_OAEP|PKCS1v15|"
            r"RSA/ECB/OAEP\w*|generateKeyPair(?:Sync)?\s*\(\s*['\"]rsa['\"]|"
            r"EVP_PKEY_RSA|BEGIN RSA (?:PUBLIC|PRIVATE) KEY)\b"
        ),
        replacement="Hybrid X25519 + ML-KEM-768 (FIPS 203) + HKDF-SHA-384 + AES-256-GCM (KEM-DEM envelope)",
        rationale="Shor's algorithm breaks RSA at all key sizes; encrypted traffic/blobs are exposed to Harvest-Now-Decrypt-Later (HNDL).",
    ),
    CryptoRule(
        rule_id="PQC-ASYM-002",
        name="Classical Diffie-Hellman / FFDHE Key Exchange",
        algorithm_family="DH",
        primitive="kex",
        severity="CRITICAL",
        hndl_exposure=True,
        quantum_level=0,
        pattern=re.compile(
            r"\b(?:dh\.generate_parameters|dh\.generate_private_key|createDiffieHellman|"
            r"DiffieHellmanGroup|EVP_PKEY_DH|diffie-hellman-group[\w-]+| ssl_dhparam)\b"
        ),
        replacement="X25519MLKEM768 (TLS 1.3), mlkem768x25519-sha256 (SSH), or Hybrid ML-KEM-768",
        rationale="Finite-field Diffie-Hellman is broken by Shor's discrete-logarithm algorithm, exposing recorded sessions to HNDL decryption.",
    ),
    CryptoRule(
        rule_id="PQC-ASYM-003",
        name="Standalone Classical ECDH / X25519 Key Exchange",
        algorithm_family="ECDH",
        primitive="kex",
        severity="CRITICAL",
        hndl_exposure=True,
        quantum_level=0,
        pattern=re.compile(
            r"\b(?:X25519PrivateKey|x25519\.getSharedSecret|ecdh\.X25519\(\)|ecdh\.P256\(\)|"
            r"ecdh\.P384\(\)|ECDiffieHellman\w*|createECDH\s*\(|ec\.ECDH\s*\(|"
            r"KeyAgreement\.getInstance\s*\(\s*['\"](?:ECDH|X25519|X448)['\"]|"
            r"nacl\.box|crypto_box_easy|curve25519-sha256)\b"
        ),
        replacement="Hybrid X25519 + ML-KEM-768 (X25519MLKEM768 / mlkem768x25519-sha256)",
        rationale="Standalone elliptic-curve key agreement (X25519, P-256, P-384) is broken by Shor's algorithm unless hybridized with ML-KEM.",
        require_no_pqc_on_line=True,
    ),
    CryptoRule(
        rule_id="PQC-DRAFT-001",
        name="Pre-Standardization Draft PQC Identifier (Kyber / Dilithium)",
        algorithm_family="Pre-FIPS-PQC",
        primitive="kem",
        severity="CRITICAL",
        hndl_exposure=False,
        quantum_level=0,
        pattern=re.compile(
            r"\b(?:Kyber512|Kyber768|Kyber1024|CRYSTALS-Kyber|x25519_kyber768|"
            r"X25519Kyber768Draft00|Dilithium2|Dilithium3|Dilithium5|CRYSTALS-Dilithium)\b",
            re.IGNORECASE,
        ),
        replacement="Final NIST FIPS 203 (ML-KEM-512/768/1024, X25519MLKEM768) and FIPS 204 (ML-DSA-44/65/87)",
        rationale="Round-3 Kyber and Dilithium drafts are wire-incompatible with finalized FIPS 203/204 standards and are being removed from TLS/crypto stacks.",
    ),
    CryptoRule(
        rule_id="PQC-SYM-001",
        name="Classically Broken Cipher (DES / 3DES / RC4)",
        algorithm_family="Legacy-Cipher",
        primitive="block-cipher",
        severity="CRITICAL",
        hndl_exposure=True,
        quantum_level=0,
        pattern=re.compile(
            r"\b(?:TripleDES|DESede|3DES|ARC4|RC4|Blowfish|Cipher\.DES|DES\.new|ARC4\.new)\b"
        ),
        replacement="AES-256-GCM or ChaCha20-Poly1305 (256-bit key)",
        rationale="64-bit block and legacy stream ciphers are broken even against classical adversaries.",
    ),
    CryptoRule(
        rule_id="PQC-HASH-001",
        name="Broken Cryptographic Digest (MD5 / SHA-1)",
        algorithm_family="MD5/SHA-1",
        primitive="hash",
        severity="CRITICAL",
        hndl_exposure=False,
        quantum_level=0,
        pattern=re.compile(
            r"\b(?:hashlib\.md5|hashlib\.sha1|hashes\.MD5|hashes\.SHA1|"
            r"createHash\s*\(\s*['\"](?:md5|sha1|sha-1)['\"]|"
            r"MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-1|SHA1)['\"]|"
            r"crypto/md5|crypto/sha1|MD5\.Create|SHA1\.Create|hmac-sha1(?:-96)?)\b"
        ),
        replacement="SHA-384, SHA-512, or SHA3-256 (or Argon2id for passwords)",
        rationale="MD5 and SHA-1 suffer practical classical collision attacks and fall far below post-quantum security margins.",
    ),
    # --- HIGH: Digital Signatures, PKI, JWTs & 128-bit Symmetric Ciphers ---
    CryptoRule(
        rule_id="PQC-SIG-001",
        name="Classical ECDSA / EdDSA / DSA Digital Signature",
        algorithm_family="ECC-Signature",
        primitive="signature",
        severity="HIGH",
        hndl_exposure=False,
        quantum_level=0,
        pattern=re.compile(
            r"\b(?:ec\.ECDSA|Ed25519PrivateKey|Ed448PrivateKey|ed25519\.sign|"
            r"crypto/ecdsa|crypto/ed25519|ecdsa\.GenerateKey|ed25519\.GenerateKey|"
            r"ECDsa\.Create|DSA\.Create|SHA256withECDSA|SHA384withECDSA|SHA256withRSA|"
            r"SECP256R1|SECP384R1|SECP256K1|BEGIN EC PRIVATE KEY|BEGIN DSA PRIVATE KEY)\b"
        ),
        replacement="Composite/Dual ML-DSA-65 + Ed25519/ECDSA-P256, or pure ML-DSA-65 / ML-DSA-87 (FIPS 204)",
        rationale="Shor's algorithm recovers ECDSA/Ed25519/DSA private keys from public keys, enabling active impersonation and token/cert forgery.",
        require_no_pqc_on_line=True,
    ),
    CryptoRule(
        rule_id="PQC-JWT-001",
        name="Quantum-Vulnerable JOSE / JWT Signing Algorithm",
        algorithm_family="JOSE-Classical",
        primitive="signature",
        severity="HIGH",
        hndl_exposure=False,
        quantum_level=0,
        pattern=re.compile(
            r"(?:['\"](?:RS256|RS384|RS512|PS256|PS384|PS512|ES256|ES256K|ES384|ES512|EdDSA)['\"])"
        ),
        replacement="ML-DSA-65 (or Composite ML-DSA-65+ES256 / Ed25519); note ~4.7 KB JWT size exceeds 4 KB browser cookies",
        rationale="Classical asymmetric JWS algorithms are forgeable by a CRQC; plan JWKS rotation and HTTP header/cookie size adjustments.",
    ),
    CryptoRule(
        rule_id="PQC-SYM-002",
        name="128-Bit Symmetric Encryption (Grover-Halved Margin)",
        algorithm_family="AES-128",
        primitive="aead",
        severity="HIGH",
        hndl_exposure=True,
        quantum_level=0,
        pattern=re.compile(
            r"\b(?:AES-?128-(?:GCM|CBC|CTR|CCM|SHA256)|aes-?128-(?:gcm|cbc|ctr)|"
            r"TLS_AES_128_GCM_SHA256|AES_128_GCM|bit_length\s*=\s*128)\b",
            re.IGNORECASE,
        ),
        replacement="AES-256-GCM (TLS_AES_256_GCM_SHA384) or ChaCha20-Poly1305 (256-bit key)",
        rationale="Grover's algorithm reduces 128-bit symmetric keys to an effective 64-bit quantum security ceiling; CNSA 2.0 mandates 256-bit keys.",
    ),
    CryptoRule(
        rule_id="PQC-PROTO-001",
        name="Legacy TLS Protocol Version (< TLS 1.3)",
        algorithm_family="Legacy-TLS",
        primitive="protocol",
        severity="HIGH",
        hndl_exposure=True,
        quantum_level=0,
        pattern=re.compile(
            r"\b(?:TLSv1(?:\.[012]\b|(?!\.\d)\b)|TLSv1_[012]\b|"
            r"PROTOCOL_TLSv1(?:_[12])?\b|VersionTLS1[012]\b|SslProtocols\.Tls1[12]?\b)"
        ),
        replacement="TLS 1.3 exclusively (with X25519MLKEM768 / SecP256r1MLKEM768 hybrid key shares)",
        rationale="Post-quantum hybrid key exchange (X25519MLKEM768) is standardized strictly for TLS 1.3+; TLS 1.2 negotiations fall back to classical ECDHE/RSA.",
    ),
    # --- MEDIUM: Operational & Agility Pitfalls ---
    CryptoRule(
        rule_id="PQC-SYM-003",
        name="Unauthenticated Block Cipher Mode (CBC / ECB)",
        algorithm_family="AES-CBC/ECB",
        primitive="block-cipher",
        severity="MEDIUM",
        hndl_exposure=False,
        quantum_level=1,
        pattern=re.compile(
            r"\b(?:AES-256-(?:CBC|ECB)|aes-256-(?:cbc|ecb)|AES/CBC/\w+|AES/ECB/\w+|modes\.CBC|modes\.ECB)\b"
        ),
        replacement="AES-256-GCM or XChaCha20-Poly1305 authenticated encryption (AEAD)",
        rationale="Unauthenticated modes risk padding-oracle and ciphertext-malleability flaws during KEM-DEM refactoring.",
    ),
    CryptoRule(
        rule_id="PQC-SIG-002",
        name="Stateful Hash-Based Signature in Application Code (LMS / XMSS)",
        algorithm_family="LMS/XMSS",
        primitive="signature",
        severity="MEDIUM",
        hndl_exposure=False,
        quantum_level=3,
        pattern=re.compile(r"\b(?:XMSS|XMSSMT|HSS_LMS|LMS_SHA256)\b"),
        replacement="Stateless ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) unless signing state is hardware-locked in an HSM",
        rationale="Reusing a single LMS/XMSS state index (e.g., container rollback/fork) compromises the private key.",
    ),
    CryptoRule(
        rule_id="PQC-SCHEMA-001",
        name="Narrow Database Column for Cryptographic Key or Signature (< 2048 chars)",
        algorithm_family="Schema-Size-Constraint",
        primitive="schema",
        severity="HIGH",
        hndl_exposure=False,
        quantum_level=0,
        pattern=re.compile(
            r"\b\w*(?:public_key|pubkey|encapsulation_key|verify_key|signature)\w*\s+"
            r"(?:VARCHAR|NVARCHAR|CHAR|character varying)\s*\(\s*(?:[1-9]\d{0,2}|1\d{3})\s*\)",
            re.IGNORECASE,
        ),
        replacement="BYTEA / BLOB or TEXT (ML-KEM-768 keys are 1,184 B; ML-DSA-65 signatures are 3,309 B / 4,412 Base64 chars)",
        rationale="Narrow VARCHAR columns silently truncate or reject 1.2-4.6 KB Post-Quantum keys and signatures.",
    ),
    # --- SAFE: Positive Inventory of NIST PQC & Post-Grover Primitives for CBOM ---
    CryptoRule(
        rule_id="PQC-SAFE-KEM",
        name="NIST FIPS 203 ML-KEM / Hybrid PQC Key Establishment",
        algorithm_family="ML-KEM",
        primitive="kem",
        severity="SAFE",
        hndl_exposure=False,
        quantum_level=3,
        pattern=re.compile(
            r"\b(?:ML-KEM-(?:512|768|1024)|MLKEM(?:512|768|1024)\w*|ml_kem(?:512|768|1024)|"
            r"crypto/mlkem|X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|"
            r"mlkem768x25519-sha256)\b"
        ),
        replacement="None (Quantum-Safe)",
        rationale="Conforms to NIST FIPS 203 / NIST IR 8547 quantum-resistant key establishment.",
    ),
    CryptoRule(
        rule_id="PQC-SAFE-DSA",
        name="NIST FIPS 204 ML-DSA Digital Signature",
        algorithm_family="ML-DSA",
        primitive="signature",
        severity="SAFE",
        hndl_exposure=False,
        quantum_level=3,
        pattern=re.compile(
            r"\b(?:ML-DSA-(?:44|65|87)|MLDSA(?:44|65|87)\w*|ml_dsa(?:44|65|87)|mldsa(?:44|65|87))\b"
        ),
        replacement="None (Quantum-Safe)",
        rationale="Conforms to NIST FIPS 204 module-lattice digital signature standard.",
    ),
    CryptoRule(
        rule_id="PQC-SAFE-SLH",
        name="NIST FIPS 205 SLH-DSA / FIPS 206 FN-DSA Signature",
        algorithm_family="SLH-DSA/FN-DSA",
        primitive="signature",
        severity="SAFE",
        hndl_exposure=False,
        quantum_level=3,
        pattern=re.compile(
            r"\b(?:SLH-DSA-[\w-]+|slh_dsa_[\w]+|SlhDsa\w*|FN-DSA-(?:512|1024))\b"
        ),
        replacement="None (Quantum-Safe)",
        rationale="Conforms to NIST FIPS 205 (stateless hash-based) or FIPS 206 (compact lattice) signature standard.",
    ),
    CryptoRule(
        rule_id="PQC-SAFE-SYM",
        name="Quantum-Safe 256-Bit AEAD & Strong Hash (AES-256-GCM / ChaCha20 / SHA-384+)",
        algorithm_family="AES-256/SHA-384+",
        primitive="aead",
        severity="SAFE",
        hndl_exposure=False,
        quantum_level=3,
        pattern=re.compile(
            r"\b(?:AES-256-GCM|aes-256-gcm|TLS_AES_256_GCM_SHA384|AESGCM\b|"
            r"ChaCha20-Poly1305|chacha20-poly1305|XChaCha20-Poly1305|"
            r"SHA-384|SHA384|sha384|SHA-512|SHA512|SHA3-256|SHA3-384|SHA3-512)\b"
        ),
        replacement="None (Quantum-Safe)",
        rationale="Maintains >=128-bit post-Grover security strength.",
    ),
]


@dataclass
class AuditSummary:
    scanned_files: int = 0
    openssl_runtime: str = ""
    openssl_pqc_ready: bool = False
    counts: Dict[str, int] = field(default_factory=lambda: {
        "CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "SAFE": 0
    })
    hndl_findings: int = 0
    findings: List[Finding] = field(default_factory=list)


def detect_openssl_pqc_status() -> Tuple[str, bool]:
    version_text = getattr(ssl, "OPENSSL_VERSION", "Unknown")
    m = re.search(r"OpenSSL\s+(\d+)\.(\d+)\.(\d+)", version_text)
    if not m:
        return version_text, False
    major, minor = int(m.group(1)), int(m.group(2))
    is_ready = (major > 3) or (major == 3 and minor >= 5)
    return version_text, is_ready


def iter_scannable_files(root: Path, exclude_self: Optional[Path]) -> Iterable[Path]:
    if root.is_file():
        yield root
        return

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        base = Path(dirpath)
        for fname in sorted(filenames):
            fpath = base / fname
            if exclude_self and (fpath.resolve() == exclude_self or fname == "pqc_audit.py"):
                continue
            lower_name = fname.lower()
            if lower_name.endswith(".cdx.json") or lower_name == "pqc-migration-report.md":
                continue
            if fname in SCAN_FILENAMES or fpath.suffix.lower() in SCAN_EXTENSIONS:
                try:
                    if fpath.stat().st_size <= 2 * 1024 * 1024:  # Skip blobs > 2 MB
                        yield fpath
                except OSError:
                    continue


def redact_if_private_key(line: str, is_key_file: bool) -> str:
    stripped = line.strip()
    if is_key_file and not stripped.startswith("-----BEGIN "):
        return "[REDACTED KEY MATERIAL]"
    if len(stripped) > 140:
        return stripped[:137] + "..."
    return stripped


def scan_workspace(target: Path, include_self: bool = False) -> AuditSummary:
    summary = AuditSummary()
    summary.openssl_runtime, summary.openssl_pqc_ready = detect_openssl_pqc_status()
    self_path = None if include_self else Path(__file__).resolve()
    root = target.resolve()

    for fpath in iter_scannable_files(root, self_path):
        try:
            text = fpath.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue

        summary.scanned_files += 1
        rel_path = (
            fpath.name if root.is_file() else fpath.relative_to(root).as_posix()
        )
        is_key_file = fpath.suffix.lower() in {".pem", ".crt", ".cer", ".pub"}

        lines = text.splitlines()
        for idx, raw_line in enumerate(lines):
            lineno = idx + 1
            if is_key_file and "-----BEGIN " not in raw_line:
                continue
            if IGNORE_MARKER_RE.search(raw_line):
                continue

            win_start = max(0, idx - HYBRID_WINDOW_LINES)
            win_end = min(len(lines), idx + HYBRID_WINDOW_LINES + 1)
            window_text: Optional[str] = None

            for rule in RULES:
                if rule.require_no_pqc_on_line:
                    if window_text is None:
                        window_text = "\n".join(lines[win_start:win_end])
                    partner_re = PQC_KEM_RE if rule.primitive in {"kex", "kem", "pke"} else PQC_SIG_RE
                    if partner_re.search(window_text):
                        continue
                if rule.pattern.search(raw_line):
                    finding = Finding(
                        rule_id=rule.rule_id,
                        name=rule.name,
                        algorithm_family=rule.algorithm_family,
                        primitive=rule.primitive,
                        severity=rule.severity,
                        hndl_exposure=rule.hndl_exposure,
                        quantum_level=rule.quantum_level,
                        file=rel_path,
                        line=lineno,
                        snippet=redact_if_private_key(raw_line, is_key_file),
                        replacement=rule.replacement,
                        rationale=rule.rationale,
                    )
                    summary.findings.append(finding)
                    summary.counts[rule.severity] = summary.counts.get(rule.severity, 0) + 1
                    if rule.hndl_exposure and rule.severity != "SAFE":
                        summary.hndl_findings += 1

    summary.findings.sort(
        key=lambda f: (-SEVERITY_RANK.get(f.severity, 0), not f.hndl_exposure, f.file, f.line)
    )
    return summary


def build_cyclonedx_cbom(target_name: str, summary: AuditSummary) -> Dict[str, object]:
    """Build a CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON document."""
    grouped: Dict[str, List[Finding]] = {}
    for f in summary.findings:
        grouped.setdefault(f.rule_id, []).append(f)

    components = []
    vulnerabilities = []

    for rule_id, items in grouped.items():
        sample = items[0]
        bom_ref = f"crypto-{rule_id.lower()}"
        occurrences = [
            {"location": item.file, "line": item.line, "additionalContext": item.snippet}
            for item in items[:100]
        ]
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": bom_ref,
            "name": sample.algorithm_family,
            "description": sample.name,
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {
                    "primitive": sample.primitive,
                    "nistQuantumSecurityLevel": sample.quantum_level,
                },
            },
            "evidence": {
                "occurrences": occurrences,
            },
        })

        if sample.severity != "SAFE":
            vulnerabilities.append({
                "id": rule_id,
                "source": {"name": "PortQuantum-PQC-Audit"},
                "ratings": [
                    {
                        "severity": sample.severity.lower(),
                        "method": "other",
                    }
                ],
                "description": sample.rationale,
                "recommendation": sample.replacement,
                "affects": [{"ref": bom_ref}],
            })

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "portquantum-pqc-audit",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": target_name,
            },
        },
        "components": components,
        "vulnerabilities": vulnerabilities,
    }


def render_markdown_report(target_name: str, summary: AuditSummary) -> str:
    lines: List[str] = [
        f"# Post-Quantum Cryptography (PQC) Migration Report: `{target_name}`",
        "",
        "## Executive Summary",
        "",
        f"- **Files Scanned**: {summary.scanned_files}",
        f"- **Local Python OpenSSL Runtime**: `{summary.openssl_runtime}` "
        f"({'Native OpenSSL 3.5+ PQC Ready' if summary.openssl_pqc_ready else 'Pre-3.5 OpenSSL — upgrade to OpenSSL 3.5+ for native ML-KEM/ML-DSA TLS'})",
        f"- **Critical Findings (HNDL / Broken)**: **{summary.counts.get('CRITICAL', 0)}**",
        f"- **High Findings (Signatures / 128-bit Symmetric / Legacy TLS)**: **{summary.counts.get('HIGH', 0)}**",
        f"- **Medium Findings (Mode / Stateful Hash Agility)**: **{summary.counts.get('MEDIUM', 0)}**",
        f"- **Harvest-Now-Decrypt-Later (HNDL) Exposures**: **{summary.hndl_findings}**",
        f"- **Quantum-Safe Primitives Inventoried**: **{summary.counts.get('SAFE', 0)}**",
        "",
    ]

    risks = [f for f in summary.findings if f.severity != "SAFE"]
    safes = [f for f in summary.findings if f.severity == "SAFE"]

    if not risks:
        lines.extend([
            "## Findings",
            "",
            "No quantum-vulnerable cryptographic primitives were detected.",
            "",
        ])
    else:
        lines.extend([
            "## Quantum-Vulnerable Findings (Prioritized)",
            "",
            "| Severity | HNDL | Location | Detected Pattern | Recommended Quantum-Safe Target |",
            "| :--- | :---: | :--- | :--- | :--- |",
        ])
        for f in risks:
            hndl_badge = "YES (P0)" if f.hndl_exposure else "No"
            safe_snip = f.snippet.replace("|", "\\|").replace("`", "'")
            lines.append(
                f"| **{f.severity}** | {hndl_badge} | `{f.file}:{f.line}` | `{safe_snip}` | {f.replacement} |"
            )
        lines.append("")

    if safes:
        lines.extend([
            "## Verified Quantum-Safe Inventory",
            "",
            "| Rule | Algorithm Family | Location | Evidence |",
            "| :--- | :--- | :--- | :--- |",
        ])
        for f in safes[:50]:
            safe_snip = f.snippet.replace("|", "\\|").replace("`", "'")
            lines.append(f"| `{f.rule_id}` | {f.algorithm_family} | `{f.file}:{f.line}` | `{safe_snip}` |")
        lines.append("")

    return "\n".join(lines)


def print_console_summary(target_name: str, summary: AuditSummary) -> None:
    print(f"=== PortQuantum PQC Audit: {target_name} ===")
    print(f"Scanned files        : {summary.scanned_files}")
    status = "READY (OpenSSL 3.5+)" if summary.openssl_pqc_ready else "UPGRADE RECOMMENDED (< OpenSSL 3.5)"
    print(f"Python stdlib ssl    : {summary.openssl_runtime} [{status}]")
    print(
        f"Findings             : CRITICAL={summary.counts['CRITICAL']} | "
        f"HIGH={summary.counts['HIGH']} | MEDIUM={summary.counts['MEDIUM']} | "
        f"QUANTUM_SAFE={summary.counts['SAFE']}"
    )
    print(f"HNDL P0 exposures    : {summary.hndl_findings}")

    risks = [f for f in summary.findings if f.severity != "SAFE"]
    if risks:
        print("\nTop Migration Priorities:")
        for f in risks[:25]:
            hndl_tag = " [HNDL-P0]" if f.hndl_exposure else ""
            print(f"  [{f.severity}]{hndl_tag} {f.file}:{f.line} ({f.rule_id}: {f.algorithm_family})")
            print(f"      Code   : {f.snippet}")
            print(f"      Migrate: {f.replacement}")
        if len(risks) > 25:
            print(f"\n  ... and {len(risks) - 25} additional finding(s). Use --report or --cbom for the full inventory.")
    else:
        print("\nAll scanned files are clear of flagged quantum-vulnerable primitives.")


def should_fail(summary: AuditSummary, threshold: str) -> bool:
    if threshold == "none":
        return False
    min_rank = SEVERITY_RANK[threshold.upper()]
    return any(
        SEVERITY_RANK.get(f.severity, 0) >= min_rank
        for f in summary.findings
        if f.severity != "SAFE"
    )


def parse_args(argv: Optional[Sequence[str]] = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Scan a project for quantum-vulnerable cryptography and emit a CycloneDX 1.6 CBOM."
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=".",
        help="Target project directory or file to scan (default: current directory).",
    )
    parser.add_argument(
        "--cbom",
        metavar="FILE",
        help="Write CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) JSON to FILE.",
    )
    parser.add_argument(
        "--report",
        metavar="FILE",
        help="Write prioritized Markdown PQC migration report to FILE.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print machine-readable JSON findings to stdout instead of human summary.",
    )
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "none"],
        default="none",
        help="Exit with status code 1 if findings at or above this severity exist (default: none).",
    )
    parser.add_argument(
        "--include-self",
        action="store_true",
        help="Do not exclude pqc_audit.py itself when scanning the portquantum repo.",
    )
    return parser.parse_args(argv)


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = parse_args(argv)
    target = Path(args.target)
    if not target.exists():
        print(f"Error: target path does not exist: {target}", file=sys.stderr)
        return 2

    target_name = target.resolve().name
    summary = scan_workspace(target, include_self=args.include_self)

    if args.cbom:
        cbom_path = Path(args.cbom)
        cbom_path.parent.mkdir(parents=True, exist_ok=True)
        cbom_doc = build_cyclonedx_cbom(target_name, summary)
        cbom_path.write_text(json.dumps(cbom_doc, indent=2) + "\n", encoding="utf-8")

    if args.report:
        report_path = Path(args.report)
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_md = render_markdown_report(target_name, summary)
        report_path.write_text(report_md, encoding="utf-8")

    if args.json:
        payload = {
            "target": target_name,
            "scanned_files": summary.scanned_files,
            "openssl_runtime": summary.openssl_runtime,
            "openssl_pqc_ready": summary.openssl_pqc_ready,
            "counts": summary.counts,
            "hndl_findings": summary.hndl_findings,
            "findings": [asdict(f) for f in summary.findings],
        }
        print(json.dumps(payload, indent=2))
    else:
        print_console_summary(target_name, summary)
        if args.cbom:
            print(f"\nWrote CycloneDX 1.6 CBOM : {args.cbom}")
        if args.report:
            print(f"Wrote Markdown report    : {args.report}")

    return 1 if should_fail(summary, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
