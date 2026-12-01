# Certificate Transparency (CT) & Rogue-CA Detection System

This project implements a **Toy PKI** and a **Certificate Transparency (CT) Monitoring & Revocation System** in Python to demonstrate how rogue or unauthorized certificates issued by a compromised Root CA can be detected and mitigated.

---

## 📁 Project Architecture

```
toy_pki_ct/
├── ca/
│   ├── __init__.py
│   └── root_ca.py          # Root CA: Key management, self-signed root cert, leaf issuance, X.509 CRL
├── storage/
│   ├── __init__.py
│   └── database.py         # SQLite manager (authorized domains, certificates, CT log, revocations, alerts)
├── ct/
│   ├── __init__.py
│   ├── merkle_tree.py      # RFC 6962 SHA-256 Merkle tree (audit & consistency proofs)
│   └── log_server.py       # CT Log Server: SCT issuance, Signed Tree Head (STH), persistence
├── monitor/
│   ├── __init__.py
│   └── auditor.py          # CT Monitor: audits CT log, checks auth registry, auto-revokes rogue certs
├── client/
│   ├── __init__.py
│   └── verifier.py         # Traditional (vulnerable) vs CT-Aware (protected) TLS clients
├── certs/                  # Persisted keys, certificates, and CRLs
│   ├── ca.key
│   ├── ca.crt
│   ├── ca.crl
│   ├── ct_log.key          # Independent CT Log signing key
│   ├── ct_log.pub
│   ├── owners/             # Legitimate owner private keys
│   └── attacker/           # Attacker rogue keys
├── data/
│   └── pki_ct.db           # SQLite database
├── cli.py                  # CLI tool for TA live demo & PKI management
├── demo_defense.py         # Automated live defense script
├── test_ca.py              # Test suite for CA lifecycle & CRL
├── test_ct.py              # Test suite for Merkle tree & CT log
├── test_monitor.py         # Test suite for Monitor & Client verification
├── requirements.txt
└── README.md

```

---

## Install

The cryptography library is the only third-party dependency within this project and can be installed after download with:

```bash
pip install -r requirements.txt
```

---

##  Live Defense Demonstration


You can run the full automated defense demonstration with a single command passing the nominated domain:

```bash
python demo_defense.py --domain bank.corp --owner "Bank Admin"
```

This single command executes 7 stages:
1. Registers the target domain and its legitimate owner public key in the Authorization Lookup Table.
2. Issues a legitimate X.509 certificate and logs it to the CT Merkle tree.
3. Simulates the compromised CA: Deliberately issues a rogue certificate for the target domain using an attacker's key.
4. **Traditional Client Evaluation**: Shows the traditional TLS client blindly accepting the rogue certificate (vulnerable to MITM).
5. **CT Monitor Execution**: Audits the CT log, verifies the Merkle inclusion proof against the Signed Tree Head, flags the public key mismatch, and auto-revokes the rogue cert.
6. **CT-Aware Client Evaluation**: Shows the CT-aware client detecting the revocation and terminating the connection.
7. **Append-Only Consistency Proof**: Verifies that no past log entries were altered or removed.

---

## Merkle Inclusion Proof Verification Details

The CT log and verification pipeline implement **RFC 6962-compliant SHA-256 Merkle inclusion proofs** across [`ct/merkle_tree.py`](ct/merkle_tree.py), [`ct/log_server.py`](ct/log_server.py), [`monitor/auditor.py`](monitor/auditor.py), and [`client/verifier.py`](client/verifier.py).

1. **Domain-Separated Hashing**:
   - **Leaf Hash**: Computed over the DER-encoded X.509 certificate with a `0x00` prefix: `SHA-256(0x00 || cert_der)` (`MerkleTree.hash_leaf`).
   - **Interior Node Hash**: Computed over child subtree hashes with a `0x01` prefix: `SHA-256(0x01 || left_hash || right_hash)` (`MerkleTree.hash_node`).
   - Using separate `0x00` and `0x01` prefixes prevents second-preimage attacks where a leaf could be confused with an internal tree node.

2. **Tree Splitting Rule**:
   - For a log containing `n` entries (`n > 1`), the tree splits at `k`, the largest power of 2 strictly less than `n` (`MerkleTree._largest_power_of_2_less_than`).
   - Leaves `0..k-1` form the left subtree and leaves `k..n-1` form the right subtree, producing a deterministic binary tree for any log size without padding or duplicate leaves.

3. **Audit Path (Inclusion Proof) Generation**:
   - Calling `CTLogServer.get_inclusion_proof_by_serial(cert_serial)` maps the certificate's database row (`entry_index - 1`) to its 0-based `leaf_index` and calls `MerkleTree.get_audit_proof_hex(leaf_index)`.
   - Starting from the full tree of size `n`, `_audit_path` recurses into whichever subtree contains `leaf_index` and appends the Merkle Tree Hash (`_mth`) of the opposite sibling subtree, yielding $O(\log n)$ sibling hashes from bottom to top.

4. **Cryptographic Root Reconstruction & Verification**:
   - Both `CTMonitor.audit_log` and `CTAwareClient.verify` pass the certificate's `leaf_hash`, `leaf_index`, `tree_size`, `proof`, and expected `root_hash` to `MerkleTree.verify_audit_proof`.
   - `_compute_root` climbs back up the tree using the same `k` split rule: at each level, if `idx < k`, it hashes `hash_node(left_computed, sibling)`; otherwise, it hashes `hash_node(sibling, right_computed)`.
   - Verification succeeds if and only if the reconstructed root equals `expected_root`. Any alteration to the certificate data, `leaf_index`, `tree_size`, sibling hashes, or `root_hash` produces a root mismatch and fails verification.
   - Before trusting `root_hash`, `CTMonitor` also validates the CT log's RSA-SHA256 signature on the Signed Tree Head (`CTMonitor.verify_sth_signature`).

---

##  Individual CLI Commands

### 1. Initialize the Root CA
```bash
python cli.py init-ca
```

### 2. Register Authorized Domain Owner
```bash
python cli.py register-domain --domain alice.domain --owner "Alice Smith"
```

### 3. Issue Legitimate Certificate
```bash
python cli.py issue --domain alice.domain
```

### 4. Issue Rogue Certificate (Simulating Compromised CA)
```bash
python cli.py issue-rogue --domain alice.domain
```

### 5. Inspect CT Log & Signed Tree Head (STH)
```bash
python cli.py ct-status
```

### 6. Verify Merkle Inclusion Proof (Audit Proof)
```bash
python cli.py ct-audit --serial <SERIAL>
```

### 7. Run CT Monitor Audit
```bash
python cli.py monitor
```

### 8. Compare Traditional vs CT-Aware Client
```bash
python cli.py verify-client --serial <SERIAL>
```

### 9. View Recorded Monitor Security Alerts
```bash
python cli.py list-alerts
```

### 10. Run All Test Suites
```bash
python test_ca.py
python test_ct.py
python test_monitor.py
```

---

##  Security Threat Model & Mechanism Breakdown

1. **Threat Model**:
   - The Root CA is compromised or has a rogue insider.
   - The attacker can issue validly-signed X.509 certificates for any domain (e.g. `alice.domain`) using the attacker's public key.
   - The attacker **cannot** tamper with the domain authorization database (auth registry) or the append-only CT log.

2. **Defense Mechanism**:
   - **CT Log (RFC 6962-style Merkle Tree)**: Every issued certificate is appended to the Merkle tree log. The Merkle root summarizes the history, and audit/inclusion proofs verify tamper-resistance.
   - **Monitor Process**: Continuously audits log entries. For every certificate issued for `alice.domain`, the monitor compares the certificate's public key against the authorized public key in the registry. Discrepancies immediately trigger a Rogue Certificate alert.
   - **Revocation**: The rogue certificate serial number is transferred to the revocation list and added to a signed X.509 CRL. Clients check the CRL or monitor before trusting the certificate.
