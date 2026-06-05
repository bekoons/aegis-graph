# AegisGraph: A Security-First Multi-Agent Underwriting Prototype

For the full architectural breakdown and threat modeling decisions behind this implementation, read the writeup here:

👉 docs/writeup.md

AegisGraph is a functional multi-agent commercial underwriting prototype built with LangGraph and Amazon Bedrock. It actually runs: it verifies identity cryptographically, strips PII before anything touches the model, retrieves partitioned tenant data, runs a live Bedrock inference call, and validates the output through a strict type firewall before returning a structured risk assessment.

It's not production-ready, but it's not just a pattern library either. The goal is to demonstrate what security-aware agent design looks like in a system that does real work, and to document exactly where the hard boundaries need to live before you build something real on top of it. The patterns established here build directly on [secure-agentic-rag-insurance](https://github.com/bekoons/secure-agentic-rag-insurance) and form the security foundation for a larger project currently in development.

---

## Architectural Overview

The system is organized into four layers:

- **Cryptographic Edge (`src/proxy/jwt_verifier.py`):** Verifies inbound JWT signatures, enforces mandatory claim presence, and pseudonymizes tenant identifiers before they enter graph state.
- **Privacy Proxy (`src/proxy/token_vault.py`):** A dynamic bidirectional tokenization proxy that strips structured PII and arbitrary named entities at ingress, with lossless reconstruction at egress.
- **Bounded Orchestration (`src/main.py`, `src/state.py`):** A deterministic DAG state machine with a compile-time loop fence and a defensive short-circuit gate on every node that prevents compromised state from propagating downstream.
- **Type-Checked Output Firewall (`src/nodes/underwriting.py`):** Forces model output through a strict Pydantic schema before it can update graph state, failing closed on any parsing violation.

---

## What Changed from secure-agentic-rag-insurance

**String matching is not authentication.** The first repo validated policy IDs against a hardcoded lookup. AegisGraph replaces that with cryptographic JWT verification at the edge.

**Static token dictionaries don't scale.** The original `PIITokenVault` mapped a fixed set of known values. AegisGraph's `DynamicTokenVault` handles arbitrary named entities and structured PII patterns at runtime using pre-compiled regex and named entity matching.

**Model output needs a type firewall.** In a multi-agent system where one node's output becomes another node's input, malformed output doesn't just produce a bad response, it can corrupt downstream state. A Pydantic schema firewall closes that gap.

**Security flags need explicit propagation.** Setting a security exception flag on graph state doesn't stop downstream nodes from executing if they're called before the conditional router re-evaluates the path. If a downstream node hits a secondary error, it can overwrite `termination_reason` and ignore the upstream security alert. The fix is a short-circuit gate at the top of every node.

---

## STRIDE Threat Matrix

| STRIDE Category | Target Component | Attack Vector | Mitigation | Tests |
| :--- | :--- | :--- | :--- | :--- |
| **[S] Spoofing** | State Ingress / Gateway | Attacker replays a stale or expired token to hijack an active session. | JWT expiration enforcement rejects tokens outside their valid time window. | `test_stride_spoofing_mitigation_expired_token` |
| **[T] Tampering** | Token Payload / Model Output | Attacker modifies a token payload using a compromised secret, or the model returns malformed JSON that corrupts downstream state. | HMAC-SHA256 signature verification catches unauthorized payload modifications. Pydantic `UnderwritingRiskMatrix` firewall intercepts malformed model output. | `test_stride_tampering_mitigation_signature_verification` `test_stride_tampering_mitigation_output_firewall_validation` |
| **[R] Repudiation** | Node State Transitions | Orchestration actions occur without a cryptographically trackable audit trail. | Forensic audit trail captures structured state metadata on every node transition. | `test_stride_repudiation_mitigation_forensic_audit_trail` |
| **[I] Info Disclosure** | Telemetry / Shared Caches | Raw PII bleeds into log monitors and downstream vendor layers via structured fields, named entities, or egress reconstruction failures. | Dynamic tokenization proxy strips structured PII and arbitrary named entities at ingress. Lossless detokenization verified at egress. | `test_stride_info_disclosure_mitigation_structured_pii` `test_stride_info_disclosure_mitigation_named_entities` `test_stride_info_disclosure_lossless_egress_integrity` |
| **[D] Denial of Service** | Multi-Agent Conditional Routing | Recursive execution loops exhaust compute resources and spike API costs. Pre-tripped security flags left unhandled allow compromised state to propagate. | Compile-time edge fencing fails closed at step 5. Defensive short-circuit gate on every node immediately halts execution on a tripped flag. | `test_stride_denial_of_service_mitigation_loop_fence` `test_stride_fail_closed_security_exception_handling` |
| **[E] Privilege Elevation** | JWT Claims / Retrieval Layer | Tokens missing mandatory claims attempt graph entry. Unrecognized tenant IDs attempt to query partitioned data. | Mandatory claim validation blocks incomplete tokens at ingress. ABAC metadata matching rejects unauthorized tenant partition queries. | `test_stride_elevation_of_privilege_mitigation_mandatory_claims` `test_stride_elevation_of_privilege_abac_metadata_isolation` |

---

## Prerequisites & Setup

- Python 3.13+
- An active AWS account with model access enabled for **Amazon Nova Micro** in your target region (`us-east-1`)

### IAM Configuration
This project uses a customer-managed IAM policy scoped strictly to runtime inference on the approved model ARN. Don't use `AmazonBedrockFullAccess`.

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "HardenedBedrockInvocation",
            "Effect": "Allow",
            "Action": ["bedrock:InvokeModel"],
            "Resource": [
                "arn:aws:bedrock:us-east-1::foundation-model/amazon.nova-micro-v1:0"
            ]
        }
    ]
}
```

### Installation

```bash
git clone https://github.com/bekoons/aegisgraph.git
cd aegisgraph
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Create a `.env` file in the project root:

```env
AWS_ACCESS_KEY_ID="your_iam_access_key"
AWS_SECRET_ACCESS_KEY="your_iam_secret_key"
AWS_DEFAULT_REGION="us-east-1"

LANGSMITH_TRACING="true"
LANGSMITH_ENDPOINT="https://api.smith.langchain.com"
LANGSMITH_API_KEY="your_langsmith_api_key"
LANGSMITH_PROJECT="your_project_name"
```

---

## Running the Test Suite

The full STRIDE threat matrix is codified into an automated pytest suite with 12 negative boundary tests and one end-to-end happy path test.

```bash
pytest -v
```

```text
tests/test_security_stride.py::test_jwt_verifier_accepts_valid_token PASSED              [  7%]
tests/test_security_stride.py::test_stride_spoofing_mitigation_expired_token PASSED       [ 15%]
tests/test_security_stride.py::test_stride_tampering_mitigation_signature_verification PASSED [ 23%]
tests/test_security_stride.py::test_stride_elevation_of_privilege_mitigation_mandatory_claims PASSED [ 30%]
tests/test_security_stride.py::test_stride_info_disclosure_mitigation_structured_pii PASSED [ 38%]
tests/test_security_stride.py::test_stride_info_disclosure_mitigation_named_entities PASSED [ 46%]
tests/test_security_stride.py::test_stride_info_disclosure_lossless_egress_integrity PASSED [ 53%]
tests/test_security_stride.py::test_stride_denial_of_service_mitigation_loop_fence PASSED [ 61%]
tests/test_security_stride.py::test_stride_fail_closed_security_exception_handling PASSED [ 69%]
tests/test_security_stride.py::test_stride_elevation_of_privilege_abac_metadata_isolation PASSED [ 76%]
tests/test_security_stride.py::test_stride_tampering_mitigation_output_firewall_validation PASSED [ 84%]
tests/test_security_stride.py::test_stride_repudiation_mitigation_forensic_audit_trail PASSED [ 92%]
tests/test_security_stride.py::test_happy_path_integration_stream PASSED                 [100%]

========================================== 13 passed in 1.11s ==========================================
```

All 13 tests pass in under 1.5 seconds. If a future pull request drops a boundary or breaks the output schema, this suite catches it before it ships.

---

## Production Gap Analysis

This is a prototype. Here's what needs to change before it isn't.

### A. Memory State
Token vault mappings and graph checkpoints live in memory. In an auto-scaling environment, state fragments across nodes and everything breaks. The token vault needs to move to Redis Enterprise and the graph checkpointer needs a persistent layer like DynamoDB or PostgreSQL.

### B. Authentication
Local signature verification uses a static symmetric secret. If that config file leaks, the entire tenant boundary collapses. Production needs asymmetric JWKS validation through a managed IdP like Okta or Amazon Cognito, with signatures validated against rotating public keys.

### C. Audit Logging
Audit events are currently written to stdout. In production, logs need to stream via Amazon Kinesis Firehose to an isolated S3 bucket with a WORM Object Lock policy and customer-managed KMS encryption.

### D. Advanced Attack Vectors
The LLM-as-Judge compliance node can itself be targeted by recursive jailbreaks. The system also has no protection against DDoS attacks designed to exhaust API token budgets. Add Amazon Bedrock Guardrails as an upstream filter and wrap public entry points with AWS WAF for rate limiting and IP throttling.

---

## What's Next

The patterns established across [secure-agentic-rag-insurance](https://github.com/bekoons/secure-agentic-rag-insurance) and AegisGraph form the security foundation for a larger project currently in development: an automated compliance and trust center built on AWS that maps policy documents to control frameworks, validates control evidence, and continuously verifies the security posture of the underlying infrastructure through policy-as-code.

The production gaps documented above aren't just caveats. They're the roadmap.