# Hardening a Practical AI Agent for Autonomous Commercial Insurance Underwriting

[secure-agentic-rag-insurance](https://github.com/bekoons/secure-agentic-rag-insurance) established the baseline: treat the LLM as an untrusted runtime and enforce your security constraints at the application layer. AegisGraph builds on that with a more realistic architecture, adding cryptographic identity verification, a dynamic PII tokenization proxy, and a Pydantic type firewall on model outputs.

Before anything else: this is not a production system, but it's not purely a pattern library either. AegisGraph actually runs. It verifies identity, strips PII, retrieves tenant data, makes live Bedrock inference calls, and returns a structured underwriting risk assessment. The goal is to demonstrate what security-aware agent design looks like in a system that does real work, and to document exactly where the hard boundaries need to live before you scale it up.

---

## What Changed from secure-agentic-rag-insurance

The first repo proved that application-layer security constraints can exist completely outside the model's control. AegisGraph pushes that further in three specific ways.

**String matching is not authentication.** secure-agentic-rag-insurance validated policy IDs against a hardcoded lookup. That was honest about what it was, but it's also the kind of thing that would get flagged immediately in any real security review. AegisGraph replaces it with cryptographic JWT verification at the edge.

**Static token dictionaries don't scale.** The original `PIITokenVault` mapped a fixed set of known values. That works fine as a proof of concept but falls apart the moment you introduce dynamic input. AegisGraph's `DynamicTokenVault` handles arbitrary named entities and structured PII patterns at runtime using pre-compiled regex and named entity matching.

**Model output needs a type firewall.** In a single-agent system you can get away with loose output handling. In a multi-agent system where one node's output becomes another node's input, malformed output doesn't just produce a bad response, it can corrupt downstream state. Wrapping generation output in a strict Pydantic schema and failing closed on any parsing violation closes that gap.

---

## System Topology

AegisGraph intercepts requests at the edge, verifies identity cryptographically, strips PII before anything touches the model, coordinates agents using partitioned data, and validates output structure before egress.

```text
       [ Edge / Client Request ] 
                   │
                   ▼
     ┌─────────────────────────────┐
     │  jwt_verifier.py            │  ◄── Cryptographic signature and claims verification
     └─────────────┬───────────────┘
                   │  (Verified Tenant Identity Claims)
                   ▼
     ┌─────────────────────────────┐
     │  token_vault.py (Proxy Tier)│  ◄── Strips PII, registers surrogate tokens
     └─────────────┬───────────────┘
                   │  (Anonymized Tokens & Structural Metadata)
                   ▼
   ┌─────────────────────────────────────────────────────────┐
   │ LANGGRAPH COMPILED BOUNDED DAG (Max Loop Count = 5)      │
   │                                                         │
   │   ┌─────────────────────┐      ┌────────────────────┐   │
   │   │  abac_retrieval_node│ ───► │  underwriting_node │   │
   │   └──────────┬──────────┘      └─────────┬──────────┘   │
   │              │                           │              │
   │              ▼                           ▼              │
   │     (Metadata DB Filter)        (Strict Pydantic Output │
   │              │                       Firewall Tier)     │
   └─────────────────────────────────────────────────────────┘
                  │                           │
                  ▼                           ▼
     ┌─────────────────────────────┐ ┌───────────────────────┐
     │ Isolated Vector Store Index │ │ audit.py (Encrypted   │
     │ (Tenant Partitioned At Rest)│ │ WORM Simulation Vault)│
     └─────────────────────────────┘ └───────────────────────┘
```

---

## Phase 1: IAM & Cryptographic Ingress

### Secrets Hygiene
Same approach as [secure-agentic-rag-insurance](https://github.com/bekoons/secure-agentic-rag-insurance). Credentials stay out of the codebase, loaded from a `.env` file at runtime and blocked from version control via `.gitignore`. In production you'd replace this with GitHub Actions secrets or AWS Secrets Manager. The point is that credentials never touch the codebase.

### IAM Least Privilege
Scoped to the single model this pipeline needs. Don't use `AmazonBedrockFullAccess`.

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

### Cryptographic Identity Verification
This is the biggest upgrade from [secure-agentic-rag-insurance](https://github.com/bekoons/secure-agentic-rag-insurance). A client-supplied string is not an identity boundary. AegisGraph requires all incoming payloads to present a signed JWT, validated against an HMAC-SHA256 secret with deterministic claim and expiration checks before anything touches the graph.

```python
payload = jwt.decode(
    token, 
    SecurityConfig.JWT_SECRET, 
    algorithms=[SecurityConfig.JWT_ALGORITHM]
)

required_claims = ["tenant_id", "user_role", "exp"]
for claim in required_claims:
    if claim not in payload or payload[claim] is None:
        raise SecurityException(f"Missing mandatory claim: {claim}")

if payload["exp"] < time.time():
    raise SecurityException("Token has expired.")
```

The tenant ID is also pseudonymized at the edge using a salted SHA-256 hash before it enters graph state. This breaks linkage attacks where someone watching telemetry can pair a visible tenant name with transaction timestamps to re-identify the full request pipeline.

> 💡 **Production note:** This implementation uses a static symmetric secret for signature verification. A real deployment needs asymmetric JWKS validation through a managed Identity Provider like Okta or Amazon Cognito, with signatures validated against rotating public keys.

---

## Phase 2: Dynamic PII Tokenization

[secure-agentic-rag-insurance](https://github.com/bekoons/secure-agentic-rag-insurance) used a static dictionary vault. That works when you know exactly what PII you're going to see. It breaks the moment input is dynamic.

AegisGraph's `DynamicTokenVault` handles both structured PII patterns like SSNs and emails via pre-compiled regex, and arbitrary named entities passed in at runtime.

```python
def tokenize_text(self, text: str, named_entities: Optional[List[str]] = None) -> str:
    modified_text = text
    
    for label, pattern in self._regex_patterns.items():
        matches = pattern.findall(modified_text)
        for match in matches:
            if match not in self._raw_to_surrogate:
                surrogate = self._generate_surrogate(label)
                self._raw_to_surrogate[match] = surrogate
                self._surrogate_to_raw[surrogate] = match
            modified_text = modified_text.replace(match, self._raw_to_surrogate[match])
            
    if named_entities:
        for entity in named_entities:
            compiled_entity = re.compile(fr'\b{re.escape(entity)}\b', re.IGNORECASE)
            for find in compiled_entity.findall(modified_text):
                if find not in self._raw_to_surrogate:
                    surrogate = self._generate_surrogate("ENTITY")
                    self._raw_to_surrogate[find] = surrogate
                    self._surrogate_to_raw[surrogate] = find
                modified_text = compiled_entity.sub(self._raw_to_surrogate[find], modified_text)
    return modified_text
```

Raw text is also prohibited from entering the LangGraph state dictionary entirely. LangGraph serializes the full state at every node transition, which means anything on the state object ends up in your tracing dashboards. Keeping raw text off the state schema is the cleaner fix.

---

## Phase 3: STRIDE Threat Matrix

| STRIDE Category | Target Component | Attack Vector | Mitigation | Tests |
| :--- | :--- | :--- | :--- | :--- |
| **[S] Spoofing** | State Ingress / Gateway | Attacker replays a stale or expired token to hijack an active session. | JWT expiration enforcement rejects tokens outside their valid time window. | `test_stride_spoofing_mitigation_expired_token` |
| **[T] Tampering** | Token Payload / Model Output | Attacker modifies a token payload using a compromised secret, or the model returns malformed JSON that corrupts downstream state. | HMAC-SHA256 signature verification catches unauthorized payload modifications. Pydantic `UnderwritingRiskMatrix` firewall intercepts malformed model output. | `test_stride_tampering_mitigation_signature_verification` `test_stride_tampering_mitigation_output_firewall_validation` |
| **[R] Repudiation** | Node State Transitions | Orchestration actions occur without a cryptographically trackable audit trail. | Forensic audit trail captures structured state metadata on every node transition. | `test_stride_repudiation_mitigation_forensic_audit_trail` |
| **[I] Info Disclosure** | Telemetry / Shared Caches | Raw PII bleeds into log monitors and downstream vendor layers via structured fields, named entities, or egress reconstruction failures. | Dynamic tokenization proxy strips structured PII and arbitrary named entities at ingress. Lossless detokenization verified at egress. | `test_stride_info_disclosure_mitigation_structured_pii` `test_stride_info_disclosure_mitigation_named_entities` `test_stride_info_disclosure_lossless_egress_integrity` |
| **[D] Denial of Service** | Multi-Agent Conditional Routing | Recursive execution loops exhaust compute resources and spike API costs. Pre-tripped security flags left unhandled allow compromised state to propagate. | Compile-time edge fencing fails closed at step 5. Defensive short-circuit gate on every node immediately halts execution on a tripped flag. | `test_stride_denial_of_service_mitigation_loop_fence` `test_stride_fail_closed_security_exception_handling` |
| **[E] Privilege Elevation** | JWT Claims / Retrieval Layer | Tokens missing mandatory claims attempt graph entry. Unrecognized tenant IDs attempt to query partitioned data. | Mandatory claim validation blocks incomplete tokens at ingress. ABAC metadata matching rejects unauthorized tenant partition queries. | `test_stride_elevation_of_privilege_mitigation_mandatory_claims` `test_stride_elevation_of_privilege_abac_metadata_isolation` |

---

## Phase 4: Bounded Execution & Type-Checked Output

### Compile-Time Loop Fencing
If the model gets stuck formatting a messy risk profile, a routing anomaly can bounce execution between nodes indefinitely. In a system making live API calls, that gets expensive fast. AegisGraph blocks this at compilation time with an immutable step counter that routes to a fail-closed state if execution depth hits the limit.

```python
def structural_edge_fence(state: UnderwritingGraphState) -> Literal["underwriting_node", "fail_closed_node", "__end__"]:
    if state.get("security_exception_flag", False):
        return "fail_closed_node"
    if state.get("loop_counter", 0) >= SecurityConfig.MAX_GRAPH_LOOP_COUNT:
        return "fail_closed_node"
    if state.get("final_structured_report") is not None:
        return END
    return "underwriting_node"
```

### The Defensive Short-Circuit Pattern
This was the most interesting problem in the project and something worth paying attention to if you're building multi-agent systems.

Setting a security exception flag on the state object doesn't stop downstream nodes from executing if they're called before the conditional router re-evaluates the path. Worse, if a downstream node hits a secondary error, it can overwrite `termination_reason` and ignore the upstream security alert. Discovered this during integration testing and it's the kind of thing that's easy to miss.

The fix is a short-circuit gate at the top of every node:

```python
def abac_retrieval_node(state: UnderwritingGraphState) -> Dict[str, Any]:
    if state.get("security_exception_flag", False):
        return {
            "loop_counter": state.get("loop_counter", 0) + 1,
            "security_exception_flag": True,
            "termination_reason": state.get("termination_reason")
        }
    # Proceed to normal business logic only if the boundary is clear...
```

Every node checks the flag first. If a boundary has been breached anywhere upstream, execution drops and the exception passes clean through to the terminal node uncorrupted.

### Pydantic Output Firewall
Model output is forced through a strict `UnderwritingRiskMatrix` Pydantic schema before it can update graph state. If the model hallucinates a key or returns malformed JSON, the firewall catches it and triggers a fail-closed response rather than letting corrupted data propagate downstream.

```python
try:
    parsed_json = json.loads(raw_text_payload)
    validated_matrix = UnderwritingRiskMatrix(**parsed_json)
    return {
        "loop_counter": current_count + 1,
        "final_structured_report": validated_matrix.model_dump(),
        "security_exception_flag": False
    }
except (json.JSONDecodeError, ValueError, TypeError) as parsing_err:
    return {
        "loop_counter": current_count + 1,
        "security_exception_flag": True,
        "termination_reason": f"Output Firewall Violation: {str(parsing_err)}"
    }
```

---

## The Automated Test Suite

A threat model is only as good as its test coverage. The full STRIDE matrix is codified into an automated pytest suite with 11 negative boundary tests and one end-to-end happy path test. Assertions use loose keyword matching rather than exact phrase strings to account for LLM output variance.

```bash
pytest -v tests/test_security_stride.py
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

All 12 tests pass in under two seconds. If a future pull request drops a boundary or breaks the output schema, this suite catches it before it ships.

---

## Production Gap Analysis

This is a prototype. Here's what needs to change before it isn't.

### A. Memory State
Token vault mappings and graph checkpoints live in memory. In an auto-scaling environment, state fragments across nodes and everything breaks. The token vault needs to move to Redis Enterprise and the graph checkpointer needs a persistent layer like DynamoDB or PostgreSQL.

### B. Authentication
Local signature verification uses a static symmetric secret. If that config file leaks, the entire tenant boundary collapses. Production needs asymmetric JWKS validation through a managed IdP like Okta or Amazon Cognito, with signatures validated against rotating public keys.

### C. Audit Logging
Currently written to stdout. In production, logs need to stream via Amazon Kinesis Firehose to an isolated S3 bucket with a WORM Object Lock policy and customer-managed KMS encryption.

### D. Edge Rate Throttling
The graph topology handles internal execution loops but has no protection against external requests designed to drain API token budgets. Public endpoints need aggressive rate limiting at the API Gateway layer and AWS WAF rulesets to intercept volumetric attacks.

---

## What's Next

The patterns established across [secure-agentic-rag-insurance](https://github.com/bekoons/secure-agentic-rag-insurance) and AegisGraph form the security foundation for a larger project currently in development. The next phase applies these patterns to a real application with a real use case: an automated compliance and trust center built on AWS that maps policy documents to control frameworks, validates control evidence, and continuously verifies the security posture of the underlying infrastructure through policy-as-code.
---
*The full source code is available on my GitHub. Clone it, run the test suite, and let me know what you think in the comments.*