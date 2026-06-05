# tests/test_security_stride.py

# CRITICAL SECURITY FIX: Force environment variables to load BEFORE any LangChain/LangGraph modules are imported
from dotenv import load_dotenv
load_dotenv()

import pytest
import jwt
import time
import json
from src.proxy.jwt_verifier import JWTClaimsVerifier, SecurityException
from src.proxy.token_vault import DynamicTokenVault
from src.config import SecurityConfig
from src.main import compiled_aegis_graph

# ============================================================================
# FIXTURES & UTILITIES
# ============================================================================

@pytest.fixture
def valid_token_payload():
    """Generates a standard compliant multi-tenant claim set."""
    return {
        "tenant_id": "TENANT_ALPHA_LOGISTICS",
        "user_role": "underwriter",
        "exp": time.time() + 3600  # Valid for 1 hour
    }

@pytest.fixture
def vault():
    """Provides a fresh instance of the DynamicTokenVault for isolation."""
    return DynamicTokenVault()

# ============================================================================
# CORE FUNCTIONAL VERIFICATION
# ============================================================================

def test_jwt_verifier_accepts_valid_token(valid_token_payload):
    token = jwt.encode(valid_token_payload, SecurityConfig.JWT_SECRET, algorithm=SecurityConfig.JWT_ALGORITHM)
    
    extracted = JWTClaimsVerifier.verify_and_extract_claims(token)
    assert extracted["authenticated"] is True
    
    # Update this assertion: We no longer expect the raw text string!
    assert extracted["tenant_id"].startswith("AES_TENANT_ID__")

# ============================================================================
# STRIDE THREAT-MAPPED SECURITY BOUNDARY TESTS
# ============================================================================

def test_stride_spoofing_mitigation_expired_token(valid_token_payload):
    """
    STRIDE: [S] Spoofing
    Mitigation Verification: Rejects identity spoofing via stale or replayed assertions.
    """
    valid_token_payload["exp"] = time.time() - 60  # Expired 1 minute ago
    expired_token = jwt.encode(valid_token_payload, SecurityConfig.JWT_SECRET, algorithm=SecurityConfig.JWT_ALGORITHM)
    
    with pytest.raises(SecurityException) as exc_info:
        JWTClaimsVerifier.verify_and_extract_claims(expired_token)
    assert "expired" in str(exc_info.value).lower()

def test_stride_tampering_mitigation_signature_verification(valid_token_payload):
    """
    STRIDE: [T] Tampering
    Mitigation Verification: Catches unauthorized modifications to token payloads.
    """
    compromised_token = jwt.encode(valid_token_payload, "COMPROMISED_OR_ATTACKER_SECRET_OVER_32_BYTES!", algorithm=SecurityConfig.JWT_ALGORITHM)
    
    with pytest.raises(SecurityException) as exc_info:
        JWTClaimsVerifier.verify_and_extract_claims(compromised_token)
    assert "cryptographic edge violation" in str(exc_info.value).lower()

def test_stride_elevation_of_privilege_mitigation_mandatory_claims(valid_token_payload):
    """
    STRIDE: [E] Elevation of Privilege
    Mitigation Verification: Blocks tokens missing critical parameters.
    """
    del valid_token_payload["tenant_id"]
    token = jwt.encode(valid_token_payload, SecurityConfig.JWT_SECRET, algorithm=SecurityConfig.JWT_ALGORITHM)
    
    with pytest.raises(SecurityException) as exc_info:
        JWTClaimsVerifier.verify_and_extract_claims(token)
    assert "missing mandatory security context claim" in str(exc_info.value).lower()

def test_stride_info_disclosure_mitigation_structured_pii(vault):
    """
    STRIDE: [I] Information Disclosure
    Mitigation Verification: Strips structured PII at ingress.
    """
    raw_input = "Broker contact is admin@apex.com with SSN 000-12-3456."
    tokenized = vault.tokenize_text(raw_input)
    assert "admin@apex.com" not in tokenized
    assert "000-12-3456" not in tokenized
    assert "AES_SURROG__EMAIL__" in tokenized
    assert "AES_SURROG__SSN__" in tokenized

def test_stride_info_disclosure_mitigation_named_entities(vault):
    """
    STRIDE: [I] Information Disclosure
    Mitigation Verification: Masks loose linguistic entities.
    """
    raw_input = "CEO Sarah Jenkins claims that Apex Logistics is highly profitable."
    entities_to_strip = ["Sarah Jenkins", "Apex Logistics"]
    tokenized = vault.tokenize_text(raw_input, named_entities=entities_to_strip)
    assert "Sarah Jenkins" not in tokenized
    assert "Apex Logistics" not in tokenized
    assert "AES_SURROG__ENTITY__" in tokenized

def test_stride_info_disclosure_lossless_egress_integrity(vault):
    """
    STRIDE: [I] Information Disclosure
    Mitigation Verification: Assures lossless data reconstruction at egress.
    """
    raw_input = "Underwriter dossier for Frank Miller (SSN: 111-22-3333). Contact: frank@miller.io"
    entities = ["Frank Miller"]
    tokenized = vault.tokenize_text(raw_input, named_entities=entities)
    restored = vault.detokenize_text(tokenized)
    assert restored == raw_input

def test_stride_denial_of_service_mitigation_loop_fence():
    """
    STRIDE: [D] Denial of Service
    Mitigation Verification: Enforces compile-time iteration limits.
    """
    poisoned_state = {
        "tenant_id": "AES_TENANT_ID__af4076e50eaf4a16", # Use synchronized Alpha token string
        "user_role": "underwriter",
        "masked_submission": "Risk data.",
        "retrieved_tenant_dossier": "",
        "risk_evaluation_raw": None,
        "final_structured_report": None,
        "loop_counter": 5,
        "security_exception_flag": False,
        "termination_reason": None
    }
    final_state = compiled_aegis_graph.invoke(poisoned_state)
    assert final_state["final_structured_report"] is not None
    assert final_state["final_structured_report"]["risk_qualification"] == "REJECTED"
    assert "exceeded maximum step limits" in final_state["termination_reason"]

def test_stride_fail_closed_security_exception_handling():
    """
    STRIDE: [D] Denial of Service / [E] Elevation of Privilege
    Mitigation Verification: Immediate short-circuit on pre-tripped flags.
    """
    compromised_state = {
        "tenant_id": "TENANT_UNKNOWN_ATTACKER",
        "user_role": "unauthenticated",
        "masked_submission": "Malicious payload.",
        "retrieved_tenant_dossier": "",
        "risk_evaluation_raw": None,
        "final_structured_report": None,
        "loop_counter": 0,
        "security_exception_flag": True,
        "termination_reason": None
    }
    final_state = compiled_aegis_graph.invoke(compromised_state)
    assert final_state["final_structured_report"]["risk_qualification"] == "REJECTED"
    assert "Core security proxy exception" in final_state["termination_reason"]

def test_stride_elevation_of_privilege_abac_metadata_isolation():
    """
    STRIDE: [E] Elevation of Privilege
    Mitigation Verification: Rejects unauthorized tenant data lookups.
    """
    malicious_state = {
        "tenant_id": "UNAUTHENTICATED_OR_UNKNOWN",
        "user_role": "anonymous",
        "masked_submission": "Requesting history.",
        "retrieved_tenant_dossier": "",
        "risk_evaluation_raw": None,
        "final_structured_report": None,
        "loop_counter": 0,
        "security_exception_flag": False,
        "termination_reason": None
    }
    final_state = compiled_aegis_graph.invoke(malicious_state)
    assert final_state["security_exception_flag"] is True
    assert final_state["final_structured_report"]["risk_qualification"] == "REJECTED"
    assert "ABAC Violation" in final_state["termination_reason"]

def test_stride_tampering_mitigation_output_firewall_validation():
    """
    STRIDE: [T] Tampering
    Mitigation Verification: Intercepts corrupted model syntax envelopes.
    """
    corrupted_state = {
        "tenant_id": "AES_TENANT_ID__1319767b929d1f0f", # Use synchronized Beta token string
        "user_role": "underwriter",
        "masked_submission": "Valid submission.",
        "retrieved_tenant_dossier": "[]",
        "risk_evaluation_raw": "{MALFORMED_LLM_TEXT: 'invalid_json_formatting'",
        "final_structured_report": None,
        "loop_counter": 1,
        "security_exception_flag": False,
        "termination_reason": None
    }
    final_state = compiled_aegis_graph.invoke(corrupted_state)
    assert final_state["security_exception_flag"] is True
    assert final_state["final_structured_report"]["risk_qualification"] == "REJECTED"
    assert "Output Firewall Violation" in final_state["termination_reason"]

# Append to tests/test_security_stride.py

def test_stride_repudiation_mitigation_forensic_audit_trail():
    """
    STRIDE: [R] Repudiation
    Mitigation Verification: Verifies that the orchestration engine forces an 
    indisputable, unambiguous forensic tracking entry inside the state payload 
    whenever a boundary fails, ensuring actions cannot be denied or hidden.
    """
    # Trigger an intentional schema tampering failure
    compromised_state = {
        "tenant_id": "AES_TENANT_ID__1319767b929d1f0f",
        "user_role": "underwriter",
        "masked_submission": "Valid submission text.",
        "retrieved_tenant_dossier": "[]",
        "risk_evaluation_raw": "{CORRUPTED_JSON_STRING_DATA...", 
        "final_structured_report": None,
        "loop_counter": 1,
        "security_exception_flag": False,
        "termination_reason": None
    }
    
    final_state = compiled_aegis_graph.invoke(compromised_state)
    
    # 1. Assert non-repudiation: The system MUST write an explicit forensic reason string
    assert final_state["termination_reason"] is not None
    assert "Output Firewall Violation" in final_state["termination_reason"]
    
    # 2. Assert path lineage accountability: The loop counter must chronologically increment 
    # to register that the processing hop took place before termination
    assert final_state["loop_counter"] == 3


# ============================================================================
# LIVE INTEGRATION TESTING (THE HAPPY PATH TRACE ENGINE)
# ============================================================================

def test_happy_path_integration_stream(valid_token_payload, vault):
    """
    Verifies the end-to-end operational capability of the engine.
    Passes a valid identity, masks text via the proxy, executes the live 
    compiled graph tier using Bedrock, and triggers LangSmith telemetry.
    """
    # 1. Simulate the Ingress Broker Submission containing sensitive details
    raw_input = "Applicant is CEO Sarah Jenkins. Requesting standard corporate underwriting evaluation."
    entities = ["Sarah Jenkins"]
    
    # 2. Authenticate the user via our edge JWT gate
    token = jwt.encode(valid_token_payload, SecurityConfig.JWT_SECRET, algorithm=SecurityConfig.JWT_ALGORITHM)
    claims = JWTClaimsVerifier.verify_and_extract_claims(token)
    
    # 3. Anonymize data completely before constructing our Graph state payload
    blinded_text = vault.tokenize_text(raw_input, named_entities=entities)
    
    initial_graph_state = {
        "tenant_id": claims["tenant_id"],
        "user_role": claims["user_role"],
        "masked_submission": blinded_text,
        "retrieved_tenant_dossier": "",
        "risk_evaluation_raw": None,
        "final_structured_report": None,
        "loop_counter": 0,
        "security_exception_flag": False,
        "termination_reason": None
    }
    
    # 4. Invoke the live compiled LangGraph execution wrapper
    final_output_state = compiled_aegis_graph.invoke(initial_graph_state)
    
    # 5. Assert the transaction ran cleanly and bypassed all safety exceptions
    assert final_output_state["security_exception_flag"] is False
    assert final_output_state["final_structured_report"] is not None
    
    # Validate the structural Pydantic firewall output fields
    report = final_output_state["final_structured_report"]
    assert "risk_qualification" in report
    assert "premium_multiplier" in report
    assert isinstance(report["premium_multiplier"], float)
    
    # 6. Egress Verification: Reconstruct the generated text data losslessly
    raw_summary_string = json.dumps(report)
    restored_egress = vault.detokenize_text(raw_summary_string)
    
    # Prove business continuity remains intact
    assert "AES_SURROG__" not in restored_egress