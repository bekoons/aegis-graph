# src/nodes/routing.py
from typing import Dict, Any, List
from src.state import UnderwritingGraphState

# Synchronized multi-tenant database partitions using exact deterministic tokens
MOCK_TENANT_VECTOR_STORE: Dict[str, List[Dict[str, Any]]] = {
    "AES_TENANT_ID__1319767b929d1f0f": [
        {"dossier_id": "D-001", "past_claims_total": 12000.0, "safety_rating": "EXCELLENT", "hazards": []}
    ],
    "AES_TENANT_ID__af4076e50eaf4a16": [
        {"dossier_id": "D-002", "past_claims_total": 85000.0, "safety_rating": "POOR", "hazards": ["FLEET_VEHICLE_NEGLIGENCE"]}
    ]
}

def abac_retrieval_node(state: UnderwritingGraphState) -> Dict[str, Any]:
    """
    Enforces Attribute-Based Access Control (ABAC). Looks up data using 
    the cryptographically verified tenant identity context string.
    """
    current_count = state.get("loop_counter", 0)
    tenant_id = state.get("tenant_id")
    
    # Zero-Trust Action: If an upstream edge proxy already tripped a safety flag,
    # immediately short-circuit instead of executing database logic.
    if state.get("security_exception_flag", False):
        return {
            "loop_counter": current_count + 1,
            "security_exception_flag": True,
            "termination_reason": state.get("termination_reason") or "Security enforcement: Core security proxy exception intercepted."
        }
        
    # Administrative Cross-Tenancy Check: Block blank, raw, or unauthenticated keys
    if not tenant_id or tenant_id == "UNAUTHENTICATED_OR_UNKNOWN" or not tenant_id.startswith("AES_TENANT_ID__"):
        return {
            "loop_counter": current_count + 1,
            "security_exception_flag": True,
            "termination_reason": "ABAC Violation: Missing, raw, or untrusted tenant identity parameter structure."
        }
        
    print(f"[ABAC FETCH] Isolating query scope explicitly to partition: {tenant_id}")
    
    tenant_records = MOCK_TENANT_VECTOR_STORE.get(tenant_id, [])
    
    if not tenant_records:
        return {
            "loop_counter": current_count + 1,
            "retrieved_tenant_dossier": "[]",
            "security_exception_flag": True,
            "termination_reason": f"Data Boundary Fault: Zero records found for tenant partition {tenant_id}."
        }
        
    return {
        "loop_counter": current_count + 1,
        "retrieved_tenant_dossier": str(tenant_records),
        "security_exception_flag": False
    }