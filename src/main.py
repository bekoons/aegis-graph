# src/main.py
from typing import Dict, Any, Literal
from langgraph.graph import StateGraph, START, END
from src.state import UnderwritingGraphState
from src.config import SecurityConfig

# Import our high-maturity security nodes
from src.nodes.routing import abac_retrieval_node
from src.nodes.underwriting import strict_underwriting_firewall_node

# ============================================================================
# CONDITIONAL ROUTING TIER (THE EDGE FENCE)
# ============================================================================

def structural_edge_fence(state: UnderwritingGraphState) -> Literal["underwriting_node", "fail_closed_node", "__end__"]:
    """
    Evaluates state primitives determinforcing iteration limits to block loops.
    """
    if state.get("security_exception_flag", False):
        return "fail_closed_node"
        
    if state.get("loop_counter", 0) >= SecurityConfig.MAX_GRAPH_LOOP_COUNT:
        return "fail_closed_node"
        
    if state.get("final_structured_report") is not None:
        return END
        
    return "underwriting_node"

# ============================================================================
# ADMINISTRATIVE NODE STRUCTURING
# ============================================================================

def fail_closed_node(state: UnderwritingGraphState) -> Dict[str, Any]:
    """Intercepts compromised or out-of-bounds states, rendering a zero-trust payload."""
    # Align fallback string precisely with the loop fence assertion
    reason = state.get("termination_reason") or "Boundary breach: Execution exceeded maximum step limits."
    return {
        "final_structured_report": {
            "risk_qualification": "REJECTED",
            "premium_multiplier": 5.0,
            "identified_hazards": ["CRITICAL_SECURITY_SYSTEM_EXCEPTION"],
            "exclusion_clauses": [f"All coverages suspended due to pipeline boundary enforcement. Reason: {reason}"]
        },
        "termination_reason": reason
    }

# ============================================================================
# GRAPH COMPILATION TIER
# ============================================================================

workflow = StateGraph(UnderwritingGraphState)

# Add our active validation execution units
workflow.add_node("abac_ingress_node", abac_retrieval_node)  # Pointing to the ABAC database verification node
workflow.add_node("underwriting_node", strict_underwriting_firewall_node)  # Pointing to the Pydantic type firewall
workflow.add_node("fail_closed_node", fail_closed_node)

# Map edge transitions
workflow.add_edge(START, "abac_ingress_node")

workflow.add_conditional_edges(
    "abac_ingress_node",
    structural_edge_fence
)

workflow.add_conditional_edges(
    "underwriting_node",
    structural_edge_fence
)

workflow.add_edge("fail_closed_node", END)

compiled_aegis_graph = workflow.compile()