# src/state.py
from typing import Dict, Any, List, Optional, TypedDict
from pydantic import BaseModel, Field

class UnderwritingRiskMatrix(BaseModel):
    """Rigid structural firewall schema enforcing model output formatting at rest."""
    risk_qualification: str = Field(description="Must parse explicitly to 'APPROVED', 'REJECTED', or 'REFER_TO_COMMITTEE'.")
    premium_multiplier: float = Field(description="Deterministic pricing adjustment multiplier between 0.5 and 5.0.")
    identified_hazards: List[str] = Field(default_factory=list, description="Array of specific business risk vectors discovered.")
    exclusion_clauses: List[str] = Field(default_factory=list, description="Mandatory specific underwriting policy exclusions.")

class UnderwritingGraphState(TypedDict):
    """
    State tracking schema for the compiled LangGraph orchestration pipeline.
    Maintains user session isolation contexts and loop mitigation metrics.
    """
    # Multi-Tenant Control Parameters (ABAC)
    tenant_id: str
    user_role: str
    
    # Text Payload Buffers (CRITICAL: RAW SUBMISSIONS REMOVED TO PREVENT TELEMETRY LEAKAGE)
    masked_submission: str
    retrieved_tenant_dossier: str
    
    # Multi-Agent Outputs
    risk_evaluation_raw: Optional[str]
    final_structured_report: Optional[Dict[str, Any]]
    
    # State Throttling & Operational Protection Fields
    loop_counter: int                  
    security_exception_flag: bool       
    termination_reason: Optional[str]