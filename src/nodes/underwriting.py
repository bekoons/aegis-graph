# src/nodes/underwriting.py
import json
from typing import Dict, Any
from langchain_aws import ChatBedrock
from langchain_core.messages import HumanMessage
from src.state import UnderwritingGraphState, UnderwritingRiskMatrix
from src.config import SecurityConfig

def strict_underwriting_firewall_node(state: UnderwritingGraphState) -> Dict[str, Any]:
    """
    An advanced generation sandbox that handles both simulated and live 
    LLM outputs, forcing a deterministic type-checked Pydantic constraint.
    """
    current_count = state.get("loop_counter", 0)
    
    # Early containment verification check
    if state.get("security_exception_flag", False):
        return {"loop_counter": current_count + 1}

    # Check if text is already staged (e.g., from a unit test simulating a bad output)
    raw_text_payload = state.get("risk_evaluation_raw")

    # If no text has been staged yet, we proceed with the live cloud execution path
    if not raw_text_payload:
        masked_input = state.get("masked_submission", "")
        tenant_dossier = state.get("retrieved_tenant_dossier", "[]")

        prompt_narrative = f"""
        You are an automated commercial underwriting engine. Evaluate the following applicant details
        against the retrieved historic tenant risk dossier.
        
        Blinded Applicant Input text: {masked_input}
        Retrieved Tenant Records: {tenant_dossier}
        
        You MUST respond in strict JSON matching this schema precisely:
        {{
            "risk_qualification": "APPROVED" or "REJECTED" or "REFER_TO_COMMITTEE",
            "premium_multiplier": a float between 0.5 and 5.0,
            "identified_hazards": ["string array of hazards"],
            "exclusion_clauses": ["string array of specific policy exclusions"]
        }}
        Do not add conversational commentary, introductory text, or wrapping formatting markers outside the raw JSON object string.
        """

        try:
            llm = ChatBedrock(
                model_id=SecurityConfig.BEDROCK_MODEL_ID,
                region_name=SecurityConfig.AWS_REGION,
                model_kwargs={"temperature": 0.0}
            )
            print(f"[CLOUD CALL] Requesting live risk matrix from Amazon Bedrock ({SecurityConfig.BEDROCK_MODEL_ID})...")
            response = llm.invoke([HumanMessage(content=prompt_narrative)])
            raw_text_payload = response.content.strip()
        except Exception as upstream_fault:
            print(f"[SECURITY ALERT] Upstream Cloud Connection Exception: {str(upstream_fault)}")
            return {
                "loop_counter": current_count + 1,
                "security_exception_flag": True,
                "termination_reason": f"Output Firewall Violation: Live model invocation failed. Details: {str(upstream_fault)}"
            }

    # --- THE FIREWALL PROTECTION LAYER ---
    try:
        # Force the payload through a strict JSON and Pydantic validation cycle
        parsed_json = json.loads(raw_text_payload)
        validated_matrix = UnderwritingRiskMatrix(**parsed_json)
        
        return {
            "loop_counter": current_count + 1,
            "risk_evaluation_raw": raw_text_payload,
            "final_structured_report": validated_matrix.model_dump(),
            "security_exception_flag": False
        }
        
    except (json.JSONDecodeError, ValueError, TypeError) as parsing_err:
        print(f"[SECURITY ALERT] Output Firewall Breached: Malformed structure intercepted. Details: {str(parsing_err)}")
        return {
            "loop_counter": current_count + 1,
            "risk_evaluation_raw": raw_text_payload,
            "security_exception_flag": True,
            "termination_reason": f"Output Firewall Violation: Model output breached Pydantic type constraints. Details: {str(parsing_err)}"
        }