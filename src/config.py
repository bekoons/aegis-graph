# src/config.py
import os
from dotenv import load_dotenv

# Force environment loading from a local .env configuration bundle
load_dotenv()

class SecurityConfig:
    """Central configuration vault governing security controls, key mappings, and cloud targets."""
    
    # Cryptographic Configuration
    JWT_SECRET = os.getenv("AEGIS_JWT_SECRET", "super-secret-dev-key-do-not-use-in-prod-12325!")
    JWT_ALGORITHM = "HS256"
    
    # LangGraph State Constraints
    MAX_GRAPH_LOOP_COUNT = 5
    
    # AWS Bedrock Targets
    # Defaults to inexpensive, high-speed models (e.g., Amazon Nova Micro)
    BEDROCK_MODEL_ID = os.getenv("AWS_BEDROCK_MODEL_ID", "amazon.nova-micro-v1:0")
    AWS_REGION = os.getenv("AWS_DEFAULT_REGION", "us-east-1")