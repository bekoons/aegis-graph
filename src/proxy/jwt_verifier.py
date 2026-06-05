# src/proxy/jwt_verifier.py
import hashlib
import jwt
import time
from typing import Dict, Any
from src.config import SecurityConfig

class SecurityException(Exception):
    """Custom exception raised when a security boundary or auth claim is breached."""
    pass

class JWTClaimsVerifier:
    """Enforces cryptographic signature and Attribute-Based Access Control (ABAC) claim verification."""
    
    @staticmethod
    def _pseudonymize_tenant(raw_tenant_id: str) -> str:
        """
        Transforms a human-readable tenant string into an opaque telemetry token
        using a deterministic salted SHA-256 hash.
        """
        salt = "enterprise-telemetry-blinding-salt-2026!"
        hashed = hashlib.sha256((raw_tenant_id + salt).encode('utf-8')).hexdigest()
        return f"AES_TENANT_ID__{hashed[:16]}"

    @staticmethod
    def verify_and_extract_claims(token: str) -> Dict[str, Any]:
        """
        Decodes a JWT token, verifies its signature and expiration, and extracts 
        the pseudonymized multi-tenant identity parameters required for graph segregation.
        """
        try:
            payload = jwt.decode(
                token, 
                SecurityConfig.JWT_SECRET, 
                algorithms=[SecurityConfig.JWT_ALGORITHM]
            )
            
            # 1. Enforce deterministic claim presence validation FIRST
            required_claims = ["tenant_id", "user_role", "exp"]
            for claim in required_claims:
                if claim not in payload or payload[claim] is None:
                    raise SecurityException(f"Missing mandatory security context claim: {claim}")
            
            # 2. Explicit time-boundary assertion check SECOND
            if payload["exp"] < time.time():
                raise SecurityException("Presented cryptographic access token has expired.")
                
            # 3. Blind the tenant ID right at the edge after it passes verification
            blinded_tenant_id = JWTClaimsVerifier._pseudonymize_tenant(payload["tenant_id"])
            
            return {
                "tenant_id": blinded_tenant_id,
                "user_role": payload["user_role"],
                "authenticated": True
            }
            
        except jwt.ExpiredSignatureError:
            raise SecurityException("Cryptographic signature validation failed: Token expired.")
        except jwt.InvalidTokenError as e:
            if "Missing mandatory" in str(e):
                raise e
            raise SecurityException(f"Cryptographic edge violation: Malformed or untrusted token payload. Details: {str(e)}")