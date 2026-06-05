# src/proxy/token_vault.py
import re
from typing import Dict, List, Optional

class DynamicTokenVault:
    """A bidirectional, stateful tokenization tier masking raw PII data."""
    
    def __init__(self):
        # Two-way index maps for deterministic dynamic de-tokenization
        self._surrogate_to_raw: Dict[str, str] = {}
        self._raw_to_surrogate: Dict[str, str] = {}
        self._counter = 1000
        
        # Pre-compiled regular expressions for structured enterprise PII
        self._regex_patterns = {
            "EMAIL": re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'),
            "SSN": re.compile(r'\b\d{3}-\d{2}-\d{4}\b')
        }

    def _generate_surrogate(self, label: str) -> str:
        """Generates a unique, structured surrogate token string."""
        self._counter += 1
        return f"AES_SURROG__{label}__{self._counter}"

    def tokenize_text(self, text: str, named_entities: Optional[List[str]] = None) -> str:
        """
        Scans inbound text, strips explicit regex patterns and user-supplied 
        named entities, replacing them with context-preserving surrogate keys.
        """
        if not text:
            return ""
            
        modified_text = text
        
        # 1. Process deterministic structured regular expression patterns (Emails, SSNs)
        for label, pattern in self._regex_patterns.items():
            matches = pattern.findall(modified_text)
            for match in matches:
                if match not in self._raw_to_surrogate:
                    surrogate = self._generate_surrogate(label)
                    self._raw_to_surrogate[match] = surrogate
                    self._surrogate_to_raw[surrogate] = match
                modified_text = modified_text.replace(match, self._raw_to_surrogate[match])
                
        # 2. Process arbitrary linguistic Named Entities (e.g., Client Names, Company Names)
        if named_entities:
            for entity in named_entities:
                # Enforce case-insensitive word boundary matching to ensure precise substitution
                escaped_entity = re.escape(entity)
                compiled_entity = re.compile(fr'\b{escaped_entity}\b', re.IGNORECASE)
                
                finds = compiled_entity.findall(modified_text)
                for find in finds:
                    # Maintain structural integrity if an entity shows up multiple times
                    if find not in self._raw_to_surrogate:
                        surrogate = self._generate_surrogate("ENTITY")
                        self._raw_to_surrogate[find] = surrogate
                        self._surrogate_to_raw[surrogate] = find
                    modified_text = compiled_entity.sub(self._raw_to_surrogate[find], modified_text)
                    
        return modified_text

    def detokenize_text(self, tokenized_text: str) -> str:
        """
        Reverses surrogate modifications at the egress boundary prior to delivery 
        to an authorized, authenticated client interface.
        """
        if not tokenized_text:
            return ""
            
        restored_text = tokenized_text
        for surrogate, raw_value in self._surrogate_to_raw.items():
            restored_text = restored_text.replace(surrogate, raw_value)
        return restored_text