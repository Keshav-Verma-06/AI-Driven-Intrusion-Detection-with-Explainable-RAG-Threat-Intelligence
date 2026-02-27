"""
LLM Engine Module
=================
Handles LLM integration for generating threat intelligence explanations.
Supports multiple backends: Ollama (local), OpenAI, and fallback to template-based.
"""
import json
import os
import re
from typing import Dict, Any, List, Optional
from abc import ABC, abstractmethod
import httpx
from cachetools import TTLCache

try:
    from app.config import settings
except ImportError:
    from config import settings


# Prompt template for threat explanation
EXPLANATION_PROMPT_TEMPLATE = """You are a Senior SOC Analyst with expertise in threat intelligence and incident response. An anomaly has been detected with the following characteristics:

- **Alert Summary**: {alert_summary}
- **Anomaly Score**: {score}
- **Key Features**: {feature_highlights}

Use the following retrieved threat intelligence context to explain this alert:

---
{retrieved_context}
---

Generate a structured response in JSON format. Your response must be ONLY valid JSON with no additional text:

{{
    "attack_type": "Specific attack name based on the context",
    "mitre_id": "TXXXX (the most relevant MITRE ATT&CK technique ID from the context, or 'Unknown' if not clearly identifiable)",
    "confidence": "HIGH/MEDIUM/LOW based on how well the context matches the alert features",
    "risk_level": "CRITICAL/HIGH/MEDIUM/LOW based on potential impact",
    "explanation": "2-3 sentence human-readable explanation of why this is suspicious and what it likely represents",
    "mitigation_steps": ["Step 1", "Step 2", "Step 3"],
    "cited_sources": ["Source 1 from context", "Source 2 from context"]
}}

CRITICAL RULES:
1. Only use information from the retrieved context. Do not make up facts.
2. If context is insufficient, set confidence to "LOW" and add "Manual review recommended" to explanation.
3. Map feature patterns to MITRE techniques where the context supports it:
   - high port_entropy → T1046 (Network Service Discovery)
   - high conn_rate with multiple destinations → T1498 (DDoS)
   - high failed_auth_count → T1110 (Brute Force)
   - high bytes_out → T1048 (Data Exfiltration)
4. Always cite the sources used from the context.
5. Mitigation steps must be actionable and specific.

Respond with ONLY the JSON object, no markdown formatting or additional text."""


class LLMProvider(ABC):
    """Abstract base class for LLM providers."""
    
    @abstractmethod
    async def generate(self, prompt: str) -> str:
        """Generate response from prompt."""
        pass
    
    @abstractmethod
    def is_available(self) -> bool:
        """Check if provider is available."""
        pass


class OllamaProvider(LLMProvider):
    """Ollama local LLM provider."""
    
    def __init__(
        self,
        model: str = "llama3.2:3b",
        base_url: str = "http://localhost:11434"
    ):
        self.model = model
        self.base_url = base_url
        self._client = httpx.AsyncClient(timeout=120.0)
    
    async def generate(self, prompt: str) -> str:
        """Generate response using Ollama."""
        try:
            response = await self._client.post(
                f"{self.base_url}/api/generate",
                json={
                    "model": self.model,
                    "prompt": prompt,
                    "stream": False,
                    "options": {
                        "temperature": settings.TEMPERATURE,
                        "num_predict": settings.MAX_TOKENS
                    }
                }
            )
            response.raise_for_status()
            return response.json().get("response", "")
        except Exception as e:
            raise RuntimeError(f"Ollama generation failed: {e}")
    
    def is_available(self) -> bool:
        """Check if Ollama is running."""
        try:
            import httpx
            response = httpx.get(f"{self.base_url}/api/version", timeout=5.0)
            return response.status_code == 200
        except:
            return False


class OpenAIProvider(LLMProvider):
    """OpenAI API provider."""
    
    def __init__(
        self,
        model: str = "gpt-4o-mini",
        api_key: Optional[str] = None
    ):
        self.model = model
        self.api_key = api_key or os.getenv("OPENAI_API_KEY")
        self._client = None
    
    async def generate(self, prompt: str) -> str:
        """Generate response using OpenAI."""
        if not self.api_key:
            raise RuntimeError("OpenAI API key not configured")
        
        try:
            import openai
            client = openai.AsyncOpenAI(api_key=self.api_key)
            
            response = await client.chat.completions.create(
                model=self.model,
                messages=[
                    {"role": "system", "content": "You are a Senior SOC Analyst providing threat intelligence explanations."},
                    {"role": "user", "content": prompt}
                ],
                temperature=settings.TEMPERATURE,
                max_tokens=settings.MAX_TOKENS
            )
            return response.choices[0].message.content
        except Exception as e:
            raise RuntimeError(f"OpenAI generation failed: {e}")
    
    def is_available(self) -> bool:
        """Check if OpenAI API key is configured."""
        return bool(self.api_key)


class TemplateProvider(LLMProvider):
    """
    Fallback template-based provider.
    Uses rule-based logic when no LLM is available.
    """
    
    async def generate(self, prompt: str) -> str:
        """Generate response using template logic."""
        # This is a fallback - extract info from prompt and generate template response
        return self._generate_template_response(prompt)
    
    def is_available(self) -> bool:
        """Always available as fallback."""
        return True
    
    def _generate_template_response(self, prompt: str) -> str:
        """Generate template-based response."""
        # Extract key info from prompt
        features_lower = prompt.lower()
        
        # Determine attack type based on features
        if "port_entropy" in features_lower or "unique_dest_port" in features_lower:
            return json.dumps({
                "attack_type": "Network Service Discovery (Port Scan)",
                "mitre_id": "T1046",
                "confidence": "MEDIUM",
                "risk_level": "MEDIUM-HIGH",
                "explanation": "High port entropy and connection patterns suggest reconnaissance activity. The source IP appears to be scanning for open services, which is a common precursor to exploitation attempts.",
                "mitigation_steps": [
                    "Block source IP at firewall",
                    "Review exposed services and close unnecessary ports",
                    "Enable rate limiting for connection attempts"
                ],
                "cited_sources": [
                    "MITRE ATT&CK T1046",
                    "SOC Playbook: Port Scan Response"
                ]
            })
        
        elif "conn_rate" in features_lower or "ddos" in features_lower or "flood" in features_lower:
            return json.dumps({
                "attack_type": "Network Denial of Service",
                "mitre_id": "T1498",
                "confidence": "MEDIUM",
                "risk_level": "HIGH",
                "explanation": "High connection rate indicates potential DoS or DDoS attack. Traffic patterns show volumetric characteristics that could overwhelm network resources.",
                "mitigation_steps": [
                    "Enable DDoS protection service",
                    "Implement rate limiting at network edge",
                    "Consider upstream filtering with ISP"
                ],
                "cited_sources": [
                    "MITRE ATT&CK T1498",
                    "SOC Playbook: DDoS Mitigation"
                ]
            })
        
        elif "failed_auth" in features_lower or "brute" in features_lower or "login" in features_lower:
            return json.dumps({
                "attack_type": "Brute Force Authentication Attack",
                "mitre_id": "T1110",
                "confidence": "MEDIUM",
                "risk_level": "HIGH",
                "explanation": "Multiple failed authentication attempts detected. Pattern suggests automated credential guessing attack targeting user accounts.",
                "mitigation_steps": [
                    "Block attacking IP address",
                    "Enable account lockout policies",
                    "Implement MFA for targeted accounts"
                ],
                "cited_sources": [
                    "MITRE ATT&CK T1110",
                    "SOC Playbook: Brute Force Lockout"
                ]
            })
        
        elif "bytes_out" in features_lower or "exfil" in features_lower:
            return json.dumps({
                "attack_type": "Potential Data Exfiltration",
                "mitre_id": "T1048",
                "confidence": "MEDIUM",
                "risk_level": "CRITICAL",
                "explanation": "Unusual outbound data volume detected. Traffic pattern suggests potential data exfiltration activity that requires immediate investigation.",
                "mitigation_steps": [
                    "Block suspicious destination IPs",
                    "Capture network traffic for forensics",
                    "Investigate source host for compromise"
                ],
                "cited_sources": [
                    "MITRE ATT&CK T1048",
                    "NIST SP 800-61 Incident Handling"
                ]
            })
        
        # Default response
        return json.dumps({
            "attack_type": "Unknown Anomalous Activity",
            "mitre_id": "Unknown",
            "confidence": "LOW",
            "risk_level": "MEDIUM",
            "explanation": "Anomalous network activity detected but pattern does not clearly match known attack signatures. Manual review recommended to determine threat nature.",
            "mitigation_steps": [
                "Document anomaly details",
                "Review source and destination hosts",
                "Escalate to senior analyst for manual review"
            ],
            "cited_sources": [
                "Automated detection - manual review required"
            ]
        })


class LLMEngine:
    """
    Main LLM engine for generating threat explanations.
    
    Automatically selects the best available provider:
    1. Ollama (local) - preferred for offline capability
    2. OpenAI - if API key is configured
    3. Template - fallback when no LLM available
    """
    
    def __init__(self):
        self.providers: List[LLMProvider] = []
        self.active_provider: Optional[LLMProvider] = None
        
        # Response cache
        self.cache = TTLCache(
            maxsize=settings.CACHE_MAX_SIZE,
            ttl=settings.CACHE_TTL
        )
        
        # Initialize providers
        self._init_providers()
    
    def _init_providers(self):
        """Initialize available LLM providers."""
        # Try Ollama first (local, offline capable)
        ollama = OllamaProvider(
            model=settings.OLLAMA_MODEL,
            base_url=settings.OLLAMA_BASE_URL
        )
        self.providers.append(("ollama", ollama))
        
        # Try OpenAI if key configured
        if settings.OPENAI_API_KEY:
            openai = OpenAIProvider(
                model=settings.OPENAI_MODEL,
                api_key=settings.OPENAI_API_KEY
            )
            self.providers.append(("openai", openai))
        
        # Always add template fallback
        template = TemplateProvider()
        self.providers.append(("template", template))
        
        # Select active provider
        self._select_provider()
    
    def _select_provider(self):
        """Select first available provider."""
        for name, provider in self.providers:
            if provider.is_available():
                self.active_provider = provider
                print(f"LLM Engine: Using {name} provider")
                return
        
        # Should never happen (template is always available)
        self.active_provider = self.providers[-1][1]
    
    def get_provider_name(self) -> str:
        """Get name of active provider."""
        for name, provider in self.providers:
            if provider is self.active_provider:
                return name
        return "unknown"
    
    def format_prompt(
        self,
        alert_summary: str,
        score: float,
        feature_highlights: str,
        retrieved_context: str
    ) -> str:
        """Format the explanation prompt."""
        return EXPLANATION_PROMPT_TEMPLATE.format(
            alert_summary=alert_summary,
            score=score,
            feature_highlights=feature_highlights,
            retrieved_context=retrieved_context
        )
    
    def _parse_response(self, response: str) -> Dict[str, Any]:
        """Parse JSON response from LLM."""
        # Try to extract JSON from response
        response = response.strip()
        
        # Remove markdown code blocks if present
        if response.startswith("```"):
            response = re.sub(r'^```(?:json)?\n?', '', response)
            response = re.sub(r'\n?```$', '', response)
        
        try:
            return json.loads(response)
        except json.JSONDecodeError:
            # Try to find JSON object in response
            json_match = re.search(r'\{[\s\S]*\}', response)
            if json_match:
                try:
                    return json.loads(json_match.group())
                except json.JSONDecodeError:
                    pass
            
            # Return error response
            return {
                "attack_type": "Parse Error",
                "mitre_id": "Unknown",
                "confidence": "LOW",
                "risk_level": "MEDIUM",
                "explanation": f"Failed to parse LLM response. Raw output available for review.",
                "mitigation_steps": ["Manual analysis required"],
                "cited_sources": [],
                "raw_response": response[:500]
            }
    
    async def generate_explanation(
        self,
        alert_details: Dict[str, Any],
        retrieved_context: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        Generate threat explanation from alert and context.
        
        Args:
            alert_details: Dict with keys: source_ip, anomaly_score, top_features, attack_hypothesis
            retrieved_context: List of retrieved knowledge chunks
            
        Returns:
            Structured explanation dict
        """
        # Build prompt components
        alert_summary = alert_details.get("attack_hypothesis", 
            f"Anomaly detected from {alert_details.get('source_ip', 'unknown')} with score {alert_details.get('anomaly_score', 0)}")
        
        score = alert_details.get("anomaly_score", 0)
        
        # Format feature highlights
        features = alert_details.get("top_features", {})
        if isinstance(features, dict):
            feature_highlights = ", ".join([f"{k}={v}" for k, v in features.items()])
        elif isinstance(features, list):
            feature_highlights = ", ".join(features)
        else:
            feature_highlights = str(features)
        
        # Format retrieved context
        context_parts = []
        for ctx in retrieved_context:
            source = ctx.get("metadata", {}).get("source", "Unknown")
            section = ctx.get("metadata", {}).get("section", "")
            text = ctx.get("text", "")[:800]  # Limit context length
            context_parts.append(f"[Source: {source}]\n[Section: {section}]\n{text}")
        
        retrieved_context_str = "\n\n---\n\n".join(context_parts) if context_parts else "No relevant context retrieved."
        
        # Format prompt
        prompt = self.format_prompt(
            alert_summary=alert_summary,
            score=score,
            feature_highlights=feature_highlights,
            retrieved_context=retrieved_context_str
        )
        
        # Check cache
        cache_key = hash(prompt)
        if cache_key in self.cache:
            return self.cache[cache_key]
        
        # Generate response
        try:
            response = await self.active_provider.generate(prompt)
            result = self._parse_response(response)
            
            # Add metadata
            result["_provider"] = self.get_provider_name()
            result["_anomaly_score"] = score
            
            # Cache result
            self.cache[cache_key] = result
            
            return result
            
        except Exception as e:
            return {
                "attack_type": "Generation Error",
                "mitre_id": "Unknown",
                "confidence": "LOW",
                "risk_level": "MEDIUM",
                "explanation": f"Error generating explanation: {str(e)}",
                "mitigation_steps": ["Retry or escalate for manual review"],
                "cited_sources": [],
                "_error": str(e),
                "_provider": self.get_provider_name()
            }
    
    def get_status(self) -> Dict[str, Any]:
        """Get engine status."""
        return {
            "active_provider": self.get_provider_name(),
            "providers_available": [
                name for name, p in self.providers if p.is_available()
            ],
            "cache_size": len(self.cache),
            "cache_max_size": settings.CACHE_MAX_SIZE
        }


# Global engine instance
_llm_engine: Optional[LLMEngine] = None


def get_llm_engine() -> LLMEngine:
    """Get or create global LLM engine instance."""
    global _llm_engine
    if _llm_engine is None:
        _llm_engine = LLMEngine()
    return _llm_engine
