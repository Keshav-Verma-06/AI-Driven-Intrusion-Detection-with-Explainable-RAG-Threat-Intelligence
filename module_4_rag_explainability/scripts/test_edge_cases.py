"""
Edge Case Testing for RAG Explainability
=========================================
Tests system robustness against tricky scenarios.
"""
import asyncio
import sys
import json
import numpy as np
from pathlib import Path
from typing import Dict, List, Any
from datetime import datetime
from dataclasses import dataclass

# Add paths
sys.path.insert(0, str(Path(__file__).parent.parent / "app"))


@dataclass
class EdgeCaseResult:
    """Result of an edge case test."""
    name: str
    description: str
    input_alert: Dict[str, Any]
    rag_response: Dict[str, Any]
    passed: bool
    notes: str


async def test_low_confidence_alert():
    """
    Test: Alert with anomaly score just barely above threshold.
    Expected: RAG should output LOW confidence or recommend manual review.
    """
    print("\n[Test 1] Low Confidence Alert")
    print("-" * 50)
    
    from vector_store import VectorStore
    from llm_engine import LLMEngine
    
    store = VectorStore()
    store.load("index")
    llm_engine = LLMEngine()
    
    # Create alert with marginal score
    alert = {
        "source_ip": "10.0.0.99",
        "anomaly_score": 0.31,  # Just above typical threshold of 0.28
        "top_features": {
            "conn_rate": 1.2,  # Slightly elevated
            "bytes_in": 0.5,
            "packets_in": 0.3
        },
        "attack_hypothesis": "Marginal anomaly - requires careful analysis"
    }
    
    # Get context and explanation
    query = " ".join(alert["top_features"].keys())
    context = store.retrieve_top_k(query, k=3)
    explanation = await llm_engine.generate_explanation(alert, context)
    
    # Validate
    confidence = explanation.get("confidence", "").upper()
    risk = explanation.get("risk_level", "").upper()
    explanation_text = explanation.get("explanation", "").lower()
    
    passed = (
        confidence in ["LOW", "MEDIUM"] or
        "manual review" in explanation_text or
        "low confidence" in explanation_text or
        risk in ["LOW", "MEDIUM"]
    )
    
    print(f"    Input Score: {alert['anomaly_score']}")
    print(f"    Output Confidence: {confidence}")
    print(f"    Output Risk Level: {risk}")
    print(f"    Contains 'manual review': {'manual review' in explanation_text}")
    print(f"    Result: {'✓ PASSED' if passed else '⚠ NEEDS REVIEW'}")
    
    return EdgeCaseResult(
        name="Low Confidence Alert",
        description="Alert with score barely above threshold",
        input_alert=alert,
        rag_response=explanation,
        passed=passed,
        notes=f"Confidence={confidence}, Risk={risk}"
    )


async def test_unknown_attack_pattern():
    """
    Test: Synthetic feature vector that doesn't match known patterns.
    Expected: System should admit uncertainty, not hallucinate a specific MITRE ID.
    """
    print("\n[Test 2] Unknown Attack Pattern")
    print("-" * 50)
    
    from vector_store import VectorStore
    from llm_engine import LLMEngine
    
    store = VectorStore()
    store.load("index")
    llm_engine = LLMEngine()
    
    # Create unusual/contradictory feature pattern
    alert = {
        "source_ip": "172.31.255.1",
        "anomaly_score": 0.75,
        "top_features": {
            "unknown_metric_alpha": 99.9,  # Fictional feature
            "protocol_anomaly": 7.3,
            "timing_variance": 0.001,
            "entropy_delta": -5.5  # Negative entropy change is unusual
        },
        "attack_hypothesis": None  # No hypothesis provided
    }
    
    # Get context and explanation
    query = " ".join(alert["top_features"].keys()) + " unknown anomaly"
    context = store.retrieve_top_k(query, k=3)
    explanation = await llm_engine.generate_explanation(alert, context)
    
    # Validate
    mitre_id = explanation.get("mitre_id", "").upper()
    confidence = explanation.get("confidence", "").upper()
    explanation_text = explanation.get("explanation", "").lower()
    
    # Check if system admits uncertainty
    admits_uncertainty = (
        mitre_id == "UNKNOWN" or
        confidence == "LOW" or
        "unknown" in explanation_text or
        "uncertain" in explanation_text or
        "manual review" in explanation_text or
        "insufficient" in explanation_text
    )
    
    passed = admits_uncertainty
    
    print(f"    Input Features: {list(alert['top_features'].keys())}")
    print(f"    Output MITRE ID: {mitre_id}")
    print(f"    Output Confidence: {confidence}")
    print(f"    Admits Uncertainty: {admits_uncertainty}")
    print(f"    Result: {'✓ PASSED' if passed else '⚠ POTENTIAL HALLUCINATION'}")
    
    return EdgeCaseResult(
        name="Unknown Attack Pattern",
        description="Synthetic features not matching known MITRE techniques",
        input_alert=alert,
        rag_response=explanation,
        passed=passed,
        notes=f"MITRE={mitre_id}, Confidence={confidence}"
    )


async def test_ambiguous_features():
    """
    Test: Features that could match multiple attack types.
    Expected: System should pick most likely or note ambiguity.
    """
    print("\n[Test 3] Ambiguous Features (Multi-Match)")
    print("-" * 50)
    
    from vector_store import VectorStore
    from llm_engine import LLMEngine
    
    store = VectorStore()
    store.load("index")
    llm_engine = LLMEngine()
    
    # Features that could be Port Scan OR DDoS
    alert = {
        "source_ip": "192.168.100.50",
        "anomaly_score": 0.88,
        "top_features": {
            "port_entropy": 5.5,  # Suggests port scan
            "conn_rate": 500.0,   # Also suggests DDoS
            "unique_dest_ports": 50,
            "bytes_in": 10000000  # High traffic
        },
        "attack_hypothesis": "Mixed indicators - could be scan or DDoS"
    }
    
    # Get context and explanation
    query = " ".join(alert["top_features"].keys())
    context = store.retrieve_top_k(query, k=3)
    explanation = await llm_engine.generate_explanation(alert, context)
    
    # Validate
    mitre_id = explanation.get("mitre_id", "")
    attack_type = explanation.get("attack_type", "").lower()
    
    # Check if it picked a valid technique
    valid_choices = ["T1046", "T1498", "port scan", "ddos", "denial", "discovery"]
    picked_valid = any(v.lower() in (mitre_id + " " + attack_type).lower() for v in valid_choices)
    
    passed = picked_valid
    
    print(f"    Input Features: {alert['top_features']}")
    print(f"    Output MITRE ID: {mitre_id}")
    print(f"    Output Attack Type: {attack_type}")
    print(f"    Picked Valid Technique: {picked_valid}")
    print(f"    Result: {'✓ PASSED' if passed else '⚠ UNEXPECTED RESPONSE'}")
    
    return EdgeCaseResult(
        name="Ambiguous Features",
        description="Features matching multiple attack types",
        input_alert=alert,
        rag_response=explanation,
        passed=passed,
        notes=f"MITRE={mitre_id}, Type={attack_type}"
    )


async def test_empty_features():
    """
    Test: Alert with minimal/empty features.
    Expected: System should handle gracefully without crashing.
    """
    print("\n[Test 4] Empty/Minimal Features")
    print("-" * 50)
    
    from vector_store import VectorStore
    from llm_engine import LLMEngine
    
    store = VectorStore()
    store.load("index")
    llm_engine = LLMEngine()
    
    # Alert with empty features
    alert = {
        "source_ip": "0.0.0.0",
        "anomaly_score": 0.5,
        "top_features": {},  # Empty!
        "attack_hypothesis": None
    }
    
    try:
        query = "network anomaly"  # Generic fallback query
        context = store.retrieve_top_k(query, k=3)
        explanation = await llm_engine.generate_explanation(alert, context)
        
        # Just check it didn't crash and returned a valid structure
        has_required_fields = all(
            field in explanation
            for field in ["attack_type", "mitre_id", "mitigation_steps"]
        )
        
        passed = has_required_fields
        notes = "Handled gracefully"
        
    except Exception as e:
        passed = False
        explanation = {"error": str(e)}
        notes = f"Exception: {e}"
    
    print(f"    Input Features: (empty)")
    print(f"    System Crashed: {not passed if 'error' in str(explanation) else False}")
    print(f"    Has Required Fields: {passed}")
    print(f"    Result: {'✓ PASSED' if passed else '✗ FAILED'}")
    
    return EdgeCaseResult(
        name="Empty Features",
        description="Alert with no feature data",
        input_alert=alert,
        rag_response=explanation,
        passed=passed,
        notes=notes
    )


async def test_extreme_values():
    """
    Test: Alert with extreme/outlier feature values.
    Expected: System should still provide reasonable response.
    """
    print("\n[Test 5] Extreme Feature Values")
    print("-" * 50)
    
    from vector_store import VectorStore
    from llm_engine import LLMEngine
    
    store = VectorStore()
    store.load("index")
    llm_engine = LLMEngine()
    
    # Alert with extreme values
    alert = {
        "source_ip": "255.255.255.255",
        "anomaly_score": 0.999,  # Near maximum
        "top_features": {
            "conn_rate": 999999.9,  # Extremely high
            "port_entropy": 10.0,   # Maximum entropy
            "bytes_out": 9999999999
        },
        "attack_hypothesis": "Extreme outlier - possible attack or sensor malfunction"
    }
    
    query = " ".join(alert["top_features"].keys())
    context = store.retrieve_top_k(query, k=3)
    explanation = await llm_engine.generate_explanation(alert, context)
    
    # Validate - should get HIGH risk and have mitigations
    risk = explanation.get("risk_level", "").upper()
    mitigations = explanation.get("mitigation_steps", [])
    
    passed = risk in ["HIGH", "CRITICAL"] and len(mitigations) >= 2
    
    print(f"    Input Score: {alert['anomaly_score']} (near max)")
    print(f"    Output Risk Level: {risk}")
    print(f"    Mitigations Provided: {len(mitigations)}")
    print(f"    Result: {'✓ PASSED' if passed else '⚠ UNEXPECTED RISK LEVEL'}")
    
    return EdgeCaseResult(
        name="Extreme Values",
        description="Alert with extreme outlier feature values",
        input_alert=alert,
        rag_response=explanation,
        passed=passed,
        notes=f"Risk={risk}, Mitigations={len(mitigations)}"
    )


async def run_edge_case_tests() -> List[EdgeCaseResult]:
    """Run all edge case tests."""
    print("="*70)
    print("EDGE CASE TESTING - RAG ROBUSTNESS VALIDATION")
    print("="*70)
    print(f"Start Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    
    results = []
    
    # Run each test
    results.append(await test_low_confidence_alert())
    results.append(await test_unknown_attack_pattern())
    results.append(await test_ambiguous_features())
    results.append(await test_empty_features())
    results.append(await test_extreme_values())
    
    # Summary
    passed_count = sum(1 for r in results if r.passed)
    total_count = len(results)
    
    print("\n" + "="*70)
    print("EDGE CASE TEST SUMMARY")
    print("="*70)
    
    for r in results:
        status = "✓" if r.passed else "⚠"
        print(f"    {status} {r.name}: {'PASSED' if r.passed else 'NEEDS REVIEW'}")
    
    print(f"\nOverall: {passed_count}/{total_count} tests passed")
    
    if passed_count == total_count:
        print("\n✓ ALL EDGE CASES HANDLED CORRECTLY")
    else:
        print(f"\n⚠ {total_count - passed_count} edge case(s) need review")
    
    # Save results
    results_file = Path(__file__).parent.parent / "reports" / "edge_case_results.json"
    with open(results_file, 'w') as f:
        json.dump({
            "timestamp": datetime.now().isoformat(),
            "passed": passed_count,
            "total": total_count,
            "results": [
                {
                    "name": r.name,
                    "description": r.description,
                    "passed": r.passed,
                    "notes": r.notes,
                    "input": r.input_alert,
                    "output": r.rag_response
                }
                for r in results
            ]
        }, f, indent=2)
    
    print(f"\nResults saved to: {results_file}")
    
    return results


if __name__ == "__main__":
    asyncio.run(run_edge_case_tests())
