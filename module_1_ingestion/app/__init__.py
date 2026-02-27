"""
Module 1: Scalable Data Ingestion & Normalization Layer

This module provides the foundation for ingesting heterogeneous security logs
(Firewall, Web, System, Network Flow) and normalizing them into a unified schema
for downstream anomaly detection and RAG-based threat intelligence.

Architecture: FastAPI Gateway -> Pydantic Validation -> Async Kafka Producer
"""

__version__ = "1.0.0"
__author__ = "Security Data Architecture Team"
