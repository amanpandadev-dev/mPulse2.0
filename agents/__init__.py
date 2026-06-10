"""
AI Agents Module

Role-bounded AI agents for threat analysis via Ollama.
"""

from __future__ import annotations

from agents.base import BaseAgent, OllamaClient
from agents.analysis_agent import AnalysisAgent

__all__ = [
    "BaseAgent",
    "OllamaClient",
    "AnalysisAgent",
]
