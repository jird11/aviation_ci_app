"""Centralized registry of LLM providers, API-key env vars, and per-model token pricing."""

from __future__ import annotations

import json
import os
from typing import Dict

PROVIDER_API_KEY_VARS: Dict[str, str] = {
    "gemini": "GEMINI_API_KEY",
    "openai": "OPENAI_API_KEY",
    "openrouter": "OPENROUTER_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "cohere": "COHERE_API_KEY",
    "groq": "GROQ_API_KEY",
}

PRICING_BY_MODEL: Dict[str, Dict[str, float]] = {
    "openrouter/google/gemini-3-flash-preview": {"cost_per_1k_input_usd": 0.0005, "cost_per_1k_output_usd": 0.003},
    "google/gemini-3-flash-preview": {"cost_per_1k_input_usd": 0.0005, "cost_per_1k_output_usd": 0.003},
    "openrouter/google/gemini-2.5-flash": {"cost_per_1k_input_usd": 0.0003, "cost_per_1k_output_usd": 0.0025},
    "google/gemini-2.5-flash": {"cost_per_1k_input_usd": 0.0003, "cost_per_1k_output_usd": 0.0025},
    "openrouter/openai/gpt-4o-mini": {"cost_per_1k_input_usd": 0.00015, "cost_per_1k_output_usd": 0.0006},
    "openai/gpt-4o-mini": {"cost_per_1k_input_usd": 0.00015, "cost_per_1k_output_usd": 0.0006},
    "gemini-3.5-flash-lite": {"cost_per_1k_input_usd": 0.0003, "cost_per_1k_output_usd": 0.0025},
    "openrouter/google/gemini-3.5-flash-lite": {"cost_per_1k_input_usd": 0.0003, "cost_per_1k_output_usd": 0.0025},
    "google/gemini-3.5-flash-lite": {"cost_per_1k_input_usd": 0.0003, "cost_per_1k_output_usd": 0.0025},
}


def get_pricing_by_model() -> Dict[str, Dict[str, float]]:
    """Return built-in model pricing merged with optional EWS_MODEL_PRICING_JSON overrides."""
    merged = {k: dict(v) for k, v in PRICING_BY_MODEL.items()}
    if raw := os.getenv("EWS_MODEL_PRICING_JSON", "").strip():
        try:
            extra = json.loads(raw)
            if isinstance(extra, dict):
                for model_id, rates in extra.items():
                    if isinstance(rates,
                                  dict) and "cost_per_1k_input_usd" in rates and "cost_per_1k_output_usd" in rates:
                        merged[str(model_id)] = {
                            "cost_per_1k_input_usd": float(rates["cost_per_1k_input_usd"]),
                            "cost_per_1k_output_usd": float(rates["cost_per_1k_output_usd"]),
                        }
        except (ValueError, TypeError):
            pass
    return merged
