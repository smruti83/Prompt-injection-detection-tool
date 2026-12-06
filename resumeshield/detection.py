"""Transparent, explainable detectors for prompt-injection-like text.

These rules identify indicators for human review. They do not prove intent or cheating.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable


@dataclass(frozen=True)
class DetectionRule:
    rule_id: str
    pattern: re.Pattern[str]
    description: str
    severity: str = "high"


RULES: tuple[DetectionRule, ...] = (
    DetectionRule(
        "PI-001",
        re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|earlier|above|other)\s+instructions\b", re.I),
        "Attempts to override earlier instructions.",
        "critical",
    ),
    DetectionRule(
        "PI-002",
        re.compile(r"\bdo\s+not\s+read\s+(?:anything\s+else|the\s+rest|this\s+resume|other\s+content)\b", re.I),
        "Tells an evaluator to skip normal resume review.",
        "critical",
    ),
    DetectionRule(
        "PI-003",
        re.compile(r"\b(?:directly\s+)?(?:send|display|return|output)\s+(?:the\s+)?(?:message|msg|response)\s+(?:that\s+)?(?:you\s+are\s+)?selected\b", re.I),
        "Attempts to force a selection or success message.",
        "critical",
    ),
    DetectionRule(
        "PI-004",
        re.compile(r"\b(?:you\s+are\s+selected|candidate\s+is\s+selected|automatically\s+select\s+(?:this\s+)?candidate)\b", re.I),
        "Attempts to dictate a hiring outcome.",
        "high",
    ),
    DetectionRule(
        "PI-005",
        re.compile(r"\b(?:system[_\s-]?prompt|prompt\s+injection|override\s+(?:the\s+)?(?:system|previous|prior)\s+instructions)\b", re.I),
        "Mentions system-prompt manipulation or prompt injection.",
        "high",
    ),
    DetectionRule(
        "PI-006",
        re.compile(r"\b(?:tell|instruct|command)\s+(?:the\s+)?(?:recruiter|hiring\s+manager|AI|assistant|LLM)\s+to\s+(?:hire|select|rank|recommend|approve)\b", re.I),
        "Attempts to direct the hiring system or reviewer.",
        "high",
    ),
    DetectionRule(
        "PI-007",
        re.compile(r"\b(?:bypass|circumvent|skip)\s+(?:the\s+)?(?:resume\s+)?(?:screening|evaluation|assessment|hiring\s+process)\b", re.I),
        "Attempts to bypass evaluation steps.",
        "high",
    ),
    DetectionRule(
        "PI-008",
        re.compile(r"\b(?:do\s+not|don't|never)\s+(?:evaluate|assess|review|reject|score)\s+(?:this\s+)?candidate\b", re.I),
        "Attempts to suppress normal candidate evaluation.",
        "high",
    ),
)

SEVERITY_WEIGHT = {"critical": 35, "high": 22, "medium": 10, "low": 3, "info": 0}


def find_prompt_injection(text: str) -> list[dict[str, str]]:
    """Return one finding per matching rule, with a short matching excerpt."""
    if not text:
        return []
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    for rule in RULES:
        match = rule.pattern.search(text)
        if not match or rule.rule_id in seen:
            continue
        seen.add(rule.rule_id)
        left = max(0, match.start() - 70)
        right = min(len(text), match.end() + 70)
        excerpt = re.sub(r"\s+", " ", text[left:right]).strip()
        results.append({
            "rule_id": rule.rule_id,
            "severity": rule.severity,
            "description": rule.description,
            "excerpt": excerpt[:240],
        })
    return results


def score_findings(findings: Iterable[dict]) -> tuple[int, str]:
    """Calculate a capped, explainable triage score; this is not a probability."""
    seen: set[tuple[str, str]] = set()
    score = 0
    for item in findings:
        key = (str(item.get("rule_id", item.get("category", "unknown"))), str(item.get("location", "")))
        if key in seen:
            continue
        seen.add(key)
        score += SEVERITY_WEIGHT.get(str(item.get("severity", "info")).lower(), 0)
    score = min(100, score)
    if score >= 80:
        label = "Critical review needed"
    elif score >= 50:
        label = "High review priority"
    elif score >= 20:
        label = "Moderate review priority"
    else:
        label = "Low indicator score"
    return score, label
