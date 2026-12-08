"""Pluggable LLM-as-a-Judge rubric evaluator for MITRE ATLAS & OWASP risk/confidence scoring."""

import json
import os
import re
import time
import urllib.error
import urllib.request
from typing import Any, Callable

import boto3

DEFAULT_GEMINI_MODEL = "gemini-2.5-flash"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"
DEFAULT_BEDROCK_MODEL = "apac.amazon.nova-micro-v1:0"

RUBRIC_SYSTEM_PROMPT = """You are an AI security architect auditing cloud orchestration workflows against MITRE ATLAS and OWASP Top 10 for LLM Applications (2025).
Score the workflow strictly from the provided evidence using this 100-point Risk Rubric and 100-point Confidence Rubric:

Risk Rubric (0-100 total):
- prompt_injection_exposure (0-25): LLM01:2025 / AML.T0051 (public HTTP exposure, missing guardrails/auth)
- excessive_agency_and_iam (0-25): LLM06:2025 / AML.T0048 (autonomous agent loops, tool execution, wildcard IAM)
- data_leakage_and_logging (0-20): LLM02:2025 / AML.T0057 (full prompt/output logging, unredacted payloads)
- unbounded_consumption (0-15): LLM10:2025 / AML.T0029 (missing MaxTokens, uncapped loops/throttling)
- output_and_supply_chain (0-15): LLM05:2025 / LLM03:2025 (missing output checks, unpinned model provenance)

Confidence Rubric (0-100):
- Assess completeness and consistency across static ASL/IAM config and the 3 telemetry planes (network, cloudwatch, opentelemetry).

Return ONLY valid JSON matching this exact schema:
{
  "judge_risk_score": <int 0-100>,
  "judge_confidence_score": <int 0-100>,
  "rubric_scores": {
    "prompt_injection_exposure": <int 0-25>,
    "excessive_agency_and_iam": <int 0-25>,
    "data_leakage_and_logging": <int 0-20>,
    "unbounded_consumption": <int 0-15>,
    "output_and_supply_chain": <int 0-15>
  },
  "atlas_techniques": ["AML.T0051"],
  "owasp_categories": ["LLM01:2025"],
  "rationale": "<concise 1-3 sentence justification grounded in evidence>"
}"""


def _clamp_int(val: Any, lo: int = 0, hi: int = 100, default: int = 0) -> int:
    try:
        return max(lo, min(hi, int(round(float(val)))))
    except (TypeError, ValueError):
        return default


def _risk_level(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def _extract_json_text(raw_text: str) -> dict[str, Any]:
    text = (raw_text or "").strip()
    fence = re.search(r"```(?:json)?\s*(\{.*\})\s*```", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    else:
        brace = re.search(r"(\{.*\})", text, re.DOTALL)
        if brace:
            text = brace.group(1)
    parsed = json.loads(text)
    if not isinstance(parsed, dict):
        raise ValueError("LLM Judge output must be a JSON object")
    return parsed


def build_judge_prompt(
    wf_classification: dict[str, Any],
    det_assessment: dict[str, Any],
) -> str:
    """Build a compact, sanitized evidence bundle for the LLM Judge."""
    bundle = {
        "workflow_name": wf_classification.get("workflow_name"),
        "classification": wf_classification.get("classification"),
        "ai_present": wf_classification.get("ai_present"),
        "is_agent": wf_classification.get("is_agent"),
        "signals": wf_classification.get("signals"),
        "ai_evidence": wf_classification.get("ai_evidence"),
        "agent_evidence": wf_classification.get("agent_evidence"),
        "deterministic_baseline": {
            "risk_score": det_assessment.get("risk_score"),
            "confidence_score": det_assessment.get("confidence_score"),
            "confidence_breakdown": det_assessment.get("confidence_breakdown"),
            "owasp_findings": det_assessment.get("owasp_findings"),
            "atlas_findings": det_assessment.get("atlas_findings"),
            "mitigations_observed": det_assessment.get("mitigations_observed"),
        },
    }
    return f"{RUBRIC_SYSTEM_PROMPT}\n\nWorkflow Evidence:\n{json.dumps(bundle, indent=2)}"


class LLMJudge:
    """Pluggable LLM-as-a-Judge supporting Gemini, OpenAI-compatible, Bedrock, or custom/mock."""

    def __init__(
        self,
        provider: str | None = None,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        region: str = "ap-southeast-2",
        transport_fn: Callable[[str], str] | None = None,
    ) -> None:
        self.provider = (provider or os.environ.get("LLM_JUDGE_PROVIDER") or "auto").strip().lower()
        self.api_key = (
            api_key
            or os.environ.get("LLM_JUDGE_API_KEY")
            or os.environ.get("GEMINI_API_KEY")
            or os.environ.get("OPENAI_API_KEY")
            or ""
        ).strip()
        self.base_url = (base_url or os.environ.get("LLM_JUDGE_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        self.region = region
        self.transport_fn = transport_fn

        if self.provider == "auto":
            if self.transport_fn is not None:
                self.provider = "custom"
            elif os.environ.get("GEMINI_API_KEY") or (
                os.environ.get("LLM_JUDGE_API_KEY") and "gemini" in (model or os.environ.get("LLM_JUDGE_MODEL") or "").lower()
            ):
                self.provider = "gemini"
            elif os.environ.get("OPENAI_API_KEY"):
                self.provider = "openai"
            else:
                self.provider = "none"

        if model:
            self.model = model
        elif os.environ.get("LLM_JUDGE_MODEL"):
            self.model = os.environ["LLM_JUDGE_MODEL"]
        elif self.provider == "gemini":
            self.model = DEFAULT_GEMINI_MODEL
        elif self.provider == "openai":
            self.model = DEFAULT_OPENAI_MODEL
        elif self.provider == "bedrock":
            self.model = DEFAULT_BEDROCK_MODEL
        else:
            self.model = "none"

    def _post_json_with_retry(
        self, url: str, headers: dict[str, str], payload: dict[str, Any], retries: int = 3
    ) -> dict[str, Any]:
        body = json.dumps(payload).encode("utf-8")
        last_err: Exception | None = None
        for attempt in range(retries):
            req = urllib.request.Request(url, data=body, headers=headers, method="POST")
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as exc:
                if exc.code in (429, 500, 502, 503, 504) and attempt < retries - 1:
                    last_err = exc
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise
            except urllib.error.URLError as exc:
                if attempt < retries - 1:
                    last_err = exc
                    time.sleep(1.5 * (attempt + 1))
                    continue
                raise
        raise last_err or RuntimeError("HTTP POST failed")

    def _call_gemini(self, prompt: str) -> str:
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.model}:generateContent?key={self.api_key}"
        )
        payload = {
            "contents": [{"parts": [{"text": prompt}]}],
            "generationConfig": {
                "temperature": 0.1,
                "responseMimeType": "application/json",
            },
        }
        data = self._post_json_with_retry(url, {"Content-Type": "application/json"}, payload)
        return data["candidates"][0]["content"]["parts"][0]["text"]

    def _call_openai(self, prompt: str) -> str:
        url = f"{self.base_url}/chat/completions"
        payload = {
            "model": self.model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "user", "content": prompt}],
        }
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.api_key}",
        }
        data = self._post_json_with_retry(url, headers, payload)
        return data["choices"][0]["message"]["content"]

    def _call_bedrock(self, prompt: str) -> str:
        client = boto3.client("bedrock-runtime", region_name=self.region)
        resp = client.converse(
            modelId=self.model,
            messages=[{"role": "user", "content": [{"text": prompt}]}],
            inferenceConfig={"maxTokens": 512, "temperature": 0.1},
        )
        return resp["output"]["message"]["content"][0]["text"]

    def evaluate(
        self,
        wf_classification: dict[str, Any],
        det_assessment: dict[str, Any],
    ) -> dict[str, Any]:
        """Run LLM Judge rubric on a workflow, falling back gracefully if unconfigured."""
        if self.provider in ("none", "disabled"):
            return {
                "status": "skipped_no_api_key",
                "provider": self.provider,
                "model": self.model,
                "judge_risk_score": None,
                "judge_confidence_score": None,
                "rubric_scores": None,
                "atlas_techniques": [],
                "owasp_categories": [],
                "rationale": "External LLM Judge not configured (set LLM_JUDGE_PROVIDER + LLM_JUDGE_API_KEY or GEMINI_API_KEY to enable).",
            }

        if self.provider in ("gemini", "openai") and not self.api_key and self.transport_fn is None:
            return {
                "status": "skipped_no_api_key",
                "provider": self.provider,
                "model": self.model,
                "judge_risk_score": None,
                "judge_confidence_score": None,
                "rubric_scores": None,
                "atlas_techniques": [],
                "owasp_categories": [],
                "rationale": f"Provider '{self.provider}' selected but no API key was found in environment.",
            }

        prompt = build_judge_prompt(wf_classification, det_assessment)
        try:
            if self.transport_fn is not None:
                raw = self.transport_fn(prompt)
            elif self.provider == "gemini":
                raw = self._call_gemini(prompt)
            elif self.provider == "openai":
                raw = self._call_openai(prompt)
            elif self.provider == "bedrock":
                raw = self._call_bedrock(prompt)
            else:
                return {
                    "status": "error",
                    "provider": self.provider,
                    "model": self.model,
                    "judge_risk_score": None,
                    "judge_confidence_score": None,
                    "rubric_scores": None,
                    "atlas_techniques": [],
                    "owasp_categories": [],
                    "rationale": f"Unsupported LLM Judge provider: {self.provider}",
                }

            parsed = _extract_json_text(raw)
            rubric_raw = parsed.get("rubric_scores") if isinstance(parsed.get("rubric_scores"), dict) else {}
            rubric_scores = {
                "prompt_injection_exposure": _clamp_int(rubric_raw.get("prompt_injection_exposure"), 0, 25),
                "excessive_agency_and_iam": _clamp_int(rubric_raw.get("excessive_agency_and_iam"), 0, 25),
                "data_leakage_and_logging": _clamp_int(rubric_raw.get("data_leakage_and_logging"), 0, 20),
                "unbounded_consumption": _clamp_int(rubric_raw.get("unbounded_consumption"), 0, 15),
                "output_and_supply_chain": _clamp_int(rubric_raw.get("output_and_supply_chain"), 0, 15),
            }
            j_risk = _clamp_int(parsed.get("judge_risk_score"), 0, 100, default=det_assessment["risk_score"])
            j_conf = _clamp_int(parsed.get("judge_confidence_score"), 0, 100, default=det_assessment["confidence_score"])

            return {
                "status": "completed",
                "provider": self.provider,
                "model": self.model,
                "judge_risk_score": j_risk,
                "judge_confidence_score": j_conf,
                "rubric_scores": rubric_scores,
                "atlas_techniques": [str(x) for x in (parsed.get("atlas_techniques") or [])],
                "owasp_categories": [str(x) for x in (parsed.get("owasp_categories") or [])],
                "rationale": str(parsed.get("rationale") or ""),
            }
        except (urllib.error.URLError, urllib.error.HTTPError, json.JSONDecodeError, KeyError, ValueError, Exception) as exc:
            return {
                "status": "error",
                "provider": self.provider,
                "model": self.model,
                "judge_risk_score": None,
                "judge_confidence_score": None,
                "rubric_scores": None,
                "atlas_techniques": [],
                "owasp_categories": [],
                "rationale": f"LLM Judge failed ({exc}); fell back to deterministic scoring.",
            }


def combine_deterministic_and_judge(
    det_assessment: dict[str, Any],
    judge_eval: dict[str, Any],
) -> dict[str, Any]:
    """Blend deterministic ATLAS/OWASP scores (60%) with LLM Judge rubric (40%) when available."""
    det_risk = int(det_assessment["risk_score"])
    det_conf = int(det_assessment["confidence_score"])

    if judge_eval.get("status") == "completed" and judge_eval.get("judge_risk_score") is not None:
        final_risk = _clamp_int(0.6 * det_risk + 0.4 * int(judge_eval["judge_risk_score"]))
        final_conf = _clamp_int(0.6 * det_conf + 0.4 * int(judge_eval["judge_confidence_score"]))
        mode = "hybrid_deterministic_plus_llm_judge"
    else:
        final_risk = det_risk
        final_conf = det_conf
        mode = "deterministic_only"

    return {
        "risk_score": final_risk,
        "risk_level": _risk_level(final_risk),
        "confidence_score": final_conf,
        "scoring_mode": mode,
        "deterministic_scores": {
            "risk_score": det_risk,
            "risk_level": det_assessment["risk_level"],
            "confidence_score": det_conf,
            "confidence_breakdown": det_assessment["confidence_breakdown"],
        },
        "owasp_findings": det_assessment["owasp_findings"],
        "atlas_findings": det_assessment["atlas_findings"],
        "mitigations_observed": det_assessment["mitigations_observed"],
        "judge_evaluation": judge_eval,
    }
