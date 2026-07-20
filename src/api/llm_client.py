import os
import json
import time
import logging
from typing import Dict, Any, Optional
from dotenv import load_dotenv
from pydantic import BaseModel, Field
from google import genai
from google.genai import types
from google.genai.errors import APIError

# Setup logging
logger = logging.getLogger(__name__)

# Load environment variables
load_dotenv()

class LLMClientError(Exception):
    """Base exception for LLM Client."""
    pass

class LLMAPIError(LLMClientError):
    """Raised when the LLM API call fails."""
    pass


class VulnerabilityEvaluation(BaseModel):
    attack_surface: str = Field(
        description="The entry point, component, protocol, port, or parameters exposed to the attack. Written in Japanese."
    )
    payload_structure: str = Field(
        description="The format, structure, or content of the malicious payload. Written in Japanese."
    )
    prerequisites: str = Field(
        description="The pre-requisites required for successful exploitation. Written in Japanese."
    )


class LLMClient:
    """Client for extracting structure from exploit/advisory text using Gemini exclusively."""

    def __init__(
        self,
        api_key: Optional[str] = None,
        model_name: Optional[str] = None
    ):
        """
        Initializes the LLM Client.

        Args:
            api_key: API Key for Gemini.
            model_name: Name of the model to use. Defaults to 'gemini-2.5-flash'.
        """
        env_gemini_key = os.getenv("GEMINI_API_KEY")
        env_llm_key = os.getenv("LLM_API_KEY")

        if not env_gemini_key and not env_llm_key:
            raise ValueError(
                "Neither GEMINI_API_KEY nor LLM_API_KEY is present in environment variables."
            )

        self.api_key = api_key or env_gemini_key or env_llm_key
        self.model_name = model_name or os.getenv("GEMINI_MODEL") or "gemini-3.1-flash-lite"
        self.client = genai.Client(api_key=self.api_key)
        logger.info(f"Initialized Gemini LLMClient using model '{self.model_name}'")

    def _build_prompt(self, text: str) -> str:
        """Helper to build the analysis prompt."""
        return f"""You are a professional security analyst. Analyze the following exploit code or vulnerability advisory text and extract the structural characteristics.

Vulnerability/Exploit Text:
---
{text}
---

Extract the following three fields and return them as a JSON object:
1. attack_surface: The entry point, component, protocol, port, or parameters exposed to the attack.
2. payload_structure: The format, structure, or content of the malicious payload.
3. prerequisites: The pre-requisites required for successful exploitation.

The description/values for each field must be written in Japanese."""

    def _call_llm_api(self, prompt: str) -> str:
        """Calls the configured Gemini API."""
        try:
            response = self.client.models.generate_content(
                model=self.model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=VulnerabilityEvaluation
                )
            )
            if not response.text:
                raise LLMAPIError("Gemini returned an empty response.")
            return response.text
        except APIError as e:
            # Propagate APIError directly to allow status code checks in caller
            raise
        except Exception as e:
            raise LLMAPIError(f"LLM API call failed: {e}") from e

    def analyze_exploit(self, exploit_text: str, max_retries: int = 3) -> Dict[str, Any]:
        """
        Analyzes the exploit code or advisory text to extract Attack Surface, Payload Structure, and Prerequisites.

        Args:
            exploit_text: The text content of the exploit code or security advisory.
            max_retries: Number of retries on parsing failure.

        Returns:
            A dictionary containing the extracted fields mapped to English, Japanese, and snake_case keys.

        Raises:
            LLMClientError: If analysis/parsing fails after max_retries or due to persistent API errors.
        """
        if not exploit_text or not exploit_text.strip():
            raise ValueError("Input exploit_text cannot be empty.")

        prompt = self._build_prompt(exploit_text)
        
        last_error = None
        for attempt in range(1, max_retries + 1):
            try:
                logger.info(f"LLM analysis attempt {attempt}/{max_retries}")
                raw_response = self._call_llm_api(prompt)
                return json.loads(raw_response)
            except APIError as e:
                # If it's a non-retryable client error (e.g. 400 Bad Request, 403 Forbidden, 401 Unauthorized, 404 Not Found), raise immediately.
                # Status code 429 is Too Many Requests, which is retryable.
                status_code = getattr(e, "code", None)
                if status_code and status_code in [400, 401, 403, 404]:
                    logger.error(f"Non-retryable API Error encountered ({status_code}): {e}")
                    raise LLMAPIError(f"Fatal API error: {e}") from e
                
                logger.warning(f"Retryable API Error (attempt {attempt}): {e}")
                last_error = e
            except json.JSONDecodeError as e:
                logger.warning(f"JSON decode failure (attempt {attempt}): {e}")
                last_error = e
            except Exception as e:
                logger.warning(f"Unexpected error during attempt {attempt}: {e}")
                last_error = e

            if attempt < max_retries:
                # Linear backoff with jitter
                sleep_time = (1.5 * attempt) + (0.1 * (attempt % 2))
                time.sleep(sleep_time)

        # If we reached here, all retries failed
        raise LLMClientError(
            f"Failed to analyze exploit text after {max_retries} attempts. Last error: {last_error}"
        ) from last_error
