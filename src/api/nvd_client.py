import os
import time
import logging
import requests
from typing import Optional, Dict, Any

# Set up logging
logger = logging.getLogger("NVDClient")

# Load environment variables if python-dotenv is available
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    logger.debug("python-dotenv is not installed; skipping automatic dotenv loading.")


class NVDClient:
    """
    An HTTP client for interacting with the NVD API v2.0.
    """
    def __init__(self, api_key: Optional[str] = None, base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"):
        """
        Initializes the NVD Client.
        
        Args:
            api_key: The NVD API key. If not provided, it will be read from the NVD_API_KEY environment variable.
            base_url: The base URL for the NVD API (defaults to NVD API v2.0 endpoint).
        """
        self.base_url = base_url
        self.api_key = api_key or os.getenv("NVD_API_KEY")
        
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": "ChitekiVulnerabilityEvaluator/1.0"
        })
        if self.api_key:
            self.session.headers["apiKey"] = self.api_key
            logger.info("NVD API Key loaded successfully.")
        else:
            logger.warning("No NVD API Key provided or found in environment. Public rate limits will apply.")

    def _request_with_retries(
        self,
        params: dict,
        max_retries: int = 5,
        base_delay: float = 2.0,
        error_context: str = ""
    ) -> Dict[str, Any]:
        """
        Executes an HTTP GET request with retry logic for rate limiting and server errors.
        """
        for attempt in range(max_retries):
            try:
                logger.info(
                    f"Requesting NVD data {error_context} "
                    f"(Attempt {attempt + 1}/{max_retries})"
                )
                
                # NVD API v2.0 can sometimes be slow; set a reasonable timeout (e.g. 60s)
                response = self.session.get(
                    self.base_url,
                    params=params,
                    timeout=60
                )
                
                # Check for rate limiting (429) or temporary server errors (503, 504)
                if response.status_code in (429, 503, 504):
                    delay = base_delay * (2 ** attempt)
                    logger.warning(
                        f"NVD API returned status code {response.status_code}. "
                        f"Retrying in {delay:.2f} seconds..."
                    )
                    time.sleep(delay)
                    continue
                
                # Raise an error for other HTTP error codes
                response.raise_for_status()
                
                # Parse JSON
                return response.json()
                
            except (requests.RequestException, ValueError) as e:
                if attempt == max_retries - 1:
                    logger.error(f"Failed to fetch {error_context} after {max_retries} attempts.")
                    raise e
                
                delay = base_delay * (2 ** attempt)
                logger.warning(f"Request or JSON parsing failed: {e}. Retrying in {delay:.2f} seconds...")
                time.sleep(delay)
                
        raise RuntimeError("Retry loop exited unexpectedly.")

    def fetch_page(
        self, 
        start_index: int, 
        results_per_page: int = 2000, 
        max_retries: int = 5, 
        base_delay: float = 2.0
    ) -> Dict[str, Any]:
        """
        Fetches a single page of CVEs from the NVD API.
        """
        params = {
            "startIndex": start_index,
            "resultsPerPage": results_per_page
        }
        return self._request_with_retries(
            params=params,
            max_retries=max_retries,
            base_delay=base_delay,
            error_context=f"startIndex={start_index}, resultsPerPage={results_per_page}"
        )

    def fetch_cve_by_id(
        self,
        cve_id: str,
        max_retries: int = 5,
        base_delay: float = 2.0
    ) -> Dict[str, Any]:
        """
        Fetches a single CVE by its CVE ID from the NVD API.
        """
        params = {"cveId": cve_id}
        return self._request_with_retries(
            params=params,
            max_retries=max_retries,
            base_delay=base_delay,
            error_context=f"CVE ID: {cve_id}"
        )
