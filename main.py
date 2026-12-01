# =============================================================================
# aviation_ci_app | Local FastAPI service entry point
#
# Responsibility: Preserve existing PyCharm startup behavior while launching the aviation_ci_app application on
#   loopback.
# Design boundary: API routing and all intelligence processing live in imported backend modules.
# =============================================================================

"""aviation_ci_app FastAPI entrypoint.

Keep this file named main.py for existing PyCharm run configurations.
"""

import os

# Initialize LiteLLM local-model cost behavior before importing agents/CrewAI.
os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")

# Import the shared FastAPI application without duplicating route definitions.
from ews_api import app
from ews_state import logger
import uvicorn

# Expose the development service on loopback by default; override via .env if needed.
if __name__ == "__main__":
    host = os.getenv("EWS_HOST", "127.0.0.1")
    port = int(os.getenv("EWS_PORT", "8000"))
    logger.info("Starting local Aerospace EWS server on %s:%s...", host, port)
    uvicorn.run(app, host=host, port=port)
