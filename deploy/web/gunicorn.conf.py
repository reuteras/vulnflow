"""gunicorn settings for the start page image (deploy/web/Dockerfile).

Only the bind address lives here: it depends on VULNFLOW_WEB_PORT, and the image has no
shell to expand it in the entrypoint. The other options stay on the command line there.
"""

import os

bind = f"0.0.0.0:{os.environ.get('VULNFLOW_WEB_PORT', '8381')}"
