#!/usr/bin/env python3
"""SigmaForge — Universal Detection Rule Converter"""

import os

from app import create_app

app = create_app()

if __name__ == "__main__":
    debug = os.environ.get("SIGMAFORGE_DEBUG", "").lower() in ("1", "true", "yes")
    host = os.environ.get("SIGMAFORGE_HOST", "127.0.0.1")
    port = int(os.environ.get("SIGMAFORGE_PORT", "5000"))
    app.run(debug=debug, host=host, port=port)
