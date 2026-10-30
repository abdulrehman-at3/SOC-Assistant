#!/usr/bin/env python3
"""Start SOCAssist:  python run.py   ->  http://127.0.0.1:5000"""
import os

from backend.app import create_app

app = create_app()

if __name__ == "__main__":
    host = os.getenv("SOCASSIST_HOST", "127.0.0.1")          # loopback by default - never exposed to the network unless you ask
    port = int(os.getenv("SOCASSIST_PORT") or os.getenv("PORT") or "5000")
    print(f"\n  SOCAssist running at http://{host}:{port}   (Ctrl+C to stop)\n")
    app.run(host=host, port=port, debug=os.getenv("FLASK_DEBUG") == "1")
