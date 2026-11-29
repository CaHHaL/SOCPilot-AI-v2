"""
SOCPilot AI Dashboard — One-Click Launcher
==========================================
Run this from the project root:
  python dashboard/start_dashboard.py

Opens the dashboard at http://localhost:8080
"""
import os
import sys
import time
import webbrowser
from pathlib import Path

# Ensure we're running from the right place
ROOT = Path(__file__).parent.parent
os.chdir(ROOT)

print("""
╔══════════════════════════════════════════════════════╗
║         SOCPilot AI — Dashboard Launcher             ║
║   Production-grade Security Operations Dashboard     ║
╚══════════════════════════════════════════════════════╝
""")

print("📂 Project root:", ROOT)
print("📊 Reports directory:", ROOT / "reports")
print("🌐 Dashboard URL: http://localhost:8080")
print()

# Dependencies must be installed beforehand (pip install -r requirements.txt).
# Installing packages automatically at start-up was removed: it hides problems and is unsafe.
try:
    import fastapi  # noqa: F401
    import uvicorn  # noqa: F401
except ImportError:
    sys.exit("Missing dependencies. Run:  pip install -r requirements.txt")

print("✅ All dependencies available")
print()
print("🚀 Starting SOCPilot Dashboard API server...")
print("   Press Ctrl+C to stop\n")

# Open browser after a short delay
def open_browser():
    time.sleep(2)
    webbrowser.open("http://localhost:8080")

import threading
threading.Thread(target=open_browser, daemon=True).start()

# Start the server
import uvicorn
uvicorn.run(
    "dashboard.api_server:app",
    host="0.0.0.0",
    port=8080,
    reload=False,
    log_level="info",
)
