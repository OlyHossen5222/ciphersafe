#!/usr/bin/env python3
"""
================================================================================
 CipherSafe — Local Password Manager & Breach Monitor
================================================================================
 Author  : Autonomous Lead Cybersecurity Engineer
 Version : 1.0.0
 License : MIT
 
 Usage:
   python main.py run
================================================================================
"""

import sys
import argparse
import os

# Ensure project root is on sys.path
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from config.settings import Config
from web.app import app

def main():
    parser = argparse.ArgumentParser(description="CipherSafe - Local Password Manager")
    parser.add_argument("command", choices=["run"], help="Command to run")
    parser.add_argument("--host", default=Config.HOST, help="Host to bind to")
    parser.add_argument("--port", type=int, default=Config.PORT, help="Port to bind to")
    parser.add_argument("--debug", action="store_true", help="Enable debug mode")
    args = parser.parse_args()

    if args.command == "run":
        print(f"\n🚀 CipherSafe is running securely at http://{args.host}:{args.port}")
        print("Press Ctrl+C to exit.\n")
        
        app.run(host=args.host, port=args.port, debug=args.debug or Config.DEBUG)

if __name__ == "__main__":
    sys.exit(main())
