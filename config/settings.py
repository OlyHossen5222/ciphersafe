"""
CipherSafe — Configuration Management
=====================================
"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
DB_PATH  = DATA_DIR / "ciphersafe.db"

DATA_DIR.mkdir(exist_ok=True)

class Config:
    HOST = os.getenv("CS_HOST", "127.0.0.1")
    PORT = int(os.getenv("CS_PORT", "5050"))
    DEBUG = os.getenv("CS_DEBUG", "false").lower() == "true"
    SECRET_KEY = os.getenv("CS_SECRET", "ciphersafe-flask-secret-2025")
    DB_PATH = DB_PATH
