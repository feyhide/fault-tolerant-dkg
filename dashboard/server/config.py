"""Shared dashboard API configuration."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOST = "127.0.0.1"
PORT = 8765
ALLOWED_ORIGINS = {"http://localhost:5173", "http://127.0.0.1:5173"}
