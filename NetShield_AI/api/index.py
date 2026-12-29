import os
import sys

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT_DIR not in sys.path:
    sys.path.insert(0, ROOT_DIR)

from backend.app import app
from backend.database import init_db
from backend.seed_data import seed_database

# Ensure database schema and seed data exist on serverless cold start
init_db()
seed_database()
