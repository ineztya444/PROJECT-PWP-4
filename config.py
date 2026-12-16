import os 
from dotenv import load_dotenv
load_dotenv()
DB_UMKM = {
    "host": os.getenv("PGHOST"),
    "port": os.getenv("PGPORT"),
    "user": os.getenv("PGUSER"),
    "password": os.getenv("PGPASSWORD"),
    "dbname": os.getenv("PGDATABASE"),
}
SECRET_KEY = os.getenv("SECRET_KEY")