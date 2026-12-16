import psycopg
from config import DB_UMKM

try:
    conn = psycopg.connect(**DB_UMKM)

    print("Koneksi database berhasil!")

    cursor = conn.cursor()
    cursor.execute("SELECT current_database();")

    print("Database:", cursor.fetchone()[0])

    cursor.close()
    conn.close()

except Exception as e:
    print("Koneksi gagal:", e)