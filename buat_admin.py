"""Membuat akun admin pertama:  python buat_admin.py"""
from getpass import getpass

from app.auth import cek_akun, cek_duplikat, cek_password, db
from app.routes import tambah_pengguna

nama = input("Username: ").strip()
email = input("Email: ").strip().lower()
password = getpass("Password: ")
salah = cek_akun(nama, email, "") + cek_password(password, getpass("Ulangi password: "))
if not salah:
    with db() as conn:
        salah = cek_duplikat(conn, nama, email)
        if not salah:
            tambah_pengguna(conn, nama, email, password, "", "admin")
print("\n".join(salah) or "Akun admin berhasil dibuat.")
