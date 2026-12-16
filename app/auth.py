"""Database, session, CSRF, hak akses, dan validasi."""
import re
import secrets
from functools import wraps

import psycopg
from psycopg.rows import dict_row
from flask import abort, flash, g, redirect, session, url_for

from config import DB_UMKM


def db():
    """Dipakai dengan `with`: otomatis commit/rollback lalu ditutup."""
    return psycopg.connect(**DB_UMKM, row_factory=dict_row)


def muat_pengguna():
    g.user = None
    uid = session.get("uid")
    if uid is None:
        return
    with db() as conn:
        user = conn.execute(
            """SELECT p.*, u.id_umkm, u.nama_umkm AS nama_usaha, u.jenis_usaha,
                      u.alamat, u.nama_pemilik
               FROM pengguna p LEFT JOIN umkm u USING (id_pengguna)
               WHERE p.id_pengguna = %s ORDER BY u.id_umkm LIMIT 1""", (uid,)).fetchone()
    # Akun dinonaktifkan atau password berubah -> session tidak berlaku lagi
    if user and user["status_aktif"] and session.get("cap") == user["password"][-16:]:
        g.user = user
    else:
        session.clear()


def token_csrf():
    session.setdefault("csrf", secrets.token_hex(16))


def login_required(view):
    @wraps(view)
    def dibungkus(*args, **kwargs):
        if g.user is None:
            flash("Silakan login terlebih dahulu.")
            return redirect(url_for("main.login"))
        return view(*args, **kwargs)
    return dibungkus


def role_required(role):
    """role: 'admin' atau 'pengguna' (pemilik UMKM)."""
    def dekorator(view):
        @wraps(view)
        @login_required
        def dibungkus(*args, **kwargs):
            if g.user["role"] != role:
                abort(403)
            return view(*args, **kwargs)
        return dibungkus
    return dekorator



def cek_akun(nama, email, no_hp):
    salah = []
    if not re.fullmatch(r"[A-Za-z0-9_.]{3,20}", nama):
        salah.append("Username 3-20 karakter: huruf, angka, titik, atau garis bawah.")
    if len(email) > 150 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        salah.append("Format email tidak valid.")
    if no_hp and not re.fullmatch(r"\+?\d{8,15}", no_hp):
        salah.append("No. HP harus 8-15 digit.")
    return salah



def cek_password(password, ulang):
    salah = []
    if not (8 <= len(password) <= 128 and re.search(r"[A-Za-z]", password)
            and re.search(r"\d", password)):
        salah.append("Password minimal 8 karakter, berisi huruf dan angka.")
    if password != ulang:
        salah.append("Konfirmasi password tidak sama.")
    return salah


def cek_duplikat(conn, nama, email, kecuali=0):
    # nama_pengguna tidak UNIQUE di database, jadi dijaga di sini (kunci cegah balapan)
    conn.execute("SELECT pg_advisory_xact_lock(hashtext('akun'))")
    baris = conn.execute(
        """SELECT lower(nama_pengguna) AS n, lower(email) AS e FROM pengguna
           WHERE (lower(nama_pengguna) = lower(%s) OR lower(email) = lower(%s))
             AND id_pengguna <> %s""", (nama, email, kecuali)).fetchall()
    salah = []
    if any(b["n"] == nama.lower() for b in baris):
        salah.append("Username sudah dipakai.")
    if any(b["e"] == email.lower() for b in baris):
        salah.append("Email sudah terdaftar.")
    return salah
