
from flask import (Blueprint, abort, flash, g, redirect, render_template,
                   request, session, url_for)
from werkzeug.security import check_password_hash, generate_password_hash

from app.auth import (cek_akun, cek_duplikat, cek_password, db, login_required,
                      muat_pengguna, role_required, token_csrf)

main_bp = Blueprint("main", __name__)


def hash_password(password):
    return generate_password_hash(password, method="pbkdf2:sha256")


@main_bp.before_app_request
def sebelum():
    if request.endpoint == "static":
        return
    if request.method == "POST":
        token = session.get("csrf")
        if not token or request.form.get("csrf") != token:
            flash("Sesi formulir kedaluwarsa, silakan coba lagi.")
            return redirect(url_for("main.login"))
    token_csrf()
    muat_pengguna()


def isi(*kunci):
    return [request.form.get(k, "").strip() for k in kunci]


def tampil_salah(daftar):
    for pesan in daftar:
        flash(pesan)


def simpan_umkm(conn, uid, id_umkm, data):
    if id_umkm:
        conn.execute(
            """UPDATE umkm SET nama_umkm=%s, nama_pemilik=%s, jenis_usaha=%s,
               alamat=%s, no_hp=%s, email=%s WHERE id_umkm=%s""",
            (*data, id_umkm)
        )
    else:
        conn.execute(
            """INSERT INTO umkm (nama_umkm, nama_pemilik, jenis_usaha, alamat,
               no_hp, email, id_pengguna)
               VALUES (%s,%s,%s,%s,%s,%s,%s)""",
            (*data, uid)
        )


def cek_umkm(nama_umkm, pemilik, jenis):
    if not nama_umkm or not pemilik:
        return ["Nama UMKM dan nama pemilik wajib diisi."]
    if max(len(nama_umkm), len(pemilik), len(jenis)) > 100:
        return ["Data UMKM maksimal 100 karakter per kolom."]
    return []


def tambah_pengguna(conn, nama, email, password, no_hp, role):
    return conn.execute(
        """INSERT INTO pengguna (nama_pengguna, email, password, no_hp, role)
           VALUES (%s,%s,%s,%s,%s) RETURNING id_pengguna""",
        (nama, email, hash_password(password), no_hp or None, role)
    ).fetchone()["id_pengguna"]


@main_bp.route("/")
@login_required
def index():
    return render_template("beranda.html")


@main_bp.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("main.index"))

    if request.method == "POST":
        (ident,), password = isi("username"), request.form.get("password", "")

        with db() as conn:
            calon = conn.execute(
                """SELECT * FROM pengguna
                   WHERE lower(nama_pengguna)=lower(%s)
                   OR lower(email)=lower(%s)""",
                (ident, ident)
            ).fetchall()

        user = next(
            (u for u in calon if check_password_hash(u["password"], password)),
            None
        )

        if not user:
            flash("Username/email atau password salah.")
        elif not user["status_aktif"]:
            flash("Akun Anda dinonaktifkan. Hubungi admin.")
        else:
            session.clear()
            session.permanent = True
            session.update(
                uid=user["id_pengguna"],
                cap=user["password"][-16:]
            )
            return redirect(url_for("main.index"))

    return render_template("login.html")


@main_bp.post("/logout")
def logout():
    session.clear()
    flash("Anda sudah logout.")
    return redirect(url_for("main.login"))


@main_bp.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("main.index"))

    if request.method == "POST":
        nama, email, no_hp, usaha, pemilik, jenis, alamat = isi(
            "username", "email", "no_hp", "nama_umkm",
            "nama_pemilik", "jenis_usaha", "alamat"
        )

        email = email.lower()
        password = request.form.get("password", "")

        salah = (
            cek_akun(nama, email, no_hp)
            + cek_password(password, request.form.get("ulang", ""))
            + cek_umkm(usaha, pemilik, jenis)
        )

        if not salah:
            with db() as conn:
                salah = cek_duplikat(conn, nama, email)

                if not salah:
                    uid = tambah_pengguna(
                        conn, nama, email, password, no_hp, "pengguna"
                    )
                    simpan_umkm(
                        conn, uid, None,
                        (usaha, pemilik, jenis, alamat, no_hp, email)
                    )

            if not salah:
                flash("Registrasi berhasil, silakan login.")
                return redirect(url_for("main.login"))

        tampil_salah(salah)

    return render_template("register.html", f=request.form)


@main_bp.route("/profil", methods=["GET", "POST"])
@login_required
def profile():
    uid = g.user["id_pengguna"]

    if request.method == "POST":
        nama, email, no_hp, usaha, pemilik, jenis, alamat = isi(
            "username", "email", "no_hp", "nama_umkm",
            "nama_pemilik", "jenis_usaha", "alamat"
        )

        email = email.lower()
        owner = g.user["role"] == "pengguna"

        salah = cek_akun(nama, email, no_hp) + (
            cek_umkm(usaha, pemilik, jenis) if owner else []
        )

        if not salah:
            with db() as conn:
                salah = cek_duplikat(conn, nama, email, uid)

                if not salah:
                    conn.execute(
                        """UPDATE pengguna
                           SET nama_pengguna=%s, email=%s, no_hp=%s
                           WHERE id_pengguna=%s""",
                        (nama, email, no_hp or None, uid)
                    )

                    if owner:
                        simpan_umkm(
                            conn, uid, g.user["id_umkm"],
                            (usaha, pemilik, jenis, alamat, no_hp, email)
                        )

            if not salah:
                flash("Profil disimpan.")
                return redirect(url_for("main.profile"))

        tampil_salah(salah)

    return render_template("profile.html")


@main_bp.post("/profil/password")
@login_required
def ganti_password():
    baru = request.form.get("baru", "")
    salah = cek_password(baru, request.form.get("ulang", ""))

    if not check_password_hash(
        g.user["password"], request.form.get("lama", "")
    ):
        salah.append("Password lama salah.")

    if salah:
        tampil_salah(salah)
    else:
        hasil = hash_password(baru)

        with db() as conn:
            conn.execute(
                "UPDATE pengguna SET password=%s WHERE id_pengguna=%s",
                (hasil, g.user["id_pengguna"])
            )

        session["cap"] = hasil[-16:]
        flash("Password berhasil diganti.")

    return redirect(url_for("main.profile"))


@main_bp.route("/admin/pengguna", methods=["GET", "POST"])
@role_required("admin")
def kelola():
    if request.method == "POST":
        nama, email, no_hp, role = isi(
            "username", "email", "no_hp", "role"
        )

        email = email.lower()
        password = request.form.get("password", "")

        salah = cek_akun(nama, email, no_hp) + cek_password(
            password, password
        )

        if role not in ("admin", "pengguna"):
            salah.append("Role tidak valid.")

        if not salah:
            with db() as conn:
                salah = cek_duplikat(conn, nama, email)

                if not salah:
                    tambah_pengguna(
                        conn, nama, email, password, no_hp, role
                    )

            if not salah:
                flash("Akun ditambahkan.")
                return redirect(url_for("main.kelola"))

        tampil_salah(salah)

    cari = request.args.get("cari", "").strip()

    with db() as conn:
        daftar = conn.execute(
            """SELECT * FROM pengguna
               WHERE nama_pengguna ILIKE %s OR email ILIKE %s
               ORDER BY id_pengguna""",
            (f"%{cari}%", f"%{cari}%")
        ).fetchall()

    return render_template(
        "admin_users.html", daftar=daftar, cari=cari
    )


@main_bp.route("/admin/pengguna/<int:uid>", methods=["GET", "POST"])
@role_required("admin")
def ubah_akun(uid):
    with db() as conn:
        akun = conn.execute(
            "SELECT * FROM pengguna WHERE id_pengguna=%s",
            (uid,)
        ).fetchone()

    if not akun:
        abort(404)

    if uid == g.user["id_pengguna"]:
        flash("Akun sendiri diubah lewat halaman Profil.")
        return redirect(url_for("main.profile"))

    if request.method == "POST":
        role = request.form.get("role")
        baru = request.form.get("password", "")

        salah = cek_password(baru, baru) if baru else []

        if role not in ("admin", "pengguna"):
            salah.append("Role tidak valid.")

        if not salah:
            hasil = hash_password(baru) if baru else akun["password"]

            with db() as conn:
                conn.execute(
                    """UPDATE pengguna
                       SET role=%s, status_aktif=%s, password=%s
                       WHERE id_pengguna=%s""",
                    (role, "aktif" in request.form, hasil, uid)
                )

            flash("Akun diperbarui.")
            return redirect(url_for("main.kelola"))

        tampil_salah(salah)

    return render_template("admin_edit.html", a=akun)
