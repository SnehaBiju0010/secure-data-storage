import csv
from flask import Response
import os
import sqlite3
from flask import Flask, render_template, request, redirect, url_for, session, flash
from werkzeug.security import generate_password_hash, check_password_hash
import csv
import io
import hashlib
from datetime import datetime
from cryptography.fernet import Fernet
import base64
import hashlib

def generate_file_key(password):
    key = hashlib.sha256(password.encode()).digest()
    return base64.urlsafe_b64encode(key)


app = Flask(__name__)

app.secret_key = os.environ.get("SECRET_KEY") or "dev-fallback-secret"


def get_db():
    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = sqlite3.connect("database.db")
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE,
        password_hash TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS notes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        cipher TEXT,
        action TEXT,
        encrypted_text TEXT,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    )
    """)

    conn.commit()
    conn.close()

# ================= CIPHERS =================
def caesar_encrypt(text, key):
    result = ""
    for char in text:
        if char.isalpha():
            base = ord('A') if char.isupper() else ord('a')
            result += chr((ord(char) - base + key) % 26 + base)
        else:
            result += char
    return result

def caesar_decrypt(text, key):
    return caesar_encrypt(text, -key)

def vigenere_encrypt(text, key):
    result = ""
    key = key.lower()
    k = 0
    for char in text:
        if char.isalpha():
            shift = ord(key[k % len(key)]) - ord('a')
            base = ord('A') if char.isupper() else ord('a')
            result += chr((ord(char) - base + shift) % 26 + base)
            k += 1
        else:
            result += char
    return result

def vigenere_decrypt(text, key):
    result = ""
    key = key.lower()
    k = 0
    for char in text:
        if char.isalpha():
            shift = ord(key[k % len(key)]) - ord('a')
            base = ord('A') if char.isupper() else ord('a')
            result += chr((ord(char) - base - shift) % 26 + base)
            k += 1
        else:
            result += char
    return result
# master password
def derive_keys(master_password):

    SALT = "secure_notes_project_2026"

    salted_password = master_password + SALT

    hash_value = hashlib.sha256(salted_password.encode()).hexdigest()

    # Caesar key
    caesar_key = int(hash_value[:4], 16) % 26

    # Vigenere key
    vigenere_key = ""
    for c in hash_value[:10]:
        vigenere_key += chr((int(c, 16) % 26) + 65)

    return caesar_key, vigenere_key

#file encryption
from flask import send_file
import io

@app.route("/file_tool", methods=["GET", "POST"])
def file_tool():
    if request.method == "POST":
        try:
            file = request.files.get("file")
            password = request.form.get("password")
            action = request.form.get("action")

            if not file or not password:
                return "Missing file or password"

            key = generate_file_key(password)
            fernet = Fernet(key)

            file.seek(0)
            data = file.read()

            if action == "encrypt":
                result = fernet.encrypt(data)
                filename = "encrypted_" + file.filename

            else:
                result = fernet.decrypt(data)
                filename = "decrypted_" + file.filename

            return send_file(
                io.BytesIO(result),
                as_attachment=True,
                download_name=filename
            )

        except Exception as e:
            return f"Error: {str(e)}"

    return render_template("file_tool.html")

# ================= HOME =================
@app.route("/")
def home():
    if "user_id" in session:
        return redirect(url_for("app_page"))
    return redirect(url_for("login"))

    # if no users exist → signup
    conn = get_db()
    user = conn.execute("SELECT id FROM users LIMIT 1").fetchone()
    conn.close()

    if user is None:
        return redirect(url_for("signup"))

    # else → login
    return redirect(url_for("login"))
# ================= SIGNUP =================
@app.route("/signup", methods=["GET", "POST"])
def signup():
    if request.method == "POST":
        email = request.form.get("email")
        password = request.form.get("password")

        password_hash = generate_password_hash(password)

        conn = get_db()
        cur = conn.cursor()

        try:
            cur.execute(
                "INSERT INTO users (email, password_hash) VALUES (?, ?)",
                (email, password_hash)
            )
            conn.commit()
        except sqlite3.IntegrityError:
            flash("Email already exists")
            return redirect(url_for("signup"))
        finally:
            conn.close()

        return redirect(url_for("login"))

    return render_template("signup.html")
# ================= LOGIN =================
@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email")
        password = request.form.get("password")

        conn = get_db()
        cur = conn.cursor()
        cur.execute("SELECT * FROM users WHERE email = ?", (email,))
        user = cur.fetchone()
        conn.close()

        if user and check_password_hash(user["password_hash"], password):
            session["user_id"] = user["id"]
            return redirect(url_for("app_page"))
        else:
            flash("Invalid email or password")

    return render_template("login.html")
# ================= LOGOUT =================
@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ================= MAIN APP =================
@app.route("/app", methods=["GET", "POST"])
def app_page():
    if "user_id" not in session:
        return redirect(url_for("login"))

    output = ""
    error = None

    if request.method == "POST":
        text = request.form["text"]
        cipher = request.form["cipher"]
        action = request.form["action"]

        conn = get_db()
        user = conn.execute(
            "SELECT password_hash FROM users WHERE id = ?",
            (session["user_id"],)
        ).fetchone()
        conn.close()

        password_hash = user["password_hash"]

        try:
            # generate keys from master password
            caesar_key, vigenere_key = derive_keys(password_hash)

            if cipher == "caesar":
                key = caesar_key

                if action == "encrypt":
                    output = caesar_encrypt(text, key)
                else:
                    output = caesar_decrypt(text, key)

            elif cipher == "vigenere":
                key = vigenere_key

                if action == "encrypt":
                    output = vigenere_encrypt(text, key)
                else:
                    output = vigenere_decrypt(text, key)

            # SAVE RESULT TO DATABASE
            if output and action == "encrypt":
                conn = get_db()
                conn.execute(
                    "INSERT INTO notes (user_id, cipher, action, encrypted_text, created_at) VALUES (?, ?, ?, ?, ?)",
                     (session["user_id"], cipher, action, output, datetime.now().strftime("%Y-%m-%d %H:%M"))
                )
                conn.commit()
                conn.close()

        except Exception:
            error = "Something went wrong"

    conn = get_db()
    notes = conn.execute(
        "SELECT * FROM notes WHERE user_id = ? ORDER BY created_at DESC",
        (session["user_id"],)
    ).fetchall()
    conn.close()

    return render_template("index.html", output=output, error=error, notes=notes)


# ================= HISTORY PAGE =================
@app.route("/history", methods=["GET", "POST"])
def history():
    if "user_id" not in session:
        return redirect(url_for("login"))

    output = None
    error = None

    if request.method == "POST":
        try:
            text = request.form["text"]
            cipher = request.form["cipher"]

            conn = get_db()
            user = conn.execute(
                "SELECT password_hash FROM users WHERE id = ?",
                (session["user_id"],)
            ).fetchone()
            conn.close()

            password_hash = user["password_hash"]

            caesar_key, vigenere_key = derive_keys(password_hash)

            if cipher == "caesar":
                output = caesar_decrypt(text, caesar_key)

            elif cipher == "vigenere":
                output = vigenere_decrypt(text, vigenere_key)

        except Exception:
            error = "Decryption failed"

    conn = get_db()
    notes = conn.execute(
        "SELECT * FROM notes WHERE user_id = ? ORDER BY created_at DESC",
        (session["user_id"],)
    ).fetchall()
    conn.close()

    return render_template("history.html", notes=notes, output=output, error=error)
#clear history
@app.route("/clear_history")
def clear_history():
    if "user_id" not in session:
        return redirect("/login")

    conn = get_db()
    conn.execute(
        "DELETE FROM notes WHERE user_id = ?",
        (session["user_id"],)
    )
    conn.commit()
    conn.close()

    return redirect("/history")
import io
import csv
from flask import Response

@app.route("/export")
def export_history():
    if "user_id" not in session:
        return redirect("/login")

    conn = get_db()
    notes = conn.execute(
        "SELECT cipher, action, encrypted_text, created_at FROM notes WHERE user_id = ?",
        (session["user_id"],)
    ).fetchall()
    conn.close()

    output = io.StringIO()
    writer = csv.writer(output)

    # header
    writer.writerow(["Cipher", "Action", "Result", "Time"])

    # rows
    for note in notes:
        writer.writerow([note["cipher"], note["action"], note["encrypted_text"], note["created_at"]])

    output.seek(0)

    return Response(
        output,
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment;filename=history.csv"}
    )
#export
@app.route("/export/<int:note_id>")
def export_single(note_id):
    if "user_id" not in session:
        return redirect("/login")

    conn = get_db()
    note = conn.execute(
        "SELECT cipher, action, encrypted_text, created_at FROM notes WHERE id = ? AND user_id = ?",
        (note_id, session["user_id"])
    ).fetchone()
    conn.close()

    if not note:
        return "Note not found"

    content = f"""Cipher: {note['cipher']}
Action: {note['action']}
Result: {note['encrypted_text']}
Time: {note['created_at']}
"""

    return Response(
        content,
        mimetype="text/plain",
        headers={"Content-Disposition": f"attachment;filename=note_{note_id}.txt"}
    )
#export each
@app.route("/export_note/<int:note_id>")
def export_note(note_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    conn = get_db()
    note = conn.execute(
        "SELECT * FROM notes WHERE id = ? AND user_id = ?",
        (note_id, session["user_id"])
    ).fetchone()
    conn.close()

    if not note:
        return "Note not found"

    from flask import Response

    content = f"""Cipher: {note['cipher']}
Action: {note['action']}
Encrypted Text: {note['encrypted_text']}
Time: {note['created_at']}
"""

    return Response(
        content,
        mimetype="text/plain",
        headers={"Content-Disposition": f"attachment;filename=note_{note_id}.txt"}
    )
#cipher_tools
@app.route("/cipher_tool", methods=["GET", "POST"])
def cipher_tool():

    output = None

    if request.method == "POST":

        text = request.form["text"]
        cipher = request.form["cipher"]
        action = request.form["action"]
        key = request.form["key"]

        try:

            if cipher == "caesar":

                key = int(key)

                if action == "encrypt":
                    output = caesar_encrypt(text, key)
                else:
                    output = caesar_decrypt(text, key)

            elif cipher == "vigenere":

                if action == "encrypt":
                    output = vigenere_encrypt(text, key)
                else:
                    output = vigenere_decrypt(text, key)

        except:
            output = "Invalid key or input"

    return render_template("cipher_tool.html", output=output)
        # SAVE NOTE ONLY WHEN ENCRYPTING
    if action == "encrypt" and output and not error:
            conn = get_db()
            conn.execute(
                "INSERT INTO notes (user_id, cipher, action, encrypted_text) VALUES (?, ?, ?, ?)",
                (session["user_id"], cipher, action, output)
            )
            conn.commit()
            conn.close()

    # LOAD USER NOTES
    conn = get_db()
    notes = conn.execute(
        "SELECT * FROM notes WHERE user_id = ? ORDER BY created_at DESC",
        (session["user_id"],)
    ).fetchall()
    conn.close()

    return render_template("index.html", output=output, error=error, notes=notes)

# ================= RUN =================
if __name__ == "__main__":
    init_db()
    app.run(debug=True)
