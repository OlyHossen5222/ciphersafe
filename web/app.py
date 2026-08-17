"""
CipherSafe — Flask Application
==============================
"""

import os
import base64
from flask import Flask, request, jsonify, render_template, session, redirect, url_for, flash
from config.settings import Config
from database.manager import DatabaseManager
from utils.crypto import derive_key, encrypt, decrypt
from core.hibp import check_password_breach, evaluate_password_strength

app = Flask(__name__, template_folder="templates", static_folder="static")
app.secret_key = Config.SECRET_KEY
DatabaseManager.init()

# --- Middleware ---
@app.before_request
def check_auth():
    if request.path.startswith('/static'): return
    if request.path in ['/login', '/setup']: return
    
    master = DatabaseManager.get_master()
    if not master:
        if request.path != '/setup':
            return redirect(url_for('setup'))
    elif 'master_key' not in session:
        if request.path != '/login':
            return redirect(url_for('login'))

# --- Auth Routes ---
@app.route('/setup', methods=['GET', 'POST'])
def setup():
    if DatabaseManager.get_master():
        return redirect(url_for('login'))
        
    if request.method == 'POST':
        pwd = request.form.get('master_password')
        if len(pwd) < 8:
            flash("Master password must be at least 8 characters.", "error")
            return render_template('setup.html')
            
        salt = os.urandom(16)
        key = derive_key(pwd, salt)
        # Store a verifier (encrypt a known string) to check password later
        verifier = encrypt("ciphersafe_auth_ok", key)
        
        DatabaseManager.set_master(base64.b64encode(salt).decode('utf-8'), verifier)
        session['master_key'] = base64.b64encode(key).decode('utf-8')
        return redirect(url_for('dashboard'))
        
    return render_template('setup.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'master_key' in session: return redirect(url_for('dashboard'))
    
    if request.method == 'POST':
        pwd = request.form.get('master_password')
        master = DatabaseManager.get_master()
        if not master: return redirect(url_for('setup'))
        
        salt = base64.b64decode(master['salt'])
        key = derive_key(pwd, salt)
        
        try:
            # Verify master password
            if decrypt(master['verifier'], key) == "ciphersafe_auth_ok":
                session['master_key'] = base64.b64encode(key).decode('utf-8')
                return redirect(url_for('dashboard'))
            else:
                flash("Invalid master password.", "error")
        except ValueError:
             flash("Invalid master password.", "error")
             
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.pop('master_key', None)
    return redirect(url_for('login'))

# --- Main Routes ---
@app.route('/')
def dashboard():
    stats = DatabaseManager.get_stats()
    entries = DatabaseManager.get_entries()
    
    # Decrypt passwords for display/copying in UI (sent safely to template if HTTPS)
    # In a real ultra-secure app, decryption happens client-side. We are doing it server-side for simplicity of this project.
    key = base64.b64decode(session['master_key'])
    decrypted_entries = []
    for e in entries:
        try:
            e['plain_password'] = decrypt(e['encrypted_password'], key)
            decrypted_entries.append(e)
        except Exception:
             e['plain_password'] = "ERROR: Decryption failed"
             decrypted_entries.append(e)

    return render_template('dashboard.html', stats=stats, entries=decrypted_entries)

@app.route('/add', methods=['POST'])
def add_entry():
    title = request.form.get('title')
    username = request.form.get('username', '')
    pwd = request.form.get('password')
    url = request.form.get('url', '')
    notes = request.form.get('notes', '')
    
    if not title or not pwd:
        flash("Title and Password are required.", "error")
        return redirect(url_for('dashboard'))
        
    key = base64.b64decode(session['master_key'])
    enc_pwd = encrypt(pwd, key)
    
    eval_res = evaluate_password_strength(pwd)
    breach = check_password_breach(pwd)
    
    DatabaseManager.add_entry(title, username, enc_pwd, url, notes, eval_res['score'], breach)
    flash("Entry added successfully.", "success")
    return redirect(url_for('dashboard'))

@app.route('/delete/<int:entry_id>', methods=['POST'])
def delete_entry(entry_id):
    DatabaseManager.delete_entry(entry_id)
    flash("Entry deleted.", "success")
    return redirect(url_for('dashboard'))

@app.route('/generate', methods=['GET'])
def generate_password():
    import secrets
    import string
    alphabet = string.ascii_letters + string.digits + "!@#$%^&*"
    pwd = ''.join(secrets.choice(alphabet) for i in range(16))
    return jsonify({"password": pwd})
