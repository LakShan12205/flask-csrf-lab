# app_secure.py
from flask import Flask, request, render_template, session, redirect, url_for
from flask_wtf import FlaskForm
from wtforms import StringField, PasswordField, SubmitField
from wtforms.validators import DataRequired
from flask_wtf.csrf import CSRFProtect, CSRFError
import sqlite3
import os
import logging

# ---------------------------
# Configuration / constants
# ---------------------------
BASE_DIR = os.path.dirname(os.path.abspath(__file__))              # directory of this file
TEMPLATES_DIR = os.path.join(BASE_DIR, 'templates')               # secure/templates
DB_PATH = os.path.join(BASE_DIR, 'users.db')                      # secure/users.db

# ---------------------------
# Flask app setup
# ---------------------------
app = Flask(__name__, template_folder=TEMPLATES_DIR)
# Use environment variable for secret in production; fallback for dev
app.secret_key = os.environ.get('FLASK_SECRET', 'dev-secret-change-me')
app.config['WTF_CSRF_ENABLED'] = True
# optional: remove time limit during dev tests
app.config['WTF_CSRF_TIME_LIMIT'] = None

# Logging
logging.basicConfig(level=logging.INFO)
app.logger.info("Template folder: %s", TEMPLATES_DIR)
app.logger.info("DB path: %s", DB_PATH)
app.logger.info("WTF_CSRF_ENABLED = %s", app.config.get('WTF_CSRF_ENABLED'))

# Enable global CSRF protection
csrf = CSRFProtect(app)

# ---------------------------
# Forms
# ---------------------------
class LoginForm(FlaskForm):
    username = StringField('Username', validators=[DataRequired()])
    password = PasswordField('Password', validators=[DataRequired()])
    submit = SubmitField('Login')

class ProfileForm(FlaskForm):
    email = StringField('Email', validators=[DataRequired()])
    submit = SubmitField('Update Email')

class PasswordForm(FlaskForm):
    new_password = PasswordField('New Password', validators=[DataRequired()])
    submit = SubmitField('Update Password')

# ---------------------------
# Database helpers
# ---------------------------
def init_db():
    """Create DB and seed default users if not present."""
    app.logger.info("Initializing DB...")
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                username TEXT PRIMARY KEY,
                email TEXT,
                password TEXT
            )
        ''')
        cursor.execute('''
            INSERT OR IGNORE INTO users (username, email, password)
            VALUES ('admin', 'admin@example.com', 'secret')
        ''')
        cursor.execute('''
            INSERT OR IGNORE INTO users (username, email, password)
            VALUES ('user1', 'user1@example.com', 'pass123')
        ''')
        conn.commit()
    app.logger.info("DB initialized.")

def get_user_email(username):
    with sqlite3.connect(DB_PATH) as conn:
        cursor = conn.cursor()
        cursor.execute('SELECT email FROM users WHERE username = ?', (username,))
        row = cursor.fetchone()
        return row[0] if row else ''

# ---------------------------
# CSRF error handler
# ---------------------------
@app.errorhandler(CSRFError)
def handle_csrf_error(e):
    # Log the CSRF error and show a friendly error page
    app.logger.warning("CSRFError triggered: %s", getattr(e, 'description', str(e)))
    # Make sure csrf_error.html exists in your templates folder; it should display {{ reason }}
    return render_template('csrf_error.html', reason=getattr(e, 'description', 'CSRF token missing or invalid')), 400

# ---------------------------
# Routes
# ---------------------------
@app.route('/')
def home():
    return render_template('home_secure.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    form = LoginForm()
    if form.validate_on_submit():
        username = form.username.data
        password = form.password.data
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM users WHERE username = ? AND password = ?', (username, password))
            user = cursor.fetchone()
        if user:
            session['username'] = username
            return redirect(url_for('profile'))
        else:
            # pass form back so template can render CSRF token + show error
            return render_template('login_secure.html', form=form, error='Invalid username or password')
    # GET or invalid POST: render login with form (includes CSRF hidden field)
    return render_template('login_secure.html', form=form)

@app.route('/profile', methods=['GET', 'POST'])
def profile():
    if 'username' not in session:
        return redirect(url_for('login'))
    form = ProfileForm()
    if form.validate_on_submit():
        email = form.email.data
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET email = ? WHERE username = ?', (email, session['username']))
            conn.commit()
        return render_template('profile_secure.html', message='Email updated successfully', email=email, form=form)

    # On GET, show current email in the form
    email = get_user_email(session['username'])
    form.email.data = email
    return render_template('profile_secure.html', email=email, form=form)

@app.route('/change-password', methods=['GET', 'POST'])
def change_password():
    if 'username' not in session:
        return redirect(url_for('login'))
    form = PasswordForm()
    if form.validate_on_submit():
        new_password = form.new_password.data
        with sqlite3.connect(DB_PATH) as conn:
            cursor = conn.cursor()
            cursor.execute('UPDATE users SET password = ? WHERE username = ?', (new_password, session['username']))
            conn.commit()
        return render_template('change_password_secure.html', message='Password updated successfully', form=form)
    return render_template('change_password_secure.html', form=form)

@app.route('/logout')
def logout():
    session.pop('username', None)
    return redirect(url_for('home'))

# ---------------------------
# Run
# ---------------------------
if __name__ == '__main__':
    init_db()
    # Bind to 127.0.0.1 and port 3001 (as you requested)
    app.run(host='127.0.0.1', port=3001, debug=True)
