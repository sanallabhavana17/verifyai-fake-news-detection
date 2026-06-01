from dotenv import load_dotenv
load_dotenv()

import random
import smtplib
import os
import re
import secrets
from datetime import datetime, timedelta
from functools import wraps

from flask import Flask, request, render_template, redirect, url_for, session, flash
from flask_sqlalchemy import SQLAlchemy
from flask_bcrypt import Bcrypt
from flask_session import Session
from flask_migrate import Migrate

from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

import wikipedia
from keras.models import load_model

from PIL import Image, ImageChops, ImageEnhance
import numpy as np


app = Flask(__name__)

app.config['SECRET_KEY'] = os.getenv("SECRET_KEY", secrets.token_hex(32))

app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = os.getenv("MAIL_USERNAME")
app.config['MAIL_PASSWORD'] = os.getenv("MAIL_PASSWORD")
app.config['MAIL_DEFAULT_SENDER'] = os.getenv("MAIL_USERNAME")

app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///user.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

app.config["SESSION_TYPE"] = "filesystem"
app.config["SESSION_PERMANENT"] = True
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=2)

UPLOAD_FOLDER = "static/uploads/"
TEMP_FOLDER = "static/temp/"

os.makedirs(UPLOAD_FOLDER, exist_ok=True)
os.makedirs(TEMP_FOLDER, exist_ok=True)

Session(app)
bcrypt = Bcrypt(app)
db = SQLAlchemy(app)
migrate = Migrate(app, db)


try:
    fake_model = load_model('model.h5')
    MODEL_AVAILABLE = True
except Exception as e:
    MODEL_AVAILABLE = False
    print("⚠ model.h5 not found:", e)


class User(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    email = db.Column(db.String(150), unique=True, nullable=False, index=True)
    phone = db.Column(db.String(20), nullable=False)
    password = db.Column(db.String(255), nullable=False)
    city = db.Column(db.String(100), nullable=False)
    district = db.Column(db.String(100), nullable=False)
    is_admin = db.Column(db.Boolean, default=False)
    is_verified = db.Column(db.Boolean, default=False)
    last_login = db.Column(db.DateTime)
    failed_attempts = db.Column(db.Integer, default=0)
    account_locked = db.Column(db.Boolean, default=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)


class OTP(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(150), nullable=False)
    otp = db.Column(db.String(6), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    expires_at = db.Column(db.DateTime, nullable=False)


def generate_otp():
    return str(random.randint(100000, 999999))


def send_otp_email(recipient_email, otp):
    subject = "VerifyAI OTP Verification"

    body = f"""
Hello User,

Your OTP Code is:

{otp}

This OTP is valid for 10 minutes.

Regards,
VerifyAI Team
"""

    msg = MIMEMultipart()
    msg['From'] = app.config['MAIL_USERNAME']
    msg['To'] = recipient_email
    msg['Subject'] = subject
    msg.attach(MIMEText(body, 'plain'))

    try:
        server = smtplib.SMTP(app.config['MAIL_SERVER'], app.config['MAIL_PORT'])
        server.starttls()
        server.login(app.config['MAIL_USERNAME'], app.config['MAIL_PASSWORD'])
        server.sendmail(app.config['MAIL_USERNAME'], recipient_email, msg.as_string())
        server.quit()
        return True

    except Exception as e:
        print("Email Error:", e)
        return False


def is_valid_otp(otp_code, email):
    otp_record = OTP.query.filter_by(email=email, otp=otp_code).first()

    if otp_record and otp_record.expires_at > datetime.utcnow():
        db.session.delete(otp_record)
        db.session.commit()
        return True

    return False


def validate_registration(data):
    errors = []

    if len(data['name']) < 2:
        errors.append("Name too short")

    if not re.match(r"[^@]+@[^@]+\.[^@]+", data['email']):
        errors.append("Invalid Email")

    if not re.match(r"^\d{10}$", data['phone']):
        errors.append("Phone must be 10 digits")

    if len(data['password']) < 8:
        errors.append("Password must be 8+ characters")

    if data['password'] != data['confirm_password']:
        errors.append("Passwords do not match")

    return errors


def login_required(f):
    @wraps(f)
    def wrap(*args, **kwargs):
        if 'user_id' not in session:
            flash("Please login first", "warning")
            return redirect(url_for('login'))

        return f(*args, **kwargs)

    return wrap


@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('home'))

    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':

        form_data = {
            'name': request.form['name'],
            'email': request.form['email'],
            'phone': request.form['phone'],
            'password': request.form['password'],
            'confirm_password': request.form['confirm_password'],
            'city': request.form['city'],
            'district': request.form['district']
        }

        errors = validate_registration(form_data)

        if errors:
            for error in errors:
                flash(error, 'danger')
            return render_template('register.html')

        existing_user = User.query.filter_by(email=form_data['email']).first()

        if existing_user:
            flash("Email already exists", "warning")
            return redirect(url_for('login'))

        session['user_details'] = form_data

        otp = generate_otp()

        otp_record = OTP(
            email=form_data['email'],
            otp=otp,
            expires_at=datetime.utcnow() + timedelta(minutes=10)
        )

        db.session.add(otp_record)
        db.session.commit()

        if send_otp_email(form_data['email'], otp):
            flash("OTP sent successfully", "success")
            return redirect(url_for('verify_otp'))

        flash("Failed to send OTP", "danger")

    return render_template('register.html')


@app.route('/verify_otp', methods=['GET', 'POST'])
def verify_otp():
    if 'user_details' not in session:
        return redirect(url_for('register'))

    if request.method == 'POST':
        user_otp = request.form['otp']
        user_email = session['user_details']['email']

        if is_valid_otp(user_otp, user_email):
            user_data = session.pop('user_details')

            hashed_password = bcrypt.generate_password_hash(
                user_data['password']
            ).decode('utf-8')

            new_user = User(
                name=user_data['name'],
                email=user_data['email'],
                phone=user_data['phone'],
                password=hashed_password,
                city=user_data['city'],
                district=user_data['district'],
                is_verified=True
            )

            db.session.add(new_user)
            db.session.commit()

            flash("Registration Successful", "success")
            return redirect(url_for('login'))

        flash("Invalid OTP", "danger")

    return render_template('verify_otp.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':

        email = request.form['email']
        password = request.form['password']

        user = User.query.filter_by(email=email).first()

        if not user:
            flash("Invalid Credentials", "danger")
            return render_template('login.html')

        if user.account_locked:
            flash("Account Locked", "danger")
            return render_template('login.html')

        if bcrypt.check_password_hash(user.password, password):
            user.failed_attempts = 0
            user.last_login = datetime.utcnow()
            db.session.commit()

            session['user_id'] = user.id
            session['user_name'] = user.name
            session['is_admin'] = user.is_admin

            flash(f"Welcome {user.name}", "success")
            return redirect(url_for('home'))

        user.failed_attempts += 1

        if user.failed_attempts >= 5:
            user.account_locked = True

        db.session.commit()
        flash("Invalid Credentials", "danger")

    return render_template('login.html')


@app.route('/home')
@login_required
def home():
    user = db.session.get(User, session['user_id'])
    return render_template('home.html', user=user)


def analyze_content(text):
    fake_keywords = [
        "fake news",
        "hoax",
        "conspiracy",
        "misleading",
        "shocking",
        "false",
        "rumor",
        "unverified",
        "clickbait",
        "viral claim"
    ]

    real_keywords = [
        "research",
        "official",
        "study",
        "government",
        "confirmed",
        "verified",
        "reported",
        "evidence",
        "according to",
        "published"
    ]

    text_lower = text.lower()

    fake_score = sum(1 for word in fake_keywords if word in text_lower)
    real_score = sum(1 for word in real_keywords if word in text_lower)

    if real_score > fake_score:
        return {
            "result": "✅ TRUE",
            "description": "This news appears to be true because it includes reliable, verified, or official information."
        }

    return {
        "result": "❌ FALSE",
        "description": "This claim appears to be false because the information is misleading, unsupported, or not clearly verified."
    }


@app.route('/dashboard', methods=['GET', 'POST'])
@login_required
def dashboard():
    content = None
    analysis = None
    topic = None

    if request.method == 'POST':
        topic = request.form['topic']

        try:
            page = wikipedia.page(topic, auto_suggest=False)
            content = page.content[:2500]
            analysis = analyze_content(content)

        except Exception as e:
            content = f"Error: {str(e)}"
            analysis = {
                "result": "❌ FALSE",
                "description": "This information could not be verified clearly, so it appears unreliable or unsupported."
            }

    return render_template(
        'dashboard.html',
        topic=topic,
        content=content,
        analysis=analysis
    )


@app.route('/summarize', methods=['POST'])
@login_required
def summarize():
    topic = request.form['topic']

    try:
        summary = wikipedia.summary(topic, sentences=5, auto_suggest=False)
        analysis = analyze_content(summary)

        return render_template(
            'summary.html',
            topic=topic,
            summary=summary,
            analysis=analysis
        )

    except Exception as e:
        return render_template(
            'summary.html',
            topic=topic,
            error=str(e),
            analysis={
                "result": "❌ FALSE",
                "description": "This information could not be verified clearly, so it appears unreliable or unsupported."
            }
        )


def convert_to_ela_image(path, quality=90):
    temp_filename = "static/temp/resaved.jpg"

    image = Image.open(path).convert('RGB')
    image.save(temp_filename, 'JPEG', quality=quality)

    resaved = Image.open(temp_filename)
    ela_image = ImageChops.difference(image, resaved)

    extrema = ela_image.getextrema()
    max_diff = max([ex[1] for ex in extrema])

    if max_diff == 0:
        max_diff = 1

    scale = 255.0 / max_diff
    ela_image = ImageEnhance.Brightness(ela_image).enhance(scale)

    return ela_image


def predict_fake_image(file_path):
    if not MODEL_AVAILABLE:
        return {
            "result": "❌ FALSE",
            "description": "The image model was not found, so this image cannot be verified clearly."
        }

    try:
        ela = convert_to_ela_image(file_path, 90).resize((128, 128))

        X = np.array(ela) / 255.0
        X = X.reshape(-1, 128, 128, 3)

        prediction = fake_model.predict(X, verbose=0)
        pred = np.argmax(prediction, axis=1)[0]

        if pred == 1:
            return {
                "result": "❌ FALSE",
                "description": "This image appears to be fake or manipulated based on visual error analysis."
            }

        return {
            "result": "✅ TRUE",
            "description": "This image appears to be real based on the image verification model."
        }

    except Exception as e:
        print("Image Prediction Error:", e)
        return {
            "result": "❌ FALSE",
            "description": "This image could not be verified clearly, so it appears unreliable."
        }


@app.route('/fake_image', methods=['GET', 'POST'])
@login_required
def fake_image():
    result = None
    image_path = None

    if request.method == 'POST':
        file = request.files['image']

        if file and file.filename:
            filename = secrets.token_hex(8) + ".jpg"
            filepath = os.path.join(UPLOAD_FOLDER, filename)

            file.save(filepath)

            result = predict_fake_image(filepath)
            image_path = filepath

    return render_template(
        'fake_image.html',
        result=result,
        image=image_path
    )


@app.route('/download/<topic>')
@login_required
def download(topic):
    flash("Download feature is not added yet.", "info")
    return redirect(url_for('dashboard'))


@app.route('/share/<topic>')
@login_required
def share(topic):
    flash("Share feature is not added yet.", "info")
    return redirect(url_for('dashboard'))


@app.route('/admin')
@login_required
def admin():
    if not session.get('is_admin'):
        flash("Access Denied", "danger")
        return redirect(url_for('home'))

    users = User.query.all()

    return render_template(
        'admin.html',
        users=users
    )


@app.route('/logout')
def logout():
    session.clear()
    flash("Logged out successfully", "info")
    return redirect(url_for('login'))


if __name__ == "__main__":
    with app.app_context():
        db.create_all()
        print("✅ Database Initialized")

    app.run(
        host="0.0.0.0",
        port=5000,
        debug=True
    )