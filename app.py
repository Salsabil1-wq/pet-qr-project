from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, session, abort, send_file
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
from sqlalchemy import text, or_, and_, func, inspect
from werkzeug.utils import secure_filename
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.exceptions import HTTPException
from datetime import datetime
from PIL import Image, ImageOps, ImageFile, UnidentifiedImageError
from logging.handlers import RotatingFileHandler
from io import BytesIO, StringIO
import csv
import json
import logging
import os
import secrets
import socket
import smtplib
import time
import uuid
import zipfile
import qrcode
from email.message import EmailMessage
from urllib.parse import urlparse
from urllib.request import urlopen
from urllib.error import URLError
from secret_key import SECRET_KEY
from dotenv import load_dotenv

try:
    import pillow_heif
    pillow_heif.register_heif_opener()
except Exception:
    pass

basedir = os.path.abspath(os.path.dirname(__file__))

load_dotenv(os.path.join(basedir, '.env'))


def env_flag(name, default=False):
    value = os.environ.get(name)
    if value is None:
        return default
    return value.strip().lower() in {'1', 'true', 'yes', 'on'}


def get_database_uri():
    configured_uri = os.environ.get('DATABASE_URL', '').strip()
    if configured_uri:
        if configured_uri.startswith('postgres://'):
            configured_uri = configured_uri.replace('postgres://', 'postgresql://', 1)
        if configured_uri.startswith('postgresql://'):
            configured_uri = configured_uri.replace('postgresql://', 'postgresql+psycopg://', 1)
        return configured_uri
    return 'sqlite:///' + os.path.join(basedir, 'database.db')


APP_ENV = os.environ.get('APP_ENV', 'development').strip().lower()
IS_PRODUCTION = APP_ENV == 'production'

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY', SECRET_KEY)
app.config['SQLALCHEMY_DATABASE_URI'] = get_database_uri()
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['SQLALCHEMY_ENGINE_OPTIONS'] = {'pool_pre_ping': True}
app.config['MAX_CONTENT_LENGTH'] = 50 * 1024 * 1024
app.config['PREFERRED_URL_SCHEME'] = 'https' if IS_PRODUCTION else 'http'
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'
app.config['REMEMBER_COOKIE_SAMESITE'] = 'Lax'
app.config['SESSION_COOKIE_SECURE'] = env_flag('SESSION_COOKIE_SECURE', IS_PRODUCTION)
app.config['REMEMBER_COOKIE_SECURE'] = env_flag('REMEMBER_COOKIE_SECURE', IS_PRODUCTION)

UPLOAD_FOLDER = os.path.join(basedir, 'static', 'uploads')
PETS_FOLDER = os.path.join(UPLOAD_FOLDER, 'pets')
OWNERS_FOLDER = os.path.join(UPLOAD_FOLDER, 'owners')
QRCODE_FOLDER = os.path.join(basedir, 'static', 'qrcodes')
LOGS_FOLDER = os.path.join(basedir, 'logs')
BACKUPS_FOLDER = os.path.join(basedir, 'backups')
IMAGE_MIME_TYPES = {
    'image/png', 'image/jpeg', 'image/jpg', 'image/gif', 'image/bmp', 'image/webp',
    'image/tiff', 'image/x-tiff', 'image/svg+xml', 'image/avif', 'image/heic', 'image/heif'
}
SUPPORTED_EXTENSIONS = {'png', 'jpg', 'jpeg', 'gif', 'bmp', 'webp', 'tiff', 'tif', 'svg', 'avif', 'heic', 'heif'}
MAX_IMAGE_DIMENSION = 2400
MAX_IMAGE_PIXELS = 80_000_000
TARGET_QUALITY = 82
MAX_GALLERY_FILES_PER_REQUEST = int(os.environ.get('MAX_GALLERY_FILES_PER_REQUEST', '12'))
LOGIN_ATTEMPT_WINDOW_SECONDS = int(os.environ.get('LOGIN_ATTEMPT_WINDOW_SECONDS', '900'))
LOGIN_MAX_ATTEMPTS = int(os.environ.get('LOGIN_MAX_ATTEMPTS', '5'))
LOGIN_LOCKOUT_SECONDS = int(os.environ.get('LOGIN_LOCKOUT_SECONDS', '900'))
MIN_PASSWORD_LENGTH = int(os.environ.get('MIN_PASSWORD_LENGTH', '12'))
SCAN_EVENT_RETENTION_DAYS = int(os.environ.get('SCAN_EVENT_RETENTION_DAYS', '365'))
ADMIN_SECRET = os.environ.get('ADMIN_SECRET', '').strip()
LOGIN_ATTEMPTS = {}

Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
ImageFile.LOAD_TRUNCATED_IMAGES = True

for folder in (UPLOAD_FOLDER, PETS_FOLDER, OWNERS_FOLDER, QRCODE_FOLDER, LOGS_FOLDER, BACKUPS_FOLDER):
    os.makedirs(folder, exist_ok=True)


def get_local_ip():
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("8.8.8.8", 80))
        ip = sock.getsockname()[0]
        sock.close()
        return ip
    except OSError:
        return "127.0.0.1"


def configure_logging():
    if app.logger.handlers:
        return

    log_path = os.path.join(LOGS_FOLDER, 'app.log')
    handler = RotatingFileHandler(log_path, maxBytes=1_500_000, backupCount=5, encoding='utf-8')
    handler.setLevel(logging.INFO)
    handler.setFormatter(logging.Formatter('%(asctime)s %(levelname)s %(message)s'))
    app.logger.addHandler(handler)
    app.logger.setLevel(logging.INFO)


configure_logging()


def generate_csrf_token():
    token = session.get('_csrf_token')
    if not token:
        token = secrets.token_urlsafe(32)
        session['_csrf_token'] = token
    return token


def validate_csrf_token():
    expected_token = session.get('_csrf_token')
    received_token = request.form.get('_csrf_token') or request.headers.get('X-CSRF-Token')
    if not expected_token or not received_token or not secrets.compare_digest(expected_token, received_token):
        abort(400, description='Your session security token is invalid or has expired. Please refresh the page and try again.')


def normalize_email(value):
    return (value or '').strip().lower()


def normalize_optional_url(value):
    value = (value or '').strip()
    if not value:
        return ''
    parsed = urlparse(value)
    if parsed.scheme not in {'http', 'https'} or not parsed.netloc:
        return None
    return value


def is_sqlite_database():
    return app.config['SQLALCHEMY_DATABASE_URI'].startswith('sqlite:///')


def get_sqlite_database_path():
    if not is_sqlite_database():
        return None
    return app.config['SQLALCHEMY_DATABASE_URI'].replace('sqlite:///', '', 1)


def selected_files(files):
    return [file for file in files if file and getattr(file, 'filename', '')]


def validate_gallery_upload_count(files):
    return len(selected_files(files)) <= MAX_GALLERY_FILES_PER_REQUEST


def extract_record(model):
    return {column.name: getattr(model, column.name) for column in model.__table__.columns}


def normalize_import_header(header):
    normalized = (header or '').strip().lower()
    for character in (' ', '-', '.', '/', '\\'):
        normalized = normalized.replace(character, '_')
    normalized = ''.join(character for character in normalized if character.isalnum() or character == '_')
    while '__' in normalized:
        normalized = normalized.replace('__', '_')
    return normalized.strip('_')


def generate_unique_pet_id():
    while True:
        unique_id = uuid.uuid4().hex[:8]
        if not Pet.query.filter_by(unique_id=unique_id).first():
            return unique_id


def parse_import_bool(value):
    normalized = str(value or '').strip().lower()
    if normalized in {'1', 'true', 'yes', 'y', 'on', 'lost'}:
        return True
    if normalized in {'0', 'false', 'no', 'n', 'off', 'found', 'not_lost'}:
        return False
    return False


def coerce_import_value(field, value):
    if value is None:
        return None
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    normalized = str(value).strip()
    if normalized == '':
        return None
    if field in {'owner1_email', 'owner2_email'}:
        return normalize_email(normalized)
    if field in {'lost', 'ble_sync_enabled'}:
        return parse_import_bool(normalized)
    if field == 'ble_alarm_radius_m':
        try:
            return int(float(normalized))
        except ValueError:
            return None
    return normalized


def read_import_rows(uploaded_file):
    filename = secure_filename(uploaded_file.filename or '').lower()
    if filename.endswith('.csv'):
        content = uploaded_file.read()
        try:
            text_content = content.decode('utf-8-sig')
        except UnicodeDecodeError:
            text_content = content.decode('latin-1')
        return list(csv.DictReader(StringIO(text_content)))

    if filename.endswith(('.xlsx', '.xlsm')):
        try:
            from openpyxl import load_workbook
        except ImportError as exc:
            raise RuntimeError('Excel import requires openpyxl. Run pip install -r requirements.txt and try again.') from exc

        workbook = load_workbook(BytesIO(uploaded_file.read()), read_only=True, data_only=True)
        sheet = workbook.active
        rows = list(sheet.iter_rows(values_only=True))
        if not rows:
            return []
        headers = [str(header or '').strip() for header in rows[0]]
        return [dict(zip(headers, row)) for row in rows[1:] if any(value not in (None, '') for value in row)]

    raise ValueError('Upload a .csv, .xlsx, or .xlsm file.')


def build_import_payload(row):
    normalized_row = {}
    for header, value in row.items():
        normalized_header = normalize_import_header(header)
        field = IMPORT_FIELD_ALIASES.get(normalized_header, normalized_header)
        if field in PET_IMPORT_FIELDS:
            normalized_row[field] = value

    payload = {}
    for field, value in normalized_row.items():
        coerced = coerce_import_value(field, value)
        if coerced is not None:
            payload[field] = coerced

    if not any(field != 'unique_id' for field in payload):
        return None

    if not payload.get('unique_id'):
        payload['unique_id'] = generate_unique_pet_id()
    return payload


def apply_pet_import_payload(payload):
    pet = Pet.query.filter_by(unique_id=payload['unique_id']).first()
    created = pet is None
    if created:
        pet = Pet(
            unique_id=payload['unique_id'],
            pet_name='',
            owner1_name='',
            owner1_phone='',
        )
        db.session.add(pet)

    for field, value in payload.items():
        if field != 'unique_id':
            setattr(pet, field, value)

    ensure_pet_qr(pet)
    return created


def build_pets_csv():
    output = StringIO()
    writer = csv.DictWriter(output, fieldnames=PET_EXPORT_FIELDS + ('public_url',))
    writer.writeheader()
    for pet in Pet.query.order_by(Pet.id.asc()).all():
        row = extract_record(pet)
        row['public_url'] = build_pet_public_url(pet.unique_id)
        writer.writerow(row)
    csv_bytes = output.getvalue().encode('utf-8-sig')
    return BytesIO(csv_bytes)


def prune_old_scan_events():
    if SCAN_EVENT_RETENTION_DAYS <= 0:
        return

    cutoff = datetime.utcnow().timestamp() - (SCAN_EVENT_RETENTION_DAYS * 86400)
    cutoff_iso = datetime.utcfromtimestamp(cutoff)
    ScanEvent.query.filter(ScanEvent.scanned_at < cutoff_iso).delete(synchronize_session=False)
    db.session.commit()


def build_public_base_url():
    configured_base = os.environ.get("PUBLIC_BASE_URL")
    if configured_base:
        return configured_base.rstrip('/')

    default_port = os.environ.get('PORT', '5000')
    host = None
    scheme = None
    try:
        host = request.host.lower()
        scheme = request.scheme
    except RuntimeError:
        host = None
        scheme = None

    if host is None:
        return f"http://{get_local_ip()}:{default_port}"

    hostname, sep, port = host.partition(':')
    if hostname in {"localhost", "127.0.0.1", "0.0.0.0"}:
        hostname = get_local_ip()
        host = f"{hostname}:{port or default_port}"
    else:
        host = host

    return f"{scheme or 'http'}://{host}"


def build_pet_public_url(unique_id):
    return build_public_base_url() + f"/pet/{unique_id}"


db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message_category = 'warning'


class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)


class Pet(db.Model):
    __table_args__ = (
        db.Index('ix_pet_lost', 'lost'),
        db.Index('ix_pet_city', 'city'),
        db.Index('ix_pet_owner1_email', 'owner1_email'),
        db.Index('ix_pet_owner2_email', 'owner2_email'),
    )

    id = db.Column(db.Integer, primary_key=True)
    unique_id = db.Column(db.String(100), unique=True, nullable=False)
    lost = db.Column(db.Boolean, default=False, nullable=False)
    pet_name = db.Column(db.Text, nullable=True)
    pet_name_ar = db.Column(db.Text, nullable=True)
    pet_name_fr = db.Column(db.Text, nullable=True)
    owner1_name = db.Column(db.Text, nullable=True)
    owner1_name_ar = db.Column(db.Text, nullable=True)
    owner1_name_fr = db.Column(db.Text, nullable=True)
    owner1_phone = db.Column(db.Text, nullable=True)
    owner1_email = db.Column(db.String(255), nullable=True)
    owner2_name = db.Column(db.Text, nullable=True)
    owner2_name_ar = db.Column(db.Text, nullable=True)
    owner2_name_fr = db.Column(db.Text, nullable=True)
    owner2_phone = db.Column(db.Text, nullable=True)
    owner2_email = db.Column(db.String(255), nullable=True)
    city = db.Column(db.Text, nullable=True)
    city_ar = db.Column(db.Text, nullable=True)
    city_fr = db.Column(db.Text, nullable=True)
    medical = db.Column(db.Text, nullable=True)
    medical_ar = db.Column(db.Text, nullable=True)
    medical_fr = db.Column(db.Text, nullable=True)
    behavior = db.Column(db.Text, nullable=True)
    behavior_ar = db.Column(db.Text, nullable=True)
    behavior_fr = db.Column(db.Text, nullable=True)
    microchip = db.Column(db.Text, nullable=True)
    microchip_ar = db.Column(db.Text, nullable=True)
    microchip_fr = db.Column(db.Text, nullable=True)
    message = db.Column(db.Text, nullable=True)
    message_ar = db.Column(db.Text, nullable=True)
    message_fr = db.Column(db.Text, nullable=True)
    home_address = db.Column(db.Text, nullable=True)
    home_address_ar = db.Column(db.Text, nullable=True)
    home_address_fr = db.Column(db.Text, nullable=True)
    emergency_vet_phone = db.Column(db.Text, nullable=True)
    family_alert_link = db.Column(db.Text, nullable=True)
    reward_text = db.Column(db.Text, nullable=True)
    personality = db.Column(db.Text, nullable=True)
    personality_ar = db.Column(db.Text, nullable=True)
    personality_fr = db.Column(db.Text, nullable=True)
    birth_date = db.Column(db.Text, nullable=True)
    vaccine_dates = db.Column(db.Text, nullable=True)
    breed_history = db.Column(db.Text, nullable=True)
    ble_beacon_id = db.Column(db.String(120), nullable=True)
    ble_sync_enabled = db.Column(db.Boolean, default=False, nullable=False)
    ble_alarm_radius_m = db.Column(db.Integer, nullable=True)
    ble_status = db.Column(db.String(80), nullable=True)
    pet_image = db.Column(db.String(200), nullable=True)
    owner_image = db.Column(db.String(200), nullable=True)
    photos = db.relationship('Photo', backref='pet', cascade='all, delete-orphan')


class Photo(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    pet_id = db.Column(db.Integer, db.ForeignKey('pet.id'), nullable=False)
    filename = db.Column(db.String(255), nullable=False)
    category = db.Column(db.String(20), nullable=False)
    uploaded_at = db.Column(db.DateTime, default=datetime.utcnow)


class ScanEvent(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    pet_id = db.Column(db.Integer, db.ForeignKey('pet.id'), nullable=False)
    event_type = db.Column(db.String(50), nullable=False)
    source = db.Column(db.String(40), nullable=True)
    scanned_at = db.Column(db.DateTime, default=datetime.utcnow, nullable=False)
    ip_address = db.Column(db.String(45), nullable=True)
    user_agent = db.Column(db.Text, nullable=True)
    city = db.Column(db.String(120), nullable=True)
    region = db.Column(db.String(120), nullable=True)
    country = db.Column(db.String(120), nullable=True)
    latitude = db.Column(db.Float, nullable=True)
    longitude = db.Column(db.Float, nullable=True)
    accuracy = db.Column(db.Float, nullable=True)
    raw_geo = db.Column(db.Text, nullable=True)
    notification_status = db.Column(db.String(40), nullable=True)
    notification_message = db.Column(db.Text, nullable=True)
    pet = db.relationship('Pet', backref=db.backref('scan_events', cascade='all, delete-orphan'))


from vet_system import vet_bp
app.register_blueprint(vet_bp)


PET_IMPORT_FIELDS = (
    'unique_id',
    'lost',
    'pet_name',
    'pet_name_ar',
    'pet_name_fr',
    'owner1_name',
    'owner1_name_ar',
    'owner1_name_fr',
    'owner1_phone',
    'owner1_email',
    'owner2_name',
    'owner2_name_ar',
    'owner2_name_fr',
    'owner2_phone',
    'owner2_email',
    'city',
    'city_ar',
    'city_fr',
    'medical',
    'medical_ar',
    'medical_fr',
    'behavior',
    'behavior_ar',
    'behavior_fr',
    'microchip',
    'microchip_ar',
    'microchip_fr',
    'message',
    'message_ar',
    'message_fr',
    'home_address',
    'home_address_ar',
    'home_address_fr',
    'emergency_vet_phone',
    'family_alert_link',
    'reward_text',
    'personality',
    'personality_ar',
    'personality_fr',
    'birth_date',
    'vaccine_dates',
    'breed_history',
    'ble_beacon_id',
    'ble_sync_enabled',
    'ble_alarm_radius_m',
    'ble_status',
)
PET_EXPORT_FIELDS = tuple(column.name for column in Pet.__table__.columns)
IMPORT_FIELD_ALIASES = {
    'id': 'unique_id',
    'pet_id': 'unique_id',
    'qr_id': 'unique_id',
    'name': 'pet_name',
    'pet': 'pet_name',
    'pet_name_en': 'pet_name',
    'owner': 'owner1_name',
    'owner_name': 'owner1_name',
    'primary_owner': 'owner1_name',
    'phone': 'owner1_phone',
    'owner_phone': 'owner1_phone',
    'email': 'owner1_email',
    'owner_email': 'owner1_email',
    'secondary_owner': 'owner2_name',
    'secondary_phone': 'owner2_phone',
    'secondary_email': 'owner2_email',
    'address': 'home_address',
    'vet_phone': 'emergency_vet_phone',
    'reward': 'reward_text',
    'vaccines': 'vaccine_dates',
    'breed': 'breed_history',
    'microchip_id': 'microchip',
    'is_lost': 'lost',
}


@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))


@app.context_processor
def inject_template_helpers():
    return {'csrf_token': generate_csrf_token, 'getattr': getattr}


def get_login_attempt_key():
    return f"login:{request.remote_addr or 'unknown'}"


def get_login_lockout_seconds_remaining():
    entry = LOGIN_ATTEMPTS.get(get_login_attempt_key())
    if not entry:
        return 0

    locked_until = entry.get('locked_until', 0)
    remaining = int(max(0, locked_until - time.time()))
    if remaining == 0 and locked_until:
        LOGIN_ATTEMPTS.pop(get_login_attempt_key(), None)
    return remaining


def register_failed_login_attempt():
    key = get_login_attempt_key()
    now = time.time()
    entry = LOGIN_ATTEMPTS.get(key)

    if not entry or now - entry['window_started_at'] > LOGIN_ATTEMPT_WINDOW_SECONDS:
        entry = {'count': 0, 'window_started_at': now, 'locked_until': 0}

    entry['count'] += 1
    if entry['count'] >= LOGIN_MAX_ATTEMPTS:
        entry['locked_until'] = now + LOGIN_LOCKOUT_SECONDS

    LOGIN_ATTEMPTS[key] = entry


def clear_login_attempts():
    LOGIN_ATTEMPTS.pop(get_login_attempt_key(), None)


@app.before_request
def enforce_request_security():
    if request.method in {'POST', 'PUT', 'PATCH', 'DELETE'} and request.endpoint != 'static':
        validate_csrf_token()


@app.after_request
def apply_security_headers(response):
    response.headers.setdefault('X-Content-Type-Options', 'nosniff')
    response.headers.setdefault('X-Frame-Options', 'SAMEORIGIN')
    response.headers.setdefault('Referrer-Policy', 'strict-origin-when-cross-origin')
    response.headers.setdefault('Permissions-Policy', 'geolocation=(self), camera=(), microphone=()')
    response.headers.setdefault(
        'Content-Security-Policy',
        "default-src 'self'; img-src 'self' data: https:; style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
        "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; font-src 'self' data: https://cdn.jsdelivr.net; "
        "connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'"
    )
    if IS_PRODUCTION:
        response.headers.setdefault('Strict-Transport-Security', 'max-age=31536000; includeSubDomains')
    if request.endpoint in {'login', 'dashboard', 'add_pet', 'edit_pet', 'pet_tracking', 'account_security'} or current_user.is_authenticated:
        response.headers['Cache-Control'] = 'no-store'
    return response


@app.errorhandler(400)
def handle_bad_request(error):
    return render_template('error.html', code=400, title='Bad Request', message=getattr(error, 'description', 'The request could not be completed.')), 400


@app.errorhandler(429)
def handle_rate_limit(error):
    return render_template('error.html', code=429, title='Too Many Requests', message=getattr(error, 'description', 'Please wait a moment before trying again.')), 429


@app.errorhandler(Exception)
def handle_unexpected_error(error):
    if isinstance(error, HTTPException):
        return error
    app.logger.exception('Unhandled application error on %s', request.path)
    return render_template('error.html', code=500, title='Server Error', message='Something went wrong on our side. Please try again in a moment.'), 500


def _get_filename(file):
    return getattr(file, 'filename', '') or ''


def _get_mimetype(file):
    return (getattr(file, 'mimetype', '') or '').lower().strip()


def _get_extension(filename):
    if not filename or '.' not in filename:
        return ''
    return filename.rsplit('.', 1)[1].lower().strip()


def _read_upload_bytes(file):
    stream = getattr(file, 'stream', None)
    if stream is None:
        raw = getattr(file, 'read', None)
        if callable(raw):
            try:
                return raw()
            except Exception:
                return b''
        return b''

    try:
        stream.seek(0)
    except Exception:
        pass

    try:
        data = stream.read()
    except Exception:
        try:
            data = file.read()
        except Exception:
            return b''

    try:
        stream.seek(0)
    except Exception:
        pass

    return data or b''


def allowed_file(file):
    mimetype = _get_mimetype(file)
    extension = _get_extension(_get_filename(file))

    if mimetype == 'image/svg+xml' or extension == 'svg':
        return True

    payload = _read_upload_bytes(file)
    if not payload:
        return False

    try:
        with Image.open(BytesIO(payload)) as image:
            image.verify()
        return True
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError):
        return False


def _save_svg(file, folder, filename):
    path = os.path.join(folder, filename)
    payload = _read_upload_bytes(file)
    if not payload:
        return None

    with open(path, 'wb') as output:
        output.write(payload)
    return filename


def _optimize_raster(file, folder, filename):
    payload = _read_upload_bytes(file)
    if not payload:
        return None

    with Image.open(BytesIO(payload)) as image:
        image = ImageOps.exif_transpose(image)

        if image.mode not in ('RGB', 'RGBA'):
            image = image.convert('RGBA' if image.mode == 'P' else 'RGB')

        if image.mode == 'P':
            image = image.convert('RGBA')

        if image.size[0] > MAX_IMAGE_DIMENSION or image.size[1] > MAX_IMAGE_DIMENSION:
            image.thumbnail((MAX_IMAGE_DIMENSION, MAX_IMAGE_DIMENSION), Image.Resampling.LANCZOS)

        saved_name = f"{filename.rsplit('.', 1)[0] if '.' in filename else filename}.webp"
        path = os.path.join(folder, saved_name)
        image.save(path, format='WEBP', quality=TARGET_QUALITY, method=6)

    return saved_name


def save_uploaded_file(file, folder):
    if not file or not allowed_file(file):
        return None

    filename = secure_filename(_get_filename(file))
    extension = _get_extension(filename)

    try:
        if extension == 'svg' or _get_mimetype(file) == 'image/svg+xml':
            saved_name = f"{uuid.uuid4().hex}.svg"
            return _save_svg(file, folder, saved_name)

        saved_name = f"{uuid.uuid4().hex}.webp"
        return _optimize_raster(file, folder, filename or saved_name)
    except (UnidentifiedImageError, OSError, ValueError, Image.DecompressionBombError):
        return None


def safe_remove_file(path):
    if not path:
        return False

    try:
        if os.path.exists(path):
            os.remove(path)
        return True
    except OSError:
        return False


def _media_path(folder, filename):
    if not filename:
        return None
    return os.path.join(folder, filename)


def has_text_value(column):
    return func.length(func.trim(func.coalesce(column, ''))) > 0


def sync_pet_media(pet, commit=True):
    changed = False

    if pet.pet_image and not os.path.exists(_media_path(PETS_FOLDER, pet.pet_image)):
        pet.pet_image = None
        changed = True

    if pet.owner_image and not os.path.exists(_media_path(OWNERS_FOLDER, pet.owner_image)):
        pet.owner_image = None
        changed = True

    missing_photo_ids = []
    for photo in list(pet.photos):
        folder = PETS_FOLDER if photo.category == 'pet' else OWNERS_FOLDER
        if not os.path.exists(_media_path(folder, photo.filename)):
            missing_photo_ids.append(photo.id)

    if missing_photo_ids:
        Photo.query.filter(Photo.id.in_(missing_photo_ids)).delete(synchronize_session=False)
        changed = True

    if changed and commit:
        db.session.commit()

    return changed


def ensure_pet_qr(pet):
    qr_path = os.path.join(QRCODE_FOLDER, f'{pet.unique_id}.png')
    if os.path.exists(qr_path):
        return qr_path

    try:
        qr_url = build_pet_public_url(pet.unique_id)
        qr = qrcode.make(qr_url)
        qr.save(qr_path)
        return qr_path
    except Exception:
        return None


def ensure_all_pet_qr_codes():
    for pet in Pet.query.all():
        ensure_pet_qr(pet)


def repair_all_media_assets():
    for pet in Pet.query.all():
        sync_pet_media(pet, commit=False)
        ensure_pet_qr(pet)
    db.session.commit()


def get_client_ip():
    forwarded = request.headers.get('X-Forwarded-For')
    if forwarded:
        return forwarded.split(',')[0].strip()
    return request.remote_addr or 'unknown'


def lookup_ip_geo(ip):
    if not ip or ip in {'unknown', '127.0.0.1', '::1'}:
        return {}

    try:
        with urlopen(f"https://ipapi.co/{ip}/json/", timeout=3) as response:
            payload = json.load(response)
        if isinstance(payload, dict):
            return payload
    except (URLError, ValueError, OSError):
        return {}
    return {}


def build_map_link(latitude=None, longitude=None, city=None, region=None, country=None):
    if latitude is not None and longitude is not None:
        return f"https://www.google.com/maps?q={latitude},{longitude}"
    query_parts = [part for part in [city, region, country] if part]
    if query_parts:
        return f"https://www.google.com/maps/search/{'+'.join(query_parts)}"
    return 'https://www.google.com/maps'


def get_owner_alert_emails(pet):
    emails = [pet.owner1_email, pet.owner2_email]
    return [email.strip() for email in emails if email and email.strip()]


def send_owner_email(subject, body, recipients):
    smtp_host = os.environ.get('MAIL_HOST')
    smtp_port = os.environ.get('MAIL_PORT', '587')
    smtp_user = os.environ.get('MAIL_USERNAME')
    smtp_password = os.environ.get('MAIL_PASSWORD')
    smtp_from = os.environ.get('MAIL_FROM')

    if not all([smtp_host, smtp_port, smtp_user, smtp_password, smtp_from, recipients]):
        return False

    try:
        message = EmailMessage()
        message['Subject'] = subject
        message['From'] = smtp_from
        message['To'] = ', '.join(recipients)
        message.set_content(body)

        with smtplib.SMTP(smtp_host, int(smtp_port), timeout=10) as server:
            server.starttls()
            server.login(smtp_user, smtp_password)
            server.send_message(message)
        return True
    except Exception:
        return False


def notify_owner_of_scan(pet, scan_event):
    recipients = get_owner_alert_emails(pet)
    if not recipients:
        scan_event.notification_status = 'skipped_no_email'
        scan_event.notification_message = 'No owner email was configured for notification.'
        return scan_event

    geo = lookup_ip_geo(scan_event.ip_address)
    map_link = build_map_link(scan_event.latitude, scan_event.longitude, geo.get('city'), geo.get('region'), geo.get('country_name'))
    location_parts = [part for part in [geo.get('city'), geo.get('region'), geo.get('country_name')] if part]
    location_summary = ', '.join(location_parts) or 'Unknown'

    if scan_event.event_type == 'gps_share':
        subject = f'Exact location shared for {pet.pet_name or "your pet"}'
        body = (
            f"Your pet {pet.pet_name or 'Pet'} was located with exact GPS coordinates.\n\n"
            f"Latitude: {scan_event.latitude}\nLongitude: {scan_event.longitude}\n"
            f"Accuracy: {scan_event.accuracy} meters\n"
            f"Map link: {map_link}\n\n"
            f"Time: {scan_event.scanned_at.strftime('%Y-%m-%d %H:%M:%S')}"
        )
    else:
        subject = f'New scan for {pet.pet_name or "your pet"}'
        body = (
            f"Your pet {pet.pet_name or 'Pet'} was scanned.\n\n"
            f"Scan source: {scan_event.source or 'QR'}\n"
            f"IP address: {scan_event.ip_address}\n"
            f"Approximate location: {location_summary}\n"
            f"Map link: {map_link}\n\n"
            f"User-Agent: {scan_event.user_agent or 'Unknown'}\n\n"
            f"Time: {scan_event.scanned_at.strftime('%Y-%m-%d %H:%M:%S')}"
        )

    sent = send_owner_email(subject, body, recipients)
    if sent:
        scan_event.notification_status = 'sent'
        scan_event.notification_message = 'Notification sent to configured owner email.'
    else:
        scan_event.notification_status = 'smtp_unconfigured'
        scan_event.notification_message = 'Email notification could not be sent because SMTP settings are not configured.'
    return scan_event


def record_scan_event(pet, event_type, source='qr', latitude=None, longitude=None, accuracy=None):
    ip_address = get_client_ip()
    geo = lookup_ip_geo(ip_address)
    scan_event = ScanEvent(
        pet_id=pet.id,
        event_type=event_type,
        source=source,
        ip_address=ip_address,
        user_agent=request.headers.get('User-Agent', 'Unknown'),
        city=geo.get('city'),
        region=geo.get('region'),
        country=geo.get('country_name'),
        latitude=latitude,
        longitude=longitude,
        accuracy=accuracy,
        raw_geo=json.dumps(geo) if geo else None,
    )
    db.session.add(scan_event)
    db.session.commit()
    notify_owner_of_scan(pet, scan_event)
    db.session.commit()
    return scan_event


def regenerate_pet_qr(pet):
    qr_url = build_pet_public_url(pet.unique_id)
    qr = qrcode.make(qr_url)
    qr.save(os.path.join(QRCODE_FOLDER, f'{pet.unique_id}.png'))


def regenerate_all_qr_codes():
    for pet in Pet.query.all():
        regenerate_pet_qr(pet)


def create_default_admin():
    default_username = os.environ.get('DEFAULT_ADMIN_USERNAME', 'admin').strip() or 'admin'
    default_password = os.environ.get('DEFAULT_ADMIN_PASSWORD', 'CHANGE-ME-PRODUCTION')
    reset_admin = env_flag('RESET_DEFAULT_ADMIN', False)

    if IS_PRODUCTION and default_password == 'Barazamerenta13!' and not reset_admin:
        app.logger.warning('Skipping default admin bootstrap in production because DEFAULT_ADMIN_PASSWORD was not customized.')
        return

    user = User.query.filter((User.username == default_username) | (User.username == 'admin')).first()
    if not user:
        user = User(username=default_username, password_hash=generate_password_hash(default_password))
        db.session.add(user)
        db.session.commit()
        print(f'Created default admin user: {default_username}')
        print('Change the default credentials before production.')
    else:
        if reset_admin and (user.username != default_username or not check_password_hash(user.password_hash, default_password)):
            user.username = default_username
            user.password_hash = generate_password_hash(default_password)
            db.session.commit()
            print(f'Updated admin credentials to: {default_username}')


def ensure_pet_columns():
    existing = {column['name'] for column in inspect(db.engine).get_columns('pet')}
    extra_columns = {
        'pet_name_ar': 'TEXT',
        'pet_name_fr': 'TEXT',
        'owner1_name_ar': 'TEXT',
        'owner1_name_fr': 'TEXT',
        'owner2_name_ar': 'TEXT',
        'owner2_name_fr': 'TEXT',
        'city_ar': 'TEXT',
        'city_fr': 'TEXT',
        'medical_ar': 'TEXT',
        'medical_fr': 'TEXT',
        'behavior_ar': 'TEXT',
        'behavior_fr': 'TEXT',
        'microchip_ar': 'TEXT',
        'microchip_fr': 'TEXT',
        'message_ar': 'TEXT',
        'message_fr': 'TEXT',
        'home_address': 'TEXT',
        'home_address_ar': 'TEXT',
        'home_address_fr': 'TEXT',
        'emergency_vet_phone': 'TEXT',
        'family_alert_link': 'TEXT',
        'reward_text': 'TEXT',
        'personality': 'TEXT',
        'personality_ar': 'TEXT',
        'personality_fr': 'TEXT',
        'birth_date': 'TEXT',
        'vaccine_dates': 'TEXT',
        'breed_history': 'TEXT',
        'lost': 'INTEGER',
        'owner1_email': 'TEXT',
        'owner2_email': 'TEXT',
        'ble_beacon_id': 'TEXT',
        'ble_sync_enabled': 'INTEGER',
        'ble_alarm_radius_m': 'INTEGER',
        'ble_status': 'TEXT'
    }
    for column, sql_type in extra_columns.items():
        if column not in existing:
            if not is_sqlite_database() and column in {'lost', 'ble_sync_enabled'}:
                sql_type = 'BOOLEAN'
            db.session.execute(text(f'ALTER TABLE pet ADD COLUMN {column} {sql_type}'))
    bool_false = '0' if is_sqlite_database() else 'false'
    db.session.execute(text(f'UPDATE pet SET lost = {bool_false} WHERE lost IS NULL'))
    db.session.execute(text(f'UPDATE pet SET ble_sync_enabled = {bool_false} WHERE ble_sync_enabled IS NULL'))
    db.session.commit()


def ensure_database_indexes():
    index_statements = [
        'CREATE INDEX IF NOT EXISTS ix_pet_lost ON pet (lost)',
        'CREATE INDEX IF NOT EXISTS ix_pet_city ON pet (city)',
        'CREATE INDEX IF NOT EXISTS ix_pet_owner1_email ON pet (owner1_email)',
        'CREATE INDEX IF NOT EXISTS ix_pet_owner2_email ON pet (owner2_email)',
        'CREATE INDEX IF NOT EXISTS ix_pet_scanned_at ON scan_event (scanned_at)',
        'CREATE INDEX IF NOT EXISTS ix_scan_event_pet_scanned_at ON scan_event (pet_id, scanned_at)',
        'CREATE INDEX IF NOT EXISTS ix_photo_pet_category ON photo (pet_id, category)',
    ]

    for statement in index_statements:
        db.session.execute(text(statement))
    db.session.commit()


def create_backup_archive():
    timestamp = datetime.utcnow().strftime('%Y%m%d-%H%M%S')
    archive_name = f'pet-id-backup-{timestamp}.zip'
    archive_path = os.path.join(BACKUPS_FOLDER, archive_name)

    with zipfile.ZipFile(archive_path, 'w', compression=zipfile.ZIP_DEFLATED) as archive:
        database_path = get_sqlite_database_path()
        if database_path and os.path.exists(database_path):
            archive.write(database_path, arcname='database/database.db')

        export_payload = {
            'generated_at_utc': datetime.utcnow().isoformat() + 'Z',
            'database_backend': 'sqlite' if is_sqlite_database() else 'external',
            'pets': [extract_record(pet) for pet in Pet.query.order_by(Pet.id.asc()).all()],
            'photos': [extract_record(photo) for photo in Photo.query.order_by(Photo.id.asc()).all()],
            'scan_events': [extract_record(event) for event in ScanEvent.query.order_by(ScanEvent.id.asc()).all()],
            'users': [{'id': user.id, 'username': user.username} for user in User.query.order_by(User.id.asc()).all()],
        }
        archive.writestr('database/export.json', json.dumps(export_payload, ensure_ascii=False, indent=2, default=str))

        for root_folder, arc_root in (
            (PETS_FOLDER, 'static/uploads/pets'),
            (OWNERS_FOLDER, 'static/uploads/owners'),
            (QRCODE_FOLDER, 'static/qrcodes'),
        ):
            for root, _, files in os.walk(root_folder):
                for filename in files:
                    full_path = os.path.join(root, filename)
                    relative_path = os.path.relpath(full_path, root_folder)
                    archive.write(full_path, arcname=os.path.join(arc_root, relative_path))

    return archive_path


def initialize_app_data():
    if app.config.get('_APP_DATA_INITIALIZED'):
        return

    db.create_all()
    ensure_pet_columns()
    ensure_database_indexes()
    prune_old_scan_events()
    create_default_admin()
    repair_all_media_assets()
    app.config['_APP_DATA_INITIALIZED'] = True


@app.route('/')
def home():
    return redirect(url_for('dashboard'))


@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('dashboard'))

    if ADMIN_SECRET:
        code = request.form.get('_access_code', '') or request.args.get('code', '')
        session_code = session.get('_admin_access_code', '')
        if code != ADMIN_SECRET and session_code != ADMIN_SECRET:
            if request.method == 'POST':
                return render_template('login.html', ask_code=True, code_error=True)
            return render_template('login.html', ask_code=True)
        if code == ADMIN_SECRET:
            session['_admin_access_code'] = ADMIN_SECRET

    if request.method == 'POST':
        remaining_lockout = get_login_lockout_seconds_remaining()
        if remaining_lockout:
            abort(429, description=f'Too many login attempts. Please wait {remaining_lockout} seconds and try again.')

        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        user = User.query.filter_by(username=username).first()
        if user and check_password_hash(user.password_hash, password):
            clear_login_attempts()
            login_user(user)
            flash('Logged in successfully.', 'success')
            default_password = os.environ.get('DEFAULT_ADMIN_PASSWORD', 'CHANGE-ME-PRODUCTION')
            if check_password_hash(user.password_hash, default_password):
                flash('Change the admin password before publishing the website publicly.', 'warning')
            return redirect(request.args.get('next') or url_for('dashboard'))
        register_failed_login_attempt()
        flash('Invalid username or password.', 'danger')

    return render_template('login.html')


@app.route('/logout', methods=['POST'])
@login_required
def logout():
    logout_user()
    session.pop('_csrf_token', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


@app.route('/account/security', methods=['GET', 'POST'])
@login_required
def account_security():
    if request.method == 'POST':
        current_password = request.form.get('current_password', '')
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')

        if not check_password_hash(current_user.password_hash, current_password):
            flash('The current password you entered is incorrect.', 'danger')
            return redirect(url_for('account_security'))
        if len(new_password) < MIN_PASSWORD_LENGTH:
            flash(f'Use a password with at least {MIN_PASSWORD_LENGTH} characters.', 'danger')
            return redirect(url_for('account_security'))
        if new_password != confirm_password:
            flash('The new password and confirmation do not match.', 'danger')
            return redirect(url_for('account_security'))
        if check_password_hash(current_user.password_hash, new_password):
            flash('Choose a new password that is different from the current one.', 'danger')
            return redirect(url_for('account_security'))

        current_user.password_hash = generate_password_hash(new_password)
        db.session.commit()
        flash('Your password has been updated.', 'success')
        return redirect(url_for('dashboard'))

    return render_template('account_security.html')


@app.route('/admin/backups/create', methods=['POST'])
@login_required
def create_backup():
    archive_path = create_backup_archive()
    app.logger.info('Backup archive created by user %s: %s', current_user.username, archive_path)
    return send_file(archive_path, as_attachment=True, download_name=os.path.basename(archive_path), mimetype='application/zip')


@app.route('/admin/pets/export.csv')
@login_required
def export_pets_csv():
    csv_file = build_pets_csv()
    download_name = f'pet-profiles-{datetime.utcnow().strftime("%Y%m%d-%H%M%S")}.csv'
    return send_file(csv_file, as_attachment=True, download_name=download_name, mimetype='text/csv')


@app.route('/admin/pets/import', methods=['POST'])
@login_required
def import_pets():
    uploaded_file = request.files.get('import_file')
    if not uploaded_file or not uploaded_file.filename:
        flash('Choose a CSV or Excel file to import.', 'danger')
        return redirect(url_for('dashboard'))

    try:
        rows = read_import_rows(uploaded_file)
    except (RuntimeError, ValueError) as error:
        flash(str(error), 'danger')
        return redirect(url_for('dashboard'))

    created_count = 0
    updated_count = 0
    skipped_count = 0
    row_errors = []

    try:
        for index, row in enumerate(rows, start=2):
            payload = build_import_payload(row)
            if not payload:
                skipped_count += 1
                continue
            try:
                created = apply_pet_import_payload(payload)
            except Exception as error:
                skipped_count += 1
                row_errors.append(f'row {index}: {error}')
                continue
            if created:
                created_count += 1
            else:
                updated_count += 1
        db.session.commit()
    except Exception:
        db.session.rollback()
        app.logger.exception('Bulk pet import failed')
        flash('The import could not be completed. Check the file and try again.', 'danger')
        return redirect(url_for('dashboard'))

    summary = f'Import complete: {created_count} created, {updated_count} updated, {skipped_count} skipped.'
    if row_errors:
        summary += ' First issues: ' + '; '.join(row_errors[:3])
    flash(summary, 'success' if created_count or updated_count else 'warning')
    return redirect(url_for('dashboard'))


@app.route('/healthz')
def healthz():
    try:
        db.session.execute(text('SELECT 1'))
        status = 'ok'
    except Exception:
        app.logger.exception('Health check failed')
        return jsonify({'status': 'error'}), 500
    return jsonify({'status': status, 'environment': APP_ENV})


@app.route('/dashboard')
@login_required
def dashboard():
    query = Pet.query

    search = request.args.get('q', '').strip()
    city_filter = request.args.get('city', '').strip()
    lost_filter = request.args.get('lost', 'all')
    image_filter = request.args.get('image', 'all')
    email_filter = request.args.get('email', 'all')
    page = max(request.args.get('page', 1, type=int) or 1, 1)
    per_page = request.args.get('per_page', 24, type=int) or 24
    per_page_options = (12, 24, 48, 96)
    if per_page not in per_page_options:
        per_page = 24

    if search:
        search_like = f'%{search}%'
        query = query.filter(
            or_(
                Pet.pet_name.ilike(search_like),
                Pet.pet_name_ar.ilike(search_like),
                Pet.pet_name_fr.ilike(search_like),
                Pet.owner1_name.ilike(search_like),
                Pet.owner1_name_ar.ilike(search_like),
                Pet.owner1_name_fr.ilike(search_like),
                Pet.owner2_name.ilike(search_like),
                Pet.owner2_name_ar.ilike(search_like),
                Pet.owner2_name_fr.ilike(search_like),
                Pet.owner1_email.ilike(search_like),
                Pet.owner2_email.ilike(search_like),
                Pet.city.ilike(search_like),
                Pet.city_ar.ilike(search_like),
                Pet.city_fr.ilike(search_like),
                Pet.unique_id.ilike(search_like),
            )
        )

    if city_filter:
        city_like = f'%{city_filter}%'
        query = query.filter(
            or_(
                Pet.city.ilike(city_like),
                Pet.city_ar.ilike(city_like),
                Pet.city_fr.ilike(city_like),
            )
        )

    if lost_filter == 'lost':
        query = query.filter(Pet.lost.is_(True))
    elif lost_filter == 'found':
        query = query.filter(Pet.lost.is_(False))

    if image_filter == 'yes':
        query = query.filter(has_text_value(Pet.pet_image))
    elif image_filter == 'no':
        query = query.filter(~has_text_value(Pet.pet_image))

    if email_filter == 'yes':
        query = query.filter(or_(has_text_value(Pet.owner1_email), has_text_value(Pet.owner2_email)))
    elif email_filter == 'no':
        query = query.filter(and_(~has_text_value(Pet.owner1_email), ~has_text_value(Pet.owner2_email)))

    pagination = query.order_by(Pet.id.desc()).paginate(page=page, per_page=per_page, error_out=False)
    pets = pagination.items
    for pet in pets:
        sync_pet_media(pet, commit=False)
        ensure_pet_qr(pet)
    db.session.commit()

    total_pets = pagination.total
    showing_from = ((pagination.page - 1) * pagination.per_page) + 1 if total_pets else 0
    showing_to = min(pagination.page * pagination.per_page, total_pets)

    return render_template(
        'dashboard.html',
        pets=pets,
        pagination=pagination,
        search_query=search,
        city_query=city_filter,
        lost_filter=lost_filter,
        image_filter=image_filter,
        email_filter=email_filter,
        current_per_page=per_page,
        per_page_options=per_page_options,
        total_pets=total_pets,
        showing_from=showing_from,
        showing_to=showing_to,
    )


@app.route('/dashboard/pet/<int:pet_id>/tracking')
@login_required
def pet_tracking(pet_id):
    pet = Pet.query.get_or_404(pet_id)
    events = (
        ScanEvent.query
        .filter_by(pet_id=pet.id)
        .order_by(ScanEvent.scanned_at.desc())
        .all()
    )
    latest_event = next((event for event in events if event.latitude is not None and event.longitude is not None), None)
    return render_template('pet_tracking.html', pet=pet, events=events, latest_event=latest_event)


@app.route('/who-we-are')
def who_we_are():
    return render_template('about.html')


@app.route('/about')
def about():
    return render_template('about.html')


@app.route('/privacy')
def privacy():
    return render_template('privacy.html', retention_days=SCAN_EVENT_RETENTION_DAYS)


@app.route('/add', methods=['GET', 'POST'])
@login_required
def add_pet():
    if request.method == 'POST':
        unique_id = uuid.uuid4().hex[:8]
        pet_name = request.form.get('pet_name', '').strip()
        pet_name_ar = request.form.get('pet_name_ar', '').strip()
        pet_name_fr = request.form.get('pet_name_fr', '').strip()
        owner1_name = request.form.get('owner1_name', '').strip()
        owner1_name_ar = request.form.get('owner1_name_ar', '').strip()
        owner1_name_fr = request.form.get('owner1_name_fr', '').strip()
        owner1_phone = request.form.get('owner1_phone', '').strip()
        owner1_email = request.form.get('owner1_email', '').strip()
        owner2_name = request.form.get('owner2_name', '').strip()
        owner2_name_ar = request.form.get('owner2_name_ar', '').strip()
        owner2_name_fr = request.form.get('owner2_name_fr', '').strip()
        owner2_phone = request.form.get('owner2_phone', '').strip()
        owner2_email = request.form.get('owner2_email', '').strip()
        city = request.form.get('city', '').strip()
        city_ar = request.form.get('city_ar', '').strip()
        city_fr = request.form.get('city_fr', '').strip()
        medical = request.form.get('medical', '').strip()
        medical_ar = request.form.get('medical_ar', '').strip()
        medical_fr = request.form.get('medical_fr', '').strip()
        behavior = request.form.get('behavior', '').strip()
        behavior_ar = request.form.get('behavior_ar', '').strip()
        behavior_fr = request.form.get('behavior_fr', '').strip()
        microchip = request.form.get('microchip', '').strip()
        microchip_ar = request.form.get('microchip_ar', '').strip()
        microchip_fr = request.form.get('microchip_fr', '').strip()
        message = request.form.get('message', '').strip()
        message_ar = request.form.get('message_ar', '').strip()
        message_fr = request.form.get('message_fr', '').strip()
        home_address = request.form.get('home_address', '').strip()
        home_address_ar = request.form.get('home_address_ar', '').strip()
        home_address_fr = request.form.get('home_address_fr', '').strip()
        emergency_vet_phone = request.form.get('emergency_vet_phone', '').strip()
        family_alert_link = request.form.get('family_alert_link', '').strip()
        reward_text = request.form.get('reward_text', '').strip()
        personality = request.form.get('personality', '').strip()
        personality_ar = request.form.get('personality_ar', '').strip()
        personality_fr = request.form.get('personality_fr', '').strip()
        birth_date = request.form.get('birth_date', '').strip()
        vaccine_dates = request.form.get('vaccine_dates', '').strip()
        breed_history = request.form.get('breed_history', '').strip()
        lost = request.form.get('lost') == 'on'

        pet_image = request.files.get('pet_image')
        owner_image = request.files.get('owner_image')
        pet_images = request.files.getlist('pet_images')
        owner_images = request.files.getlist('owner_images')

        pet_filename = save_uploaded_file(pet_image, PETS_FOLDER) if pet_image and pet_image.filename else None
        owner_filename = save_uploaded_file(owner_image, OWNERS_FOLDER) if owner_image and owner_image.filename else None

        if (pet_image and pet_image.filename and not pet_filename) or (owner_image and owner_image.filename and not owner_filename):
            flash('Only supported image files are allowed.', 'danger')
            return redirect(url_for('add_pet'))

        pet = Pet(
            unique_id=unique_id,
            pet_name=pet_name,
            pet_name_ar=pet_name_ar,
            pet_name_fr=pet_name_fr,
            owner1_name=owner1_name,
            owner1_name_ar=owner1_name_ar,
            owner1_name_fr=owner1_name_fr,
            owner1_phone=owner1_phone,
            owner1_email=owner1_email,
            owner2_name=owner2_name,
            owner2_name_ar=owner2_name_ar,
            owner2_name_fr=owner2_name_fr,
            owner2_phone=owner2_phone,
            owner2_email=owner2_email,
            city=city,
            city_ar=city_ar,
            city_fr=city_fr,
            medical=medical,
            medical_ar=medical_ar,
            medical_fr=medical_fr,
            behavior=behavior,
            behavior_ar=behavior_ar,
            behavior_fr=behavior_fr,
            microchip=microchip,
            microchip_ar=microchip_ar,
            microchip_fr=microchip_fr,
            message=message,
            message_ar=message_ar,
            message_fr=message_fr,
            home_address=home_address,
            home_address_ar=home_address_ar,
            home_address_fr=home_address_fr,
            emergency_vet_phone=emergency_vet_phone,
            family_alert_link=family_alert_link,
            reward_text=reward_text,
            personality=personality,
            personality_ar=personality_ar,
            personality_fr=personality_fr,
            birth_date=birth_date,
            vaccine_dates=vaccine_dates,
            breed_history=breed_history,
            lost=lost,
            pet_image=pet_filename,
            owner_image=owner_filename,
        )

        db.session.add(pet)
        db.session.flush()

        def save_gallery(files, folder, category):
            saved = []
            for image in files:
                if image and image.filename:
                    filename = save_uploaded_file(image, folder)
                    if not filename:
                        return None
                    saved.append(Photo(pet_id=pet.id, filename=filename, category=category))
            return saved

        pet_gallery = save_gallery(pet_images, PETS_FOLDER, 'pet')
        owner_gallery = save_gallery(owner_images, OWNERS_FOLDER, 'owner')

        if pet_gallery is None or owner_gallery is None:
            db.session.rollback()
            flash('Only supported image files are allowed in the photo gallery.', 'danger')
            return redirect(url_for('add_pet'))

        db.session.add_all(pet_gallery + owner_gallery)
        db.session.commit()

        qr_url = build_pet_public_url(unique_id)
        qr = qrcode.make(qr_url)
        qr.save(os.path.join(QRCODE_FOLDER, f'{unique_id}.png'))

        flash('Pet added successfully.', 'success')
        return redirect(url_for('dashboard'))

    return render_template('add_pet.html')


@app.route('/edit/<int:pet_id>', methods=['GET', 'POST'])
@login_required
def edit_pet(pet_id):
    pet = Pet.query.get_or_404(pet_id)
    sync_pet_media(pet, commit=True)
    ensure_pet_qr(pet)

    if request.method == 'POST':
        pet.pet_name = request.form.get('pet_name', '').strip()
        pet.pet_name_ar = request.form.get('pet_name_ar', '').strip()
        pet.pet_name_fr = request.form.get('pet_name_fr', '').strip()
        pet.owner1_name = request.form.get('owner1_name', '').strip()
        pet.owner1_name_ar = request.form.get('owner1_name_ar', '').strip()
        pet.owner1_name_fr = request.form.get('owner1_name_fr', '').strip()
        pet.owner1_phone = request.form.get('owner1_phone', '').strip()
        pet.owner1_email = request.form.get('owner1_email', '').strip()
        pet.owner2_name = request.form.get('owner2_name', '').strip()
        pet.owner2_name_ar = request.form.get('owner2_name_ar', '').strip()
        pet.owner2_name_fr = request.form.get('owner2_name_fr', '').strip()
        pet.owner2_phone = request.form.get('owner2_phone', '').strip()
        pet.owner2_email = request.form.get('owner2_email', '').strip()
        pet.city = request.form.get('city', '').strip()
        pet.city_ar = request.form.get('city_ar', '').strip()
        pet.city_fr = request.form.get('city_fr', '').strip()
        pet.medical = request.form.get('medical', '').strip()
        pet.medical_ar = request.form.get('medical_ar', '').strip()
        pet.medical_fr = request.form.get('medical_fr', '').strip()
        pet.behavior = request.form.get('behavior', '').strip()
        pet.behavior_ar = request.form.get('behavior_ar', '').strip()
        pet.behavior_fr = request.form.get('behavior_fr', '').strip()
        pet.microchip = request.form.get('microchip', '').strip()
        pet.microchip_ar = request.form.get('microchip_ar', '').strip()
        pet.microchip_fr = request.form.get('microchip_fr', '').strip()
        pet.message = request.form.get('message', '').strip()
        pet.message_ar = request.form.get('message_ar', '').strip()
        pet.message_fr = request.form.get('message_fr', '').strip()
        pet.home_address = request.form.get('home_address', '').strip()
        pet.home_address_ar = request.form.get('home_address_ar', '').strip()
        pet.home_address_fr = request.form.get('home_address_fr', '').strip()
        pet.emergency_vet_phone = request.form.get('emergency_vet_phone', '').strip()
        pet.family_alert_link = request.form.get('family_alert_link', '').strip()
        pet.reward_text = request.form.get('reward_text', '').strip()
        pet.personality = request.form.get('personality', '').strip()
        pet.personality_ar = request.form.get('personality_ar', '').strip()
        pet.personality_fr = request.form.get('personality_fr', '').strip()
        pet.birth_date = request.form.get('birth_date', '').strip()
        pet.vaccine_dates = request.form.get('vaccine_dates', '').strip()
        pet.breed_history = request.form.get('breed_history', '').strip()
        pet.lost = request.form.get('lost') == 'on'

        pet_image = request.files.get('pet_image')
        owner_image = request.files.get('owner_image')
        pet_images = request.files.getlist('pet_images')
        owner_images = request.files.getlist('owner_images')

        new_pet_image = None
        new_owner_image = None

        if pet_image and pet_image.filename:
            if not allowed_file(pet_image):
                flash('Only supported image files are allowed.', 'danger')
                return redirect(url_for('edit_pet', pet_id=pet.id))
            new_pet_image = save_uploaded_file(pet_image, PETS_FOLDER)
            if new_pet_image is None:
                flash('Only supported image files are allowed.', 'danger')
                return redirect(url_for('edit_pet', pet_id=pet.id))

        if owner_image and owner_image.filename:
            if not allowed_file(owner_image):
                flash('Only supported image files are allowed.', 'danger')
                return redirect(url_for('edit_pet', pet_id=pet.id))
            new_owner_image = save_uploaded_file(owner_image, OWNERS_FOLDER)
            if new_owner_image is None:
                flash('Only supported image files are allowed.', 'danger')
                return redirect(url_for('edit_pet', pet_id=pet.id))

        def save_gallery(files, folder, category):
            saved = []
            for image in files:
                if image and image.filename:
                    filename = save_uploaded_file(image, folder)
                    if not filename:
                        return None
                    saved.append(Photo(pet_id=pet.id, filename=filename, category=category))
            return saved

        pet_gallery = save_gallery(pet_images, PETS_FOLDER, 'pet')
        owner_gallery = save_gallery(owner_images, OWNERS_FOLDER, 'owner')

        if pet_gallery is None or owner_gallery is None:
            db.session.rollback()
            flash('Only supported image files are allowed in the photo gallery.', 'danger')
            return redirect(url_for('edit_pet', pet_id=pet.id))

        if new_pet_image is not None:
            old_pet_path = os.path.join(PETS_FOLDER, pet.pet_image) if pet.pet_image else None
            pet.pet_image = new_pet_image
            safe_remove_file(old_pet_path)

        if new_owner_image is not None:
            old_owner_path = os.path.join(OWNERS_FOLDER, pet.owner_image) if pet.owner_image else None
            pet.owner_image = new_owner_image
            safe_remove_file(old_owner_path)

        db.session.add_all(pet_gallery + owner_gallery)
        sync_pet_media(pet, commit=True)
        ensure_pet_qr(pet)
        db.session.commit()
        flash('Pet updated successfully.', 'success')
        return redirect(url_for('dashboard'))

    return render_template('edit_pet.html', pet=pet)


@app.route('/delete/<int:pet_id>', methods=['POST'])
@login_required
def delete_pet(pet_id):
    pet = Pet.query.get_or_404(pet_id)

    safe_remove_file(os.path.join(PETS_FOLDER, pet.pet_image) if pet.pet_image else None)
    safe_remove_file(os.path.join(OWNERS_FOLDER, pet.owner_image) if pet.owner_image else None)

    for photo in list(pet.photos):
        folder = PETS_FOLDER if photo.category == 'pet' else OWNERS_FOLDER
        safe_remove_file(os.path.join(folder, photo.filename))

    safe_remove_file(os.path.join(QRCODE_FOLDER, f'{pet.unique_id}.png'))

    try:
        db.session.delete(pet)
        db.session.commit()
    except Exception:
        db.session.rollback()
        flash('This profile could not be deleted right now. Please try again.', 'danger')
        return redirect(url_for('dashboard'))

    flash('Pet deleted successfully.', 'info')
    return redirect(url_for('dashboard'))


@app.route('/pet/<unique_id>/share-location', methods=['POST'])
def share_pet_location(unique_id):
    pet = Pet.query.filter_by(unique_id=unique_id).first_or_404()
    payload = request.get_json(silent=True) or {}
    latitude = payload.get('latitude')
    longitude = payload.get('longitude')
    accuracy = payload.get('accuracy')

    if latitude is None or longitude is None:
        return jsonify({'status': 'error', 'message': 'Location coordinates are required.'}), 400

    try:
        latitude = float(latitude)
        longitude = float(longitude)
        accuracy = float(accuracy) if accuracy is not None else None
    except (TypeError, ValueError):
        return jsonify({'status': 'error', 'message': 'Invalid coordinates provided.'}), 400

    event = record_scan_event(pet, 'gps_share', source='mobile', latitude=latitude, longitude=longitude, accuracy=accuracy)
    return jsonify({
        'status': 'ok',
        'message': 'Location shared with the owner.',
        'notification_status': event.notification_status,
        'notification_message': event.notification_message,
    })


@app.route('/pet/<unique_id>')
def public_pet(unique_id):
    pet = Pet.query.filter_by(unique_id=unique_id).first_or_404()
    sync_pet_media(pet, commit=True)
    lang = request.args.get('lang', 'ar').lower()
    if lang not in ('en', 'ar', 'fr'):
        lang = 'ar'

    record_scan_event(pet, 'qr_scan', source='qr')

    def translate(field):
        if lang in ('ar', 'fr'):
            translation = getattr(pet, f"{field}_{lang}", None)
            return translation or getattr(pet, field) or '—'
        return getattr(pet, field) or '—'

    pet_text = {
        'pet_name': translate('pet_name'),
        'owner1_name': translate('owner1_name'),
        'owner2_name': translate('owner2_name'),
        'city': translate('city'),
        'medical': translate('medical'),
        'behavior': translate('behavior'),
        'microchip': translate('microchip'),
        'message': translate('message'),
        'home_address': translate('home_address'),
    }

    primary_phone = pet.owner1_phone or pet.owner2_phone or ''
    pet_photos = [photo for photo in pet.photos if photo.category == 'pet' and os.path.exists(_media_path(PETS_FOLDER, photo.filename))]
    owner_photos = [photo for photo in pet.photos if photo.category == 'owner' and os.path.exists(_media_path(OWNERS_FOLDER, photo.filename))]
    show_lost_banner = bool(getattr(pet, 'lost', False))

    return render_template(
        'pet_public.html',
        pet=pet,
        pet_text=pet_text,
        lang=lang,
        primary_phone=primary_phone,
        pet_photos=pet_photos,
        owner_photos=owner_photos,
        show_lost_banner=show_lost_banner,
    )


@app.route('/pet/<unique_id>/gallery')
def photo_gallery(unique_id):
    pet = Pet.query.filter_by(unique_id=unique_id).first_or_404()
    sync_pet_media(pet, commit=True)
    pet_photos = [photo for photo in pet.photos if photo.category == 'pet' and os.path.exists(_media_path(PETS_FOLDER, photo.filename))]
    owner_photos = [photo for photo in pet.photos if photo.category == 'owner' and os.path.exists(_media_path(OWNERS_FOLDER, photo.filename))]
    lang = request.args.get('lang', 'ar').lower()
    if lang not in ('en', 'ar', 'fr'):
        lang = 'ar'
    return render_template('gallery.html', pet=pet, lang=lang, pet_photos=pet_photos, owner_photos=owner_photos)


@app.route('/delete_photo/<int:photo_id>', methods=['POST'])
@login_required
def delete_photo(photo_id):
    photo = Photo.query.get_or_404(photo_id)
    pet = photo.pet
    folder = PETS_FOLDER if photo.category == 'pet' else OWNERS_FOLDER
    path = os.path.join(folder, photo.filename)
    if os.path.exists(path):
        os.remove(path)
    db.session.delete(photo)
    db.session.commit()
    flash('Photo deleted successfully.', 'success')
    return redirect(url_for('photo_gallery', unique_id=pet.unique_id))


with app.app_context():
    initialize_app_data()


if __name__ == '__main__':
    host = os.environ.get('HOST', '0.0.0.0')
    port = int(os.environ.get('PORT', '5000'))
    debug_enabled = env_flag('FLASK_DEBUG', not IS_PRODUCTION)

    if IS_PRODUCTION:
        try:
            from waitress import serve
            serve(app, host=host, port=port)
        except ImportError:
            app.run(host=host, port=port, debug=False)
    else:
        app.run(host=host, port=port, debug=debug_enabled)
