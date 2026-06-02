"""
Veterinary Record and Pet Owner Login System
Integrated as a Flask Blueprint.
"""
from flask import Blueprint, render_template, request, redirect, url_for, flash, session, send_file
from app import db, Pet
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime, date
from functools import wraps
import json
import os
import io

vet_bp = Blueprint('vet', __name__, template_folder='templates')

# ─── Models ───────────────────────────────────────────────────────

class Owner(db.Model):
    __tablename__ = 'owner'
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(100), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    email = db.Column(db.String(255), nullable=True)
    phone = db.Column(db.String(50), nullable=True)
    name = db.Column(db.String(200), nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    pet_links = db.relationship('PetOwnerLink', backref='owner', cascade='all, delete-orphan', lazy='dynamic')

    @property
    def pets(self):
        return [link.pet for link in self.pet_links.all()]

class PetOwnerLink(db.Model):
    __tablename__ = 'pet_owner_link'
    id = db.Column(db.Integer, primary_key=True)
    pet_id = db.Column(db.Integer, db.ForeignKey('pet.id'), nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey('owner.id'), nullable=False)
    is_primary = db.Column(db.Boolean, default=False)
    pet = db.relationship('Pet', backref=db.backref('owner_links', cascade='all, delete-orphan', lazy='dynamic'))

class VetRecord(db.Model):
    __tablename__ = 'vet_record'
    id = db.Column(db.Integer, primary_key=True)
    pet_id = db.Column(db.Integer, db.ForeignKey('pet.id'), nullable=False)
    owner_id = db.Column(db.Integer, db.ForeignKey('owner.id'), nullable=True)
    created_by = db.Column(db.Integer, nullable=True)
    visit_date = db.Column(db.Date, nullable=True)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    species = db.Column(db.String(100))
    breed = db.Column(db.String(200))
    age_years = db.Column(db.Integer)
    age_months = db.Column(db.Integer)
    sex = db.Column(db.String(20))
    weight_kg = db.Column(db.Float)
    color = db.Column(db.String(100))
    temperature_c = db.Column(db.Float)
    heart_rate_bpm = db.Column(db.Integer)
    respiratory_rate_bpm = db.Column(db.Integer)
    blood_pressure_systolic = db.Column(db.Integer)
    blood_pressure_diastolic = db.Column(db.Integer)
    chief_complaint = db.Column(db.Text)
    history_duration = db.Column(db.String(100))
    history_text = db.Column(db.Text)
    general_appearance = db.Column(db.Text)
    eyes = db.Column(db.Text)
    ears = db.Column(db.Text)
    nose = db.Column(db.Text)
    oral = db.Column(db.Text)
    dental = db.Column(db.Text)
    skin = db.Column(db.Text)
    coat = db.Column(db.Text)
    lymph_nodes = db.Column(db.Text)
    cardiovascular = db.Column(db.Text)
    respiratory_sys = db.Column(db.Text)
    abdominal = db.Column(db.Text)
    musculoskeletal = db.Column(db.Text)
    neurological = db.Column(db.Text)
    urogenital = db.Column(db.Text)
    diagnostic_tests = db.Column(db.Text)
    lab_results = db.Column(db.Text)
    imaging = db.Column(db.Text)
    biopsy = db.Column(db.Text)
    diagnosis = db.Column(db.Text)
    differential_diagnosis = db.Column(db.Text)
    medications = db.Column(db.Text)
    procedures = db.Column(db.Text)
    surgery = db.Column(db.Text)
    hospitalization = db.Column(db.Text)
    vaccinations = db.Column(db.Text)
    deworming = db.Column(db.Text)
    flea_tick_prevention = db.Column(db.Text)
    follow_up_date = db.Column(db.Date)
    recommendations = db.Column(db.Text)
    notes = db.Column(db.Text)
    pet = db.relationship('Pet', backref=db.backref('vet_records', cascade='all, delete-orphan', lazy='dynamic'))

# ─── Helpers ──────────────────────────────────────────────────────

MULTILINGUAL_FIELDS = [
    'chief_complaint', 'history_text', 'general_appearance', 'eyes', 'ears',
    'nose', 'oral', 'dental', 'skin', 'coat', 'lymph_nodes', 'cardiovascular',
    'respiratory_sys', 'abdominal', 'musculoskeletal', 'neurological', 'urogenital',
    'diagnostic_tests', 'lab_results', 'imaging', 'biopsy', 'diagnosis',
    'differential_diagnosis', 'medications', 'procedures', 'surgery',
    'hospitalization', 'vaccinations', 'deworming', 'flea_tick_prevention',
    'recommendations', 'notes'
]

def json_val(value, lang='en'):
    if not value:
        return ''
    if isinstance(value, str):
        try:
            data = json.loads(value)
        except (json.JSONDecodeError, TypeError):
            return value
    else:
        data = value
    if isinstance(data, dict):
        return data.get(lang, data.get('en', ''))
    return str(data)

def set_json(en='', ar='', fr=''):
    data = {}
    if en: data['en'] = en
    if ar: data['ar'] = ar
    if fr: data['fr'] = fr
    return json.dumps(data, ensure_ascii=False) if data else ''

def owner_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'owner_id' not in session:
            flash('Please log in first.', 'warning')
            return redirect(url_for('vet.owner_login', next=request.url))
        return f(*args, **kwargs)
    return decorated

def get_current_owner():
    oid = session.get('owner_id')
    return Owner.query.get(oid) if oid else None

def check_pet_ownership(pet):
    owner = get_current_owner()
    if not owner:
        return False
    return PetOwnerLink.query.filter_by(pet_id=pet.id, owner_id=owner.id).first() is not None

def serialize_vet_record_form(request_form, lang_prefix='en'):
    data = {}
    # Simple fields
    for field in ['species', 'breed', 'sex', 'color', 'history_duration']:
        data[field] = request_form.get(field, '').strip()
    for field in ['age_years', 'age_months', 'heart_rate_bpm', 'respiratory_rate_bpm', 'blood_pressure_systolic', 'blood_pressure_diastolic']:
        v = request_form.get(field, '').strip()
        data[field] = int(v) if v else None
    for field in ['weight_kg', 'temperature_c']:
        v = request_form.get(field, '').strip()
        data[field] = float(v) if v else None
    visit = request_form.get('visit_date', '').strip()
    data['visit_date'] = datetime.strptime(visit, '%Y-%m-%d').date() if visit else None
    follow = request_form.get('follow_up_date', '').strip()
    data['follow_up_date'] = datetime.strptime(follow, '%Y-%m-%d').date() if follow else None
    # Multilingual fields
    for field in MULTILINGUAL_FIELDS:
        en = request_form.get(f'{field}_en', '').strip()
        ar = request_form.get(f'{field}_ar', '').strip()
        fr = request_form.get(f'{field}_fr', '').strip()
        data[field] = set_json(en, ar, fr)
    return data

def apply_vet_record_form(record, data):
    for key, value in data.items():
        setattr(record, key, value)

# ─── Owner Auth Routes ────────────────────────────────────────────

@vet_bp.route('/owner/login', methods=['GET', 'POST'])
def owner_login():
    if session.get('owner_id'):
        return redirect(url_for('vet.owner_dashboard'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        owner = Owner.query.filter_by(username=username).first()
        if owner and check_password_hash(owner.password_hash, password):
            session['owner_id'] = owner.id
            session['owner_username'] = owner.username
            flash('Logged in successfully.', 'success')
            nxt = request.args.get('next', '')
            if nxt and nxt.startswith('/'):
                return redirect(nxt)
            return redirect(url_for('vet.owner_dashboard'))
        flash('Invalid username or password.', 'danger')
    return render_template('vet_owner_login.html')

@vet_bp.route('/owner/register', methods=['GET', 'POST'])
def owner_register():
    if session.get('owner_id'):
        return redirect(url_for('vet.owner_dashboard'))
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        confirm = request.form.get('confirm_password', '')
        name = request.form.get('name', '').strip()
        email = request.form.get('email', '').strip()
        phone = request.form.get('phone', '').strip()
        if not username or not password:
            flash('Username and password are required.', 'danger')
            return render_template('vet_owner_register.html')
        if password != confirm:
            flash('Passwords do not match.', 'danger')
            return render_template('vet_owner_register.html')
        if len(password) < 6:
            flash('Password must be at least 6 characters.', 'danger')
            return render_template('vet_owner_register.html')
        if Owner.query.filter_by(username=username).first():
            flash('Username already taken.', 'danger')
            return render_template('vet_owner_register.html')
        owner = Owner(
            username=username,
            password_hash=generate_password_hash(password),
            name=name, email=email, phone=phone
        )
        db.session.add(owner)
        db.session.commit()
        session['owner_id'] = owner.id
        session['owner_username'] = owner.username
        flash('Account created successfully.', 'success')
        return redirect(url_for('vet.owner_dashboard'))
    return render_template('vet_owner_register.html')

@vet_bp.route('/owner/logout')
def owner_logout():
    session.pop('owner_id', None)
    session.pop('owner_username', None)
    flash('Logged out.', 'info')
    return redirect(url_for('vet.owner_login'))

# ─── Owner Dashboard ──────────────────────────────────────────────

@vet_bp.route('/owner/dashboard')
@owner_required
def owner_dashboard():
    owner = get_current_owner()
    if not owner:
        session.clear()
        return redirect(url_for('vet.owner_login'))
    pet_links = PetOwnerLink.query.filter_by(owner_id=owner.id).all()
    return render_template('vet_owner_dashboard.html', owner=owner, pet_links=pet_links)

@vet_bp.route('/owner/link-pet', methods=['POST'])
@owner_required
def owner_link_pet():
    unique_id = request.form.get('unique_id', '').strip()
    if not unique_id:
        flash('Please enter your pet ID.', 'danger')
        return redirect(url_for('vet.owner_dashboard'))
    pet = Pet.query.filter_by(unique_id=unique_id).first()
    if not pet:
        flash('No pet found with that ID.', 'danger')
        return redirect(url_for('vet.owner_dashboard'))
    owner = get_current_owner()
    if PetOwnerLink.query.filter_by(pet_id=pet.id, owner_id=owner.id).first():
        flash('This pet is already linked to your account.', 'warning')
        return redirect(url_for('vet.owner_dashboard'))
    link = PetOwnerLink(pet_id=pet.id, owner_id=owner.id, is_primary=True)
    db.session.add(link)
    db.session.commit()
    flash(f'Pet "{pet.pet_name or "Unnamed"}" linked successfully!', 'success')
    return redirect(url_for('vet.owner_dashboard'))

# ─── Vet Record Routes ────────────────────────────────────────────

@vet_bp.route('/owner/pet/<unique_id>/vet-records')
@owner_required
def vet_record_list(unique_id):
    pet = Pet.query.filter_by(unique_id=unique_id).first_or_404()
    if not check_pet_ownership(pet):
        flash('You do not have access to this pet.', 'danger')
        return redirect(url_for('vet.owner_dashboard'))
    records = VetRecord.query.filter_by(pet_id=pet.id).order_by(VetRecord.visit_date.desc()).all()
    return render_template('vet_record_list.html', pet=pet, records=records, vet_json=json_val)

@vet_bp.route('/owner/pet/<unique_id>/vet-record/add', methods=['GET', 'POST'])
@owner_required
def vet_record_add(unique_id):
    pet = Pet.query.filter_by(unique_id=unique_id).first_or_404()
    if not check_pet_ownership(pet):
        flash('You do not have access to this pet.', 'danger')
        return redirect(url_for('vet.owner_dashboard'))
    owner = get_current_owner()
    if request.method == 'POST':
        data = serialize_vet_record_form(request.form)
        record = VetRecord(pet_id=pet.id, owner_id=owner.id)
        apply_vet_record_form(record, data)
        db.session.add(record)
        db.session.commit()
        flash('Veterinary record added.', 'success')
        return redirect(url_for('vet.vet_record_view', record_id=record.id))
    return render_template('vet_record_form.html', pet=pet, record=None)

@vet_bp.route('/owner/vet-record/<int:record_id>')
@owner_required
def vet_record_view(record_id):
    record = VetRecord.query.get_or_404(record_id)
    pet = record.pet
    if not check_pet_ownership(pet):
        flash('Access denied.', 'danger')
        return redirect(url_for('vet.owner_dashboard'))
    return render_template('vet_record_view.html', record=record, pet=pet, vet_json=json_val)

@vet_bp.route('/owner/vet-record/<int:record_id>/edit', methods=['GET', 'POST'])
@owner_required
def vet_record_edit(record_id):
    record = VetRecord.query.get_or_404(record_id)
    pet = record.pet
    if not check_pet_ownership(pet):
        flash('Access denied.', 'danger')
        return redirect(url_for('vet.owner_dashboard'))
    if request.method == 'POST':
        data = serialize_vet_record_form(request.form)
        apply_vet_record_form(record, data)
        record.updated_at = datetime.utcnow()
        db.session.commit()
        flash('Record updated.', 'success')
        return redirect(url_for('vet.vet_record_view', record_id=record.id))
    return render_template('vet_record_form.html', pet=pet, record=record, vet_json=json_val)

@vet_bp.route('/owner/vet-record/<int:record_id>/delete', methods=['POST'])
@owner_required
def vet_record_delete(record_id):
    record = VetRecord.query.get_or_404(record_id)
    pet = record.pet
    if not check_pet_ownership(pet):
        flash('Access denied.', 'danger')
        return redirect(url_for('vet.owner_dashboard'))
    db.session.delete(record)
    db.session.commit()
    flash('Record deleted.', 'info')
    return redirect(url_for('vet.vet_record_list', unique_id=pet.unique_id))

# ─── Download Routes ──────────────────────────────────────────────

def _check_record_access(record_id):
    record = VetRecord.query.get_or_404(record_id)
    pet = record.pet
    if not check_pet_ownership(pet):
        return None, None
    return record, pet

@vet_bp.route('/owner/vet-record/<int:record_id>/download/pdf')
@owner_required
def download_vet_pdf(record_id):
    try:
        from fpdf import FPDF
    except ImportError:
        flash('PDF export requires fpdf2. Run: pip install fpdf2', 'danger')
        return redirect(url_for('vet.vet_record_view', record_id=record_id))
    record, pet = _check_record_access(record_id)
    if not record:
        flash('Access denied.', 'danger')
        return redirect(url_for('vet.owner_dashboard'))
    pdf = FPDF()
    pdf.add_page()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.set_font('Helvetica', 'B', 16)
    pdf.cell(0, 10, f'Veterinary Record - {pet.pet_name or "Pet"}', ln=True, align='C')
    pdf.ln(4)
    pdf.set_font('Helvetica', 'I', 10)
    pdf.cell(0, 6, f'Visit date: {record.visit_date or "N/A"}', ln=True, align='C')
    pdf.ln(8)
    pdf.set_font('Helvetica', 'B', 12)
    pdf.cell(0, 8, 'Signalment', ln=True)
    pdf.set_font('Helvetica', '', 10)
    items = [
        ('Species', record.species), ('Breed', record.breed),
        ('Sex', record.sex), ('Age', f'{record.age_years or "?"}y {record.age_months or "?"}m'),
        ('Weight', f'{record.weight_kg} kg' if record.weight_kg else ''),
        ('Color', record.color),
    ]
    for label, value in items:
        if value:
            pdf.cell(0, 6, f'{label}: {value}', ln=True)
    pdf.ln(4)
    pdf.set_font('Helvetica', 'B', 12)
    pdf.cell(0, 8, 'Vital Signs', ln=True)
    pdf.set_font('Helvetica', '', 10)
    vitals = [
        ('Temperature', f'{record.temperature_c} C' if record.temperature_c else ''),
        ('Heart Rate', f'{record.heart_rate_bpm} bpm' if record.heart_rate_bpm else ''),
        ('Respiratory Rate', f'{record.respiratory_rate_bpm} bpm' if record.respiratory_rate_bpm else ''),
        ('Blood Pressure', f'{record.blood_pressure_systolic}/{record.blood_pressure_diastolic} mmHg' if record.blood_pressure_systolic else ''),
    ]
    for label, value in vitals:
        if value:
            pdf.cell(0, 6, f'{label}: {value}', ln=True)
    def add_section(title, field):
        val = getattr(record, field, None)
        text = json_val(val, 'en')
        if text:
            pdf.ln(3)
            pdf.set_font('Helvetica', 'B', 12)
            pdf.cell(0, 8, title, ln=True)
            pdf.set_font('Helvetica', '', 10)
            pdf.multi_cell(0, 5, text)
    for section_title, field_name in [
        ('Chief Complaint', 'chief_complaint'), ('History', 'history_text'),
        ('General Appearance', 'general_appearance'), ('Eyes', 'eyes'),
        ('Ears', 'ears'), ('Nose', 'nose'), ('Oral', 'oral'),
        ('Dental', 'dental'), ('Skin', 'skin'), ('Coat', 'coat'),
        ('Lymph Nodes', 'lymph_nodes'), ('Cardiovascular', 'cardiovascular'),
        ('Respiratory', 'respiratory_sys'), ('Abdominal', 'abdominal'),
        ('Musculoskeletal', 'musculoskeletal'), ('Neurological', 'neurological'),
        ('Urogenital', 'urogenital'), ('Diagnostic Tests', 'diagnostic_tests'),
        ('Lab Results', 'lab_results'), ('Imaging', 'imaging'),
        ('Biopsy', 'biopsy'), ('Diagnosis', 'diagnosis'),
        ('Differential Diagnosis', 'differential_diagnosis'),
        ('Medications', 'medications'), ('Procedures', 'procedures'),
        ('Surgery', 'surgery'), ('Hospitalization', 'hospitalization'),
        ('Vaccinations', 'vaccinations'), ('Deworming', 'deworming'),
        ('Flea/Tick Prevention', 'flea_tick_prevention'),
        ('Recommendations', 'recommendations'), ('Notes', 'notes'),
    ]:
        add_section(section_title, field_name)
    if record.follow_up_date:
        pdf.ln(3)
        pdf.set_font('Helvetica', 'B', 12)
        pdf.cell(0, 8, f'Follow-up: {record.follow_up_date}', ln=True)
    buf = io.BytesIO()
    pdf.output(buf)
    buf.seek(0)
    fname = f'vet_record_{record.id}_{pet.unique_id}.pdf'
    return send_file(buf, mimetype='application/pdf', as_attachment=True, download_name=fname)

@vet_bp.route('/owner/vet-record/<int:record_id>/download/excel')
@owner_required
def download_vet_excel(record_id):
    try:
        from openpyxl import Workbook
    except ImportError:
        flash('Excel export requires openpyxl.', 'danger')
        return redirect(url_for('vet.vet_record_view', record_id=record_id))
    record, pet = _check_record_access(record_id)
    if not record:
        flash('Access denied.', 'danger')
        return redirect(url_for('vet.owner_dashboard'))
    wb = Workbook()
    ws = wb.active
    ws.title = 'Vet Record'
    ws.append(['Field', 'English', 'Arabic', 'French'])
    def add_row(label, field):
        val = getattr(record, field, None)
        if val:
            try:
                d = json.loads(val) if isinstance(val, str) and val.startswith('{') else {}
                ws.append([label, d.get('en', ''), d.get('ar', ''), d.get('fr', '')])
            except (json.JSONDecodeError, TypeError):
                ws.append([label, str(val), '', ''])
    simple_fields = [
        ('Species', 'species'), ('Breed', 'breed'), ('Sex', 'sex'),
        ('Age (years)', 'age_years'), ('Age (months)', 'age_months'),
        ('Weight (kg)', 'weight_kg'), ('Color', 'color'),
        ('Temperature (C)', 'temperature_c'), ('Heart Rate (bpm)', 'heart_rate_bpm'),
        ('Respiratory Rate (bpm)', 'respiratory_rate_bpm'),
        ('BP Systolic', 'blood_pressure_systolic'), ('BP Diastolic', 'blood_pressure_diastolic'),
    ]
    for label, field in simple_fields:
        v = getattr(record, field, None)
        ws.append([label, str(v) if v is not None else '', '', ''])
    ws.append([])
    ws.append(['--- Medical Sections ---', '', '', ''])
    for label, field in [
        ('Chief Complaint', 'chief_complaint'), ('History', 'history_text'),
        ('General Appearance', 'general_appearance'), ('Eyes', 'eyes'),
        ('Ears', 'ears'), ('Nose', 'nose'), ('Oral', 'oral'), ('Dental', 'dental'),
        ('Skin', 'skin'), ('Coat', 'coat'), ('Lymph Nodes', 'lymph_nodes'),
        ('Cardiovascular', 'cardiovascular'), ('Respiratory', 'respiratory_sys'),
        ('Abdominal', 'abdominal'), ('Musculoskeletal', 'musculoskeletal'),
        ('Neurological', 'neurological'), ('Urogenital', 'urogenital'),
        ('Diagnostic Tests', 'diagnostic_tests'), ('Lab Results', 'lab_results'),
        ('Imaging', 'imaging'), ('Biopsy', 'biopsy'), ('Diagnosis', 'diagnosis'),
        ('Differential Diagnosis', 'differential_diagnosis'),
        ('Medications', 'medications'), ('Procedures', 'procedures'),
        ('Surgery', 'surgery'), ('Hospitalization', 'hospitalization'),
        ('Vaccinations', 'vaccinations'), ('Deworming', 'deworming'),
        ('Flea/Tick Prevention', 'flea_tick_prevention'),
        ('Recommendations', 'recommendations'), ('Notes', 'notes'),
    ]:
        add_row(label, field)
    buf = io.BytesIO()
    wb.save(buf)
    buf.seek(0)
    fname = f'vet_record_{record.id}_{pet.unique_id}.xlsx'
    return send_file(buf, mimetype='application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', as_attachment=True, download_name=fname)

@vet_bp.route('/owner/vet-record/<int:record_id>/download/word')
@owner_required
def download_vet_word(record_id):
    try:
        from docx import Document
        from docx.shared import Inches, Pt
    except ImportError:
        flash('Word export requires python-docx. Run: pip install python-docx', 'danger')
        return redirect(url_for('vet.vet_record_view', record_id=record_id))
    record, pet = _check_record_access(record_id)
    if not record:
        flash('Access denied.', 'danger')
        return redirect(url_for('vet.owner_dashboard'))
    doc = Document()
    doc.add_heading(f'Veterinary Record - {pet.pet_name or "Pet"}', 0)
    doc.add_paragraph(f'Visit Date: {record.visit_date or "N/A"}')
    doc.add_heading('Signalment', level=1)
    for label, field in [('Species', 'species'), ('Breed', 'breed'), ('Sex', 'sex'),
                          ('Age (years)', 'age_years'), ('Age (months)', 'age_months'),
                          ('Weight (kg)', 'weight_kg'), ('Color', 'color')]:
        v = getattr(record, field, None)
        if v is not None:
            doc.add_paragraph(f'{label}: {v}')
    doc.add_heading('Vital Signs', level=1)
    for label, field in [('Temperature (C)', 'temperature_c'), ('Heart Rate (bpm)', 'heart_rate_bpm'),
                          ('Respiratory Rate (bpm)', 'respiratory_rate_bpm'),
                          ('BP Systolic', 'blood_pressure_systolic'), ('BP Diastolic', 'blood_pressure_diastolic')]:
        v = getattr(record, field, None)
        if v is not None:
            doc.add_paragraph(f'{label}: {v}')
    def add_sec(title, field):
        val = getattr(record, field, None)
        text = json_val(val, 'en')
        if text:
            doc.add_heading(title, level=1)
            doc.add_paragraph(text)
    for title, field in [
        ('Chief Complaint', 'chief_complaint'), ('History', 'history_text'),
        ('General Appearance', 'general_appearance'), ('Eyes', 'eyes'),
        ('Ears', 'ears'), ('Nose', 'nose'), ('Oral', 'oral'), ('Dental', 'dental'),
        ('Skin', 'skin'), ('Coat', 'coat'), ('Lymph Nodes', 'lymph_nodes'),
        ('Cardiovascular', 'cardiovascular'), ('Respiratory', 'respiratory_sys'),
        ('Abdominal', 'abdominal'), ('Musculoskeletal', 'musculoskeletal'),
        ('Neurological', 'neurological'), ('Urogenital', 'urogenital'),
        ('Diagnostic Tests', 'diagnostic_tests'), ('Lab Results', 'lab_results'),
        ('Imaging', 'imaging'), ('Biopsy', 'biopsy'), ('Diagnosis', 'diagnosis'),
        ('Differential Diagnosis', 'differential_diagnosis'),
        ('Medications', 'medications'), ('Procedures', 'procedures'),
        ('Surgery', 'surgery'), ('Hospitalization', 'hospitalization'),
        ('Vaccinations', 'vaccinations'), ('Deworming', 'deworming'),
        ('Flea/Tick Prevention', 'flea_tick_prevention'),
        ('Recommendations', 'recommendations'), ('Notes', 'notes'),
    ]:
        add_sec(title, field)
    if record.follow_up_date:
        doc.add_heading('Follow-up', level=1)
        doc.add_paragraph(str(record.follow_up_date))
    buf = io.BytesIO()
    doc.save(buf)
    buf.seek(0)
    fname = f'vet_record_{record.id}_{pet.unique_id}.docx'
    return send_file(buf, mimetype='application/vnd.openxmlformats-officedocument.wordprocessingml.document', as_attachment=True, download_name=fname)
