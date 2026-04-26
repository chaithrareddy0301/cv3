import os
import sqlite3
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, g
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = 'campusvote_secret_key_2026'
app.config['DATABASE'] = os.path.join(os.path.dirname(__file__), 'database.db')
app.config['UPLOAD_FOLDER'] = os.path.join(os.path.dirname(__file__), 'static', 'uploads')

# ─── Database Helpers ───────────────────────────────────────────────

def get_db():
    if 'db' not in g:
        g.db = sqlite3.connect(app.config['DATABASE'])
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db

@app.teardown_appcontext
def close_db(exception):
    db = g.pop('db', None)
    if db is not None:
        db.close()

def init_db():
    os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
    db = sqlite3.connect(app.config['DATABASE'])
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys = ON")
    db.executescript('''
        CREATE TABLE IF NOT EXISTS roles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            role_name TEXT UNIQUE NOT NULL
        );

        INSERT OR IGNORE INTO roles (role_name) VALUES ('admin'), ('class_teacher'), ('student');

        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            roll_number TEXT UNIQUE,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'student',
            department TEXT DEFAULT '',
            assigned_class TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS elections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            election_category TEXT NOT NULL DEFAULT 'central',
            target_class TEXT DEFAULT '',
            nomination_start_date TEXT,
            nomination_end_date TEXT,
            election_start_date TEXT,
            election_end_date TEXT,
            result_declaration_date TEXT,
            status TEXT NOT NULL DEFAULT 'active',
            created_by INTEGER,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (created_by) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS nominations (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            student_id INTEGER NOT NULL,
            election_id INTEGER NOT NULL,
            position TEXT NOT NULL,
            nomination_type TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            manifesto TEXT DEFAULT '',
            photo TEXT DEFAULT 'default.png',
            achievements TEXT DEFAULT '',
            rejection_reason TEXT DEFAULT '',
            applied_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (student_id) REFERENCES users(id),
            FOREIGN KEY (election_id) REFERENCES elections(id) ON DELETE CASCADE,
            UNIQUE(student_id, election_id, position)
        );

        CREATE TABLE IF NOT EXISTS certificates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nomination_id INTEGER NOT NULL,
            file_path TEXT NOT NULL,
            upload_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (nomination_id) REFERENCES nominations(id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS candidates (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            department TEXT NOT NULL,
            position TEXT NOT NULL,
            manifesto TEXT DEFAULT '',
            photo TEXT DEFAULT 'default.png',
            achievements TEXT DEFAULT '',
            election_id INTEGER NOT NULL,
            student_id INTEGER,
            FOREIGN KEY (election_id) REFERENCES elections(id) ON DELETE CASCADE,
            FOREIGN KEY (student_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS votes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            candidate_id INTEGER NOT NULL,
            election_id INTEGER NOT NULL,
            position TEXT NOT NULL,
            voted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (candidate_id) REFERENCES candidates(id) ON DELETE CASCADE,
            FOREIGN KEY (election_id) REFERENCES elections(id) ON DELETE CASCADE,
            UNIQUE(user_id, election_id, position)
        );

        CREATE TABLE IF NOT EXISTS withdrawal_requests (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            nomination_id INTEGER NOT NULL,
            student_id INTEGER NOT NULL,
            reason TEXT DEFAULT '',
            status TEXT NOT NULL DEFAULT 'pending',
            admin_reason TEXT DEFAULT '',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (nomination_id) REFERENCES nominations(id) ON DELETE CASCADE,
            FOREIGN KEY (student_id) REFERENCES users(id)
        );
    ''')

    # ── Safe migration: add rejection_reason if not present ──────────
    cols = [r[1] for r in db.execute("PRAGMA table_info(nominations)").fetchall()]
    if 'rejection_reason' not in cols:
        db.execute("ALTER TABLE nominations ADD COLUMN rejection_reason TEXT DEFAULT ''")

    # ── Safe migration: update UNIQUE constraint to (student_id, election_id, position) ──
    # SQLite doesn't support DROP CONSTRAINT, so we check the index name and recreate if needed.
    indexes = db.execute("SELECT name, sql FROM sqlite_master WHERE type='index' AND tbl_name='nominations'").fetchall()
    old_constraint = any(
        idx['name'].startswith('sqlite_autoindex_nominations') or
        (idx['sql'] and 'UNIQUE' in idx['sql'].upper() and 'position' not in idx['sql'].lower())
        for idx in indexes
    )
    if old_constraint:
        # Recreate table preserving data with new constraint
        db.executescript('''
            PRAGMA foreign_keys = OFF;
            CREATE TABLE IF NOT EXISTS nominations_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                student_id INTEGER NOT NULL,
                election_id INTEGER NOT NULL,
                position TEXT NOT NULL,
                nomination_type TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                manifesto TEXT DEFAULT '',
                photo TEXT DEFAULT 'default.png',
                achievements TEXT DEFAULT '',
                rejection_reason TEXT DEFAULT '',
                applied_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (student_id) REFERENCES users(id),
                FOREIGN KEY (election_id) REFERENCES elections(id) ON DELETE CASCADE,
                UNIQUE(student_id, election_id, position)
            );
            INSERT OR IGNORE INTO nominations_new
                SELECT id, student_id, election_id, position, nomination_type, status,
                       manifesto, photo, achievements,
                       COALESCE(rejection_reason, ''), applied_date
                FROM nominations;
            DROP TABLE nominations;
            ALTER TABLE nominations_new RENAME TO nominations;
            PRAGMA foreign_keys = ON;
        ''')

    cursor = db.execute("SELECT COUNT(*) FROM users WHERE role = 'admin'")
    if cursor.fetchone()[0] == 0:
        db.execute(
            "INSERT INTO users (roll_number, username, password, role) VALUES (?, ?, ?, ?)",
            ('admin', 'Admin', generate_password_hash('admin123'), 'admin')
        )
    
    cursor = db.execute("SELECT COUNT(*) FROM users WHERE role = 'class_teacher'")
    if cursor.fetchone()[0] == 0:
        db.execute(
            "INSERT INTO users (roll_number, username, password, role, assigned_class) VALUES (?, ?, ?, ?, ?)",
            ('teacher', 'Teacher', generate_password_hash('teacher123'), 'class_teacher', 'CSE-A')
        )

    db.commit()
    db.close()

# ─── Auth Decorators ────────────────────────────────────────────────

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first.', 'warning')
            return redirect(url_for('login'))
        if session.get('role') != 'admin':
            flash('Admin access required.', 'danger')
            return redirect(url_for('student_dashboard'))
        return f(*args, **kwargs)
    return decorated

def teacher_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first.', 'warning')
            return redirect(url_for('login'))
        if session.get('role') != 'class_teacher':
            flash('Class Teacher access required.', 'danger')
            return redirect(url_for('student_dashboard'))
        return f(*args, **kwargs)
    return decorated

# ─── Time Helpers ───────────────────────────────────────────────────

def is_within_time(start_str, end_str):
    if not start_str or not end_str:
        return False
    try:
        now = datetime.now()
        start = datetime.fromisoformat(start_str)
        end = datetime.fromisoformat(end_str)
        return start <= now <= end
    except:
        return False

def is_past(time_str):
    if not time_str:
        return False
    try:
        now = datetime.now()
        t = datetime.fromisoformat(time_str)
        return now >= t
    except:
        return False

def handle_photo_upload(req):
    if 'photo' not in req.files: return 'default.png'
    file = req.files['photo']
    if file.filename == '': return 'default.png'
    if file:
        filename = secure_filename(f"{datetime.now().strftime('%Y%m%d%H%M%S')}_{file.filename}")
        file.save(os.path.join(app.config['UPLOAD_FOLDER'], filename))
        return filename
    return 'default.png'

def handle_certificates_upload(req, nom_id, db):
    cert_dir = os.path.join(app.config['UPLOAD_FOLDER'], 'certificates')
    os.makedirs(cert_dir, exist_ok=True)
    if 'certificates' not in req.files: return
    files = req.files.getlist('certificates')
    for file in files:
        if file and file.filename != '':
            filename = secure_filename(f"{datetime.now().strftime('%Y%m%d%H%M%S')}_{file.filename}")
            file.save(os.path.join(cert_dir, filename))
            db.execute("INSERT INTO certificates (nomination_id, file_path) VALUES (?, ?)", (nom_id, filename))

# ─── Routes: Public ─────────────────────────────────────────────────

@app.route('/')
def landing():
    return render_template('landing.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        roll_number = request.form.get('roll_number', '').strip()
        password = request.form.get('password', '')
        login_type = request.form.get('login_type', 'student')

        db = get_db()
        user = db.execute("SELECT * FROM users WHERE roll_number = ?", (roll_number,)).fetchone()

        if user and check_password_hash(user['password'], password):
            if login_type == 'admin' and user['role'] != 'admin':
                flash('You do not have admin privileges.', 'danger')
                return redirect(url_for('login'))
            if login_type == 'class_teacher' and user['role'] != 'class_teacher':
                flash('You do not have class teacher privileges.', 'danger')
                return redirect(url_for('login'))
            if login_type == 'student' and user['role'] != 'student':
                flash('Please login using the correct role tab.', 'danger')
                return redirect(url_for('login'))

            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            session['roll_number'] = user['roll_number']
            session['assigned_class'] = user['assigned_class']

            if user['role'] == 'admin':
                return redirect(url_for('admin_dashboard'))
            elif user['role'] == 'class_teacher':
                return redirect(url_for('class_teacher_dashboard'))
            return redirect(url_for('student_dashboard'))
        else:
            flash('Invalid credentials.', 'danger')
            return redirect(url_for('login'))

    return render_template('login.html')

@app.route('/register', methods=['POST'])
def register():
    roll_number = request.form.get('roll_number', '').strip()
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    department = request.form.get('department', '').strip()
    assigned_class = request.form.get('assigned_class', '').strip()

    if not roll_number or not username or not password or not assigned_class:
        flash('All fields are required.', 'danger')
        return redirect(url_for('login'))

    db = get_db()
    existing = db.execute("SELECT id FROM users WHERE roll_number = ?", (roll_number,)).fetchone()
    if existing:
        flash('Roll number already registered.', 'warning')
        return redirect(url_for('login'))

    db.execute(
        "INSERT INTO users (roll_number, username, password, role, department, assigned_class) VALUES (?, ?, ?, 'student', ?, ?)",
        (roll_number, username, generate_password_hash(password), department, assigned_class)
    )
    db.commit()
    flash('Registration successful! Please login.', 'success')
    return redirect(url_for('login'))

@app.route('/logout')
def logout():
    session.clear()
    flash('Logged out.', 'info')
    return redirect(url_for('landing'))

# ─── Routes: Admin ──────────────────────────────────────────────────

@app.route('/admin/dashboard')
@admin_required
def admin_dashboard():
    db = get_db()
    elections = db.execute("SELECT * FROM elections WHERE election_category='central' ORDER BY created_at DESC").fetchall()
    nominations = db.execute("SELECT * FROM nominations").fetchall()
    pending_noms = sum(1 for n in nominations if n['status'] == 'pending')
    
    return render_template('admin_dashboard.html', 
                           elections=elections,
                           total_elections=len(elections),
                           pending_nominations=pending_noms,
                           total_students=db.execute("SELECT COUNT(*) FROM users WHERE role='student'").fetchone()[0],
                           total_votes=db.execute("SELECT COUNT(*) FROM votes").fetchone()[0])

@app.route('/admin/manage-elections')
@admin_required
def admin_manage_elections():
    db = get_db()
    elections = db.execute("SELECT * FROM elections WHERE election_category='central' ORDER BY created_at DESC").fetchall()
    return render_template('admin_manage_elections.html', elections=elections)

@app.route('/admin/create-election', methods=['POST'])
@admin_required
def admin_create_election():
    title = request.form.get('title')
    nom_start = request.form.get('nomination_start_date')
    nom_end = request.form.get('nomination_end_date')
    elec_start = request.form.get('election_start_date')
    elec_end = request.form.get('election_end_date')
    res_date = request.form.get('result_declaration_date')
    
    db = get_db()
    db.execute('''
        INSERT INTO elections (title, election_category, nomination_start_date, nomination_end_date, 
                               election_start_date, election_end_date, result_declaration_date, created_by)
        VALUES (?, 'central', ?, ?, ?, ?, ?, ?)
    ''', (title, nom_start, nom_end, elec_start, elec_end, res_date, session['user_id']))
    db.commit()
    flash('Election created.', 'success')
    return redirect(url_for('admin_manage_elections'))

@app.route('/admin/delete-elections', methods=['POST'])
@admin_required
def admin_delete_elections():
    election_ids = request.form.getlist('election_ids')
    if not election_ids:
        flash('No elections selected for deletion.', 'warning')
        return redirect(url_for('admin_manage_elections'))
    
    db = get_db()
    try:
        # SQLite foreign keys must be explicitly enabled for ON DELETE CASCADE to work
        db.execute("PRAGMA foreign_keys = ON")
        for eid in election_ids:
            db.execute("DELETE FROM elections WHERE id = ?", (eid,))
        db.commit()
        flash(f'Successfully deleted {len(election_ids)} election(s) and all related data.', 'success')
    except sqlite3.Error as e:
        db.rollback()
        flash(f'Error deleting elections: {str(e)}', 'danger')
        
    return redirect(url_for('admin_manage_elections'))

@app.route('/admin/nomination-control')
@app.route('/admin/nomination-control/<role>')
@admin_required
def admin_nomination_control(role=None):
    db = get_db()
    
    # Extract unique roles and counts for selection view
    roles_data = db.execute('''
        SELECT position, COUNT(*) as count 
        FROM nominations n
        JOIN elections e ON n.election_id = e.id
        WHERE e.election_category = 'central'
        GROUP BY position
    ''').fetchall()

    if not role:
        # Fetch withdrawal requests (needed globally or in selection view)
        withdrawal_reqs = db.execute('''
            SELECT wr.*, u.username, u.roll_number, e.title as election_title, n.position, n.status as nomination_status
            FROM withdrawal_requests wr
            JOIN nominations n ON wr.nomination_id = n.id
            JOIN users u ON n.student_id = u.id
            JOIN elections e ON n.election_id = e.id
            ORDER BY wr.created_at DESC
        ''').fetchall()
        
        return render_template('admin_nomination_control.html', 
                               roles=roles_data, 
                               selection_view=True,
                               withdrawal_requests=withdrawal_reqs)

    # Filtered view logic
    noms = db.execute('''
        SELECT n.*, u.username, u.roll_number, u.department, e.title as election_title 
        FROM nominations n
        JOIN users u ON n.student_id = u.id
        JOIN elections e ON n.election_id = e.id
        WHERE e.election_category = 'central' AND n.position = ?
        ORDER BY n.applied_date DESC
    ''', (role,)).fetchall()

    elections = db.execute("SELECT * FROM elections WHERE election_category='central'").fetchall()
    students = db.execute("SELECT * FROM users WHERE role='student'").fetchall()
    pending_self = sum(1 for n in noms if n['status'] == 'pending' and n['nomination_type'] == 'self')
    
    return render_template('admin_nomination_control.html', 
                           nominations=noms, 
                           elections=elections,
                           students=students, 
                           pending_self=pending_self,
                           selected_role=role, 
                           selection_view=False)

@app.route('/admin/nomination/<int:nom_id>/<action>', methods=['POST'])
@admin_required
def admin_handle_nomination(nom_id, action):
    if action not in ['approve', 'reject']: return redirect(url_for('admin_nomination_control'))
    db = get_db()
    status = 'approved' if action == 'approve' else 'rejected'

    if status == 'rejected':
        rejection_reason = request.form.get('rejection_reason', '').strip()
        db.execute("UPDATE nominations SET status = ?, rejection_reason = ? WHERE id = ?",
                   (status, rejection_reason, nom_id))
    else:
        db.execute("UPDATE nominations SET status = ? WHERE id = ?", (status, nom_id))
        nom = db.execute("SELECT * FROM nominations WHERE id = ?", (nom_id,)).fetchone()
        user = db.execute("SELECT * FROM users WHERE id = ?", (nom['student_id'],)).fetchone()
        # Avoid duplicate candidate entries
        existing_candidate = db.execute(
            "SELECT id FROM candidates WHERE student_id = ? AND election_id = ? AND position = ?",
            (user['id'], nom['election_id'], nom['position'])
        ).fetchone()
        if not existing_candidate:
            db.execute(
                "INSERT INTO candidates (name, department, position, manifesto, photo, achievements, election_id, student_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (user['username'], user['department'], nom['position'], nom['manifesto'], nom['photo'], nom['achievements'], nom['election_id'], user['id'])
            )
    db.commit()
    flash(f'Nomination {status}.', 'success')
    return redirect(url_for('admin_nomination_control'))

@app.route('/admin/nominate-student', methods=['POST'])
@admin_required
def admin_nominate_student():
    student_id = request.form.get('student_id')
    election_id = request.form.get('election_id')
    position = request.form.get('position', 'President')
    achievements = request.form.get('achievements', '')
    photo_filename = handle_photo_upload(request)

    db = get_db()
    try:
        cursor = db.execute('''
            INSERT INTO nominations (student_id, election_id, position, nomination_type, status, photo, achievements)
            VALUES (?, ?, ?, 'admin', 'approved', ?, ?)
        ''', (student_id, election_id, position, photo_filename, achievements))
        nom_id = cursor.lastrowid
        handle_certificates_upload(request, nom_id, db)

        user = db.execute("SELECT * FROM users WHERE id = ?", (student_id,)).fetchone()
        db.execute(
            "INSERT INTO candidates (name, department, position, photo, achievements, election_id, student_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (user['username'], user['department'], position, photo_filename, achievements, election_id, student_id)
        )
        db.commit()
        flash('Student nominated and approved.', 'success')
    except sqlite3.IntegrityError:
        flash('Student already nominated.', 'warning')
    return redirect(url_for('admin_nomination_control'))

@app.route('/admin/election/<int:elec_id>/publish', methods=['POST'])
@admin_required
def admin_publish_results(elec_id):
    db = get_db()
    now_str = datetime.now().isoformat()
    db.execute("UPDATE elections SET result_declaration_date = ? WHERE id = ?", (now_str, elec_id))
    db.commit()
    flash('Results published.', 'success')
    return redirect(url_for('admin_manage_elections'))

@app.route('/admin/withdrawal-request/<int:req_id>/approve', methods=['POST'])
@admin_required
def approve_withdrawal(req_id):
    db = get_db()
    req = db.execute("SELECT * FROM withdrawal_requests WHERE id = ?", (req_id,)).fetchone()
    
    if not req:
        flash('Withdrawal request not found.', 'danger')
        return redirect(url_for('admin_nomination_control'))
    
    if req['status'].lower() != 'pending':
        flash('This request has already been processed.', 'warning')
        return redirect(url_for('admin_nomination_control'))

    # Update withdrawal request: status = "Approved"
    db.execute("UPDATE withdrawal_requests SET status = 'Approved' WHERE id = ?", (req_id,))
    
    # Update nomination status: status = "Withdrawn"
    db.execute("UPDATE nominations SET status = 'Withdrawn' WHERE id = ?", (req['nomination_id'],))
    
    # Remove from candidates
    nom = db.execute("SELECT * FROM nominations WHERE id = ?", (req['nomination_id'],)).fetchone()
    if nom:
        db.execute("DELETE FROM candidates WHERE student_id = ? AND election_id = ? AND position = ?",
                   (nom['student_id'], nom['election_id'], nom['position']))
    
    db.commit()
    flash('Withdrawal request Approved and candidate removed.', 'success')
    return redirect(url_for('admin_nomination_control'))

@app.route('/admin/withdrawal-request/<int:req_id>/reject', methods=['POST'])
@admin_required
def reject_withdrawal(req_id):
    db = get_db()
    admin_reason = request.form.get('admin_reason', '').strip()
    
    req = db.execute("SELECT * FROM withdrawal_requests WHERE id = ?", (req_id,)).fetchone()
    if not req:
        flash('Withdrawal request not found.', 'danger')
        return redirect(url_for('admin_nomination_control'))
        
    if req['status'].lower() != 'pending':
        flash('This request has already been processed.', 'warning')
        return redirect(url_for('admin_nomination_control'))

    db.execute("UPDATE withdrawal_requests SET status = 'Rejected', admin_reason = ? WHERE id = ?",
               (admin_reason, req_id))
    db.commit()
    flash('Withdrawal request Rejected.', 'info')
    return redirect(url_for('admin_nomination_control'))

# ─── Routes: Class Teacher ──────────────────────────────────────────

@app.route('/teacher/dashboard')
@teacher_required
def class_teacher_dashboard():
    db = get_db()
    my_class = session.get('assigned_class')
    elections = db.execute("SELECT * FROM elections WHERE election_category='class' AND target_class=?", (my_class,)).fetchall()
    return render_template('class_teacher_dashboard.html', elections=elections, my_class=my_class)

@app.route('/teacher/create-cr-election', methods=['POST'])
@teacher_required
def teacher_create_cr_election():
    title = request.form.get('title')
    nom_start = request.form.get('nomination_start_date')
    nom_end = request.form.get('nomination_end_date')
    elec_start = request.form.get('election_start_date')
    elec_end = request.form.get('election_end_date')
    res_date = request.form.get('result_declaration_date')
    my_class = session.get('assigned_class')
    
    db = get_db()
    db.execute('''
        INSERT INTO elections (title, election_category, target_class, nomination_start_date, nomination_end_date, 
                               election_start_date, election_end_date, result_declaration_date, created_by)
        VALUES (?, 'class', ?, ?, ?, ?, ?, ?, ?)
    ''', (title, my_class, nom_start, nom_end, elec_start, elec_end, res_date, session['user_id']))
    db.commit()
    flash('CR Election created.', 'success')
    return redirect(url_for('class_teacher_dashboard'))

@app.route('/teacher/cr-election/<int:elec_id>')
@teacher_required
def cr_election_manage(elec_id):
    db = get_db()
    election = db.execute("SELECT * FROM elections WHERE id = ? AND created_by = ?", (elec_id, session['user_id'])).fetchone()
    if not election:
        return redirect(url_for('class_teacher_dashboard'))
    noms = db.execute('''
        SELECT n.*, u.username, u.roll_number 
        FROM nominations n JOIN users u ON n.student_id = u.id 
        WHERE n.election_id = ?
    ''', (elec_id,)).fetchall()
    return render_template('cr_election_manage.html', election=election, nominations=noms)

@app.route('/teacher/nomination/<int:nom_id>/<action>', methods=['POST'])
@teacher_required
def teacher_handle_nomination(nom_id, action):
    if action not in ['approve', 'reject']: return redirect(url_for('class_teacher_dashboard'))
    db = get_db()
    # Verify ownership implicitly via join
    nom = db.execute('''
        SELECT n.* FROM nominations n 
        JOIN elections e ON n.election_id = e.id 
        WHERE n.id = ? AND e.created_by = ?
    ''', (nom_id, session['user_id'])).fetchone()
    if not nom: return redirect(url_for('class_teacher_dashboard'))

    status = 'approved' if action == 'approve' else 'rejected'
    db.execute("UPDATE nominations SET status = ? WHERE id = ?", (status, nom_id))
    
    if status == 'approved':
        user = db.execute("SELECT * FROM users WHERE id = ?", (nom['student_id'],)).fetchone()
        db.execute(
            "INSERT INTO candidates (name, department, position, manifesto, photo, achievements, election_id, student_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (user['username'], user['department'], nom['position'], nom['manifesto'], nom['photo'], nom['achievements'], nom['election_id'], user['id'])
        )
    db.commit()
    flash(f'Nomination {status}.', 'success')
    return redirect(url_for('cr_election_manage', elec_id=nom['election_id']))

@app.route('/teacher/nominate-student', methods=['POST'])
@teacher_required
def teacher_nominate_student():
    roll_number = request.form.get('student_id') # Form field is named student_id but teacher enters roll_number
    election_id = request.form.get('election_id')
    position = request.form.get('position', 'CR1')
    achievements = request.form.get('achievements', '')
    photo_filename = handle_photo_upload(request)

    db = get_db()
    # Find student by roll_number
    student = db.execute("SELECT id FROM users WHERE roll_number = ? AND role = 'student'", (roll_number,)).fetchone()
    if not student:
        flash('Student not found.', 'danger')
        return redirect(url_for('cr_election_manage', elec_id=election_id))
    
    student_id = student['id']
    # Verify election belongs to teacher
    e = db.execute("SELECT id FROM elections WHERE id = ? AND created_by = ?", (election_id, session['user_id'])).fetchone()
    if not e: return redirect(url_for('class_teacher_dashboard'))

    try:
        cursor = db.execute('''
            INSERT INTO nominations (student_id, election_id, position, nomination_type, status, photo, achievements)
            VALUES (?, ?, ?, 'teacher', 'approved', ?, ?)
        ''', (student_id, election_id, position, photo_filename, achievements))
        nom_id = cursor.lastrowid
        handle_certificates_upload(request, nom_id, db)

        user = db.execute("SELECT * FROM users WHERE id = ?", (student_id,)).fetchone()
        db.execute(
            "INSERT INTO candidates (name, department, position, photo, achievements, election_id, student_id) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (user['username'], user['department'], position, photo_filename, achievements, election_id, student_id)
        )
        db.commit()
        flash('Student directly nominated as candidate.', 'success')
    except sqlite3.IntegrityError:
        flash('Student already nominated.', 'warning')
    return redirect(url_for('cr_election_manage', elec_id=election_id))

@app.route('/teacher/election/<int:elec_id>/publish', methods=['POST'])
@teacher_required
def teacher_publish_results(elec_id):
    db = get_db()
    now_str = datetime.now().isoformat()
    db.execute("UPDATE elections SET result_declaration_date = ? WHERE id = ? AND created_by = ?", (now_str, elec_id, session['user_id']))
    db.commit()
    flash('Results published.', 'success')
    return redirect(url_for('cr_election_manage', elec_id=elec_id))

# ─── Routes: Student ────────────────────────────────────────────────

@app.route('/student/dashboard')
@login_required
def student_dashboard():
    db = get_db()
    my_class = session.get('assigned_class')
    elections = db.execute('''
        SELECT * FROM elections 
        WHERE election_category = 'central' OR target_class = ?
        ORDER BY created_at DESC
    ''', (my_class,)).fetchall()

    e_data = []
    for e in elections:
        vote = db.execute("SELECT id FROM votes WHERE user_id = ? AND election_id = ?", (session['user_id'], e['id'])).fetchone()
        nom = db.execute("SELECT status FROM nominations WHERE student_id = ? AND election_id = ?", (session['user_id'], e['id'])).fetchone()
        
        can_vote = is_within_time(e['election_start_date'], e['election_end_date'])
        can_nominate = is_within_time(e['nomination_start_date'], e['nomination_end_date'])
        results_out = is_past(e['result_declaration_date'])

        e_data.append({
            'id': e['id'], 'title': e['title'],
            'status': e['status'], 'voted': bool(vote),
            'nomination_status': nom['status'] if nom else None,
            'can_vote': can_vote, 'can_nominate': can_nominate, 'results_out': results_out,
            'elec_start': e['election_start_date'], 'elec_end': e['election_end_date']
        })

    total_elections = len(elections)
    votes_cast = db.execute("SELECT COUNT(*) FROM votes WHERE user_id = ?", (session['user_id'],)).fetchone()[0]
    active_elections = sum(1 for e in elections if e['status'] == 'active')

    return render_template('student_dashboard.html', 
                           elections=e_data,
                           total_elections=total_elections,
                           votes_cast=votes_cast,
                           active_elections=active_elections)

@app.route('/student/nominate/<int:elec_id>', methods=['GET', 'POST'])
@login_required
def student_nominate(elec_id):
    db = get_db()
    e = db.execute("SELECT * FROM elections WHERE id=?", (elec_id,)).fetchone()
    if not is_within_time(e['nomination_start_date'], e['nomination_end_date']):
        flash('Nomination window is closed.', 'danger')
        return redirect(url_for('student_dashboard'))
    
    if request.method == 'POST':
        position = request.form.get('position', 'President')
        manifesto = request.form.get('manifesto', '')
        achievements = request.form.get('achievements', '')
        photo_filename = handle_photo_upload(request)
        try:
            cursor = db.execute('''
                INSERT INTO nominations (student_id, election_id, position, nomination_type, status, manifesto, photo, achievements)
                VALUES (?, ?, ?, 'self', 'pending', ?, ?, ?)
            ''', (session['user_id'], elec_id, position, manifesto, photo_filename, achievements))
            nom_id = cursor.lastrowid
            handle_certificates_upload(request, nom_id, db)
            db.commit()
            flash('Nomination submitted successfully!', 'success')
            return redirect(url_for('student_dashboard'))
        except sqlite3.IntegrityError:
            flash('You have already applied for this position in this election.', 'warning')
            return redirect(url_for('student_dashboard'))
            
    return render_template('self_nomination_form.html', election=e)


# ─── Self-Nomination Apply Route (new standalone form) ───────────────

@app.route('/student/apply-nomination', methods=['GET', 'POST'])
@login_required
def student_apply_nomination():
    db = get_db()

    if request.method == 'POST':
        election_id = request.form.get('election_id')
        position    = request.form.get('position', '').strip()
        manifesto   = request.form.get('manifesto', '').strip()
        achievements = request.form.get('achievements', '').strip()

        if not election_id or not position or not manifesto:
            flash('Please fill in all required fields.', 'danger')
            return redirect(url_for('student_apply_nomination'))

        # Verify election is open for nominations and student is eligible
        e = db.execute("SELECT * FROM elections WHERE id = ?", (election_id,)).fetchone()
        if not e:
            flash('Invalid election selected.', 'danger')
            return redirect(url_for('student_apply_nomination'))

        my_class = session.get('assigned_class', '')
        if e['election_category'] == 'class' and e['target_class'] != my_class:
            flash('You are not eligible for this class election.', 'danger')
            return redirect(url_for('student_apply_nomination'))

        if not is_within_time(e['nomination_start_date'], e['nomination_end_date']):
            flash('Nomination window is closed for the selected election.', 'danger')
            return redirect(url_for('student_apply_nomination'))

        photo_filename = handle_photo_upload(request)
        try:
            cursor = db.execute('''
                INSERT INTO nominations
                    (student_id, election_id, position, nomination_type, status, manifesto, photo, achievements)
                VALUES (?, ?, ?, 'self', 'pending', ?, ?, ?)
            ''', (session['user_id'], election_id, position, manifesto, photo_filename, achievements))
            nom_id = cursor.lastrowid
            handle_certificates_upload(request, nom_id, db)
            db.commit()
            flash('Your nomination request has been submitted! Awaiting admin approval.', 'success')
            return redirect(url_for('student_nominations'))
        except sqlite3.IntegrityError:
            flash('You have already applied for this position in the selected election.', 'warning')
            return redirect(url_for('student_apply_nomination'))

    # GET – fetch all elections open for nominations that the student is eligible for
    my_class = session.get('assigned_class', '')
    all_elections = db.execute(
        "SELECT * FROM elections WHERE status = 'active' ORDER BY created_at DESC"
    ).fetchall()

    open_elections = []
    for e in all_elections:
        if not is_within_time(e['nomination_start_date'], e['nomination_end_date']):
            continue
        if e['election_category'] == 'class' and e['target_class'] != my_class:
            continue
        open_elections.append(e)

    # Fetch positions the student has already applied for (to warn on the frontend)
    my_nominations = db.execute(
        "SELECT election_id, position FROM nominations WHERE student_id = ?",
        (session['user_id'],)
    ).fetchall()
    applied = [(n['election_id'], n['position']) for n in my_nominations]

    return render_template('apply_nomination.html',
                           open_elections=open_elections,
                           applied=applied)

@app.route('/student/nominations')
@login_required
def student_nominations():
    db = get_db()
    noms = db.execute('''
        SELECT n.*, e.title, e.election_end_date 
        FROM nominations n JOIN elections e ON n.election_id = e.id
        WHERE n.student_id = ?
    ''', (session['user_id'],)).fetchall()
    
    n_data = []
    for n in noms:
        d = dict(n)
        # Check for active withdrawal requests
        wr = db.execute("SELECT status, admin_reason FROM withdrawal_requests WHERE nomination_id = ? ORDER BY created_at DESC LIMIT 1", (n['id'],)).fetchone()
        d['withdrawal_status'] = wr['status'] if wr else None
        d['withdrawal_admin_reason'] = wr['admin_reason'] if wr else None
        
        # Can request withdrawal if nomination is pending/approved, election not ended, and no pending withdrawal request
        d['can_request_withdrawal'] = (n['status'].lower() in ['pending', 'approved']) and \
                                      is_within_time('1970-01-01T00:00', n['election_end_date']) and \
                                      (not d['withdrawal_status'] or d['withdrawal_status'].lower() != 'pending')
        
        n_data.append(d)
        
    return render_template('nomination_status.html', nominations=n_data)

@app.route('/student/nomination/<int:nom_id>/request-withdrawal', methods=['POST'])
@login_required
def student_request_withdrawal(nom_id):
    db = get_db()
    reason = request.form.get('reason', '').strip()
    
    # Verify ownership and eligibility
    nom = db.execute('''
        SELECT n.*, e.election_end_date 
        FROM nominations n JOIN elections e ON n.election_id = e.id
        WHERE n.id = ? AND n.student_id = ?
    ''', (nom_id, session['user_id'])).fetchone()
    
    if not nom:
        flash('Nomination not found.', 'danger')
        return redirect(url_for('student_nominations'))
    
    if not is_within_time('1970-01-01T00:00', nom['election_end_date']):
        flash('Withdrawal requests are only allowed before the election ends.', 'danger')
        return redirect(url_for('student_nominations'))
    
    if nom['status'].lower() == 'withdrawn':
        flash('Nomination already withdrawn.', 'warning')
        return redirect(url_for('student_nominations'))

    # Check for existing pending request (case-insensitive for safety)
    existing = db.execute("SELECT id FROM withdrawal_requests WHERE nomination_id = ? AND (status = 'pending' OR status = 'Pending')", (nom_id,)).fetchone()
    if existing:
        flash('You already have a pending withdrawal request for this nomination.', 'warning')
        return redirect(url_for('student_nominations'))

    db.execute('''
        INSERT INTO withdrawal_requests (nomination_id, student_id, reason)
        VALUES (?, ?, ?)
    ''', (nom_id, session['user_id'], reason))
    db.commit()
    
    flash('Withdrawal request submitted for approval.', 'success')
    return redirect(url_for('student_nominations'))

@app.route('/student/nomination/<int:nom_id>/withdraw', methods=['POST'])
@login_required
def withdraw_nomination(nom_id):
    db = get_db()
    nom = db.execute("SELECT * FROM nominations WHERE id=? AND student_id=?", (nom_id, session['user_id'])).fetchone()
    if nom:
        db.execute("UPDATE nominations SET status='withdrawn' WHERE id=?", (nom_id,))
        db.execute("DELETE FROM candidates WHERE election_id=? AND student_id=?", (nom['election_id'], session['user_id']))
        db.commit()
        flash('Nomination withdrawn.', 'info')
    return redirect(url_for('student_nominations'))

@app.route('/vote/<int:election_id>')
@login_required
def vote_page(election_id):
    db = get_db()
    election = db.execute("SELECT * FROM elections WHERE id = ?", (election_id,)).fetchone()
    if not election or not is_within_time(election['election_start_date'], election['election_end_date']):
        flash('Election is not active for voting.', 'danger')
        return redirect(url_for('student_dashboard'))
        
    existing_votes = db.execute("SELECT position FROM votes WHERE user_id = ? AND election_id = ?", (session['user_id'], election_id)).fetchall()
    voted_positions = [v['position'] for v in existing_votes]
    
    candidates = db.execute("SELECT * FROM candidates WHERE election_id = ?", (election_id,)).fetchall()
    
    # Group by position and fetch certificates
    candidates_by_pos = {}
    for c in candidates:
        pos = c['position']
        if pos not in candidates_by_pos:
            candidates_by_pos[pos] = []
        
        # Get certificates for this candidate by matching their user_id to nominations
        certs = db.execute('''
            SELECT c.file_path FROM certificates c
            JOIN nominations n ON c.nomination_id = n.id
            WHERE n.student_id = ? AND n.election_id = ?
        ''', (c['student_id'], election_id)).fetchall()
        
        c_dict = dict(c)
        c_dict['certificates'] = certs
        candidates_by_pos[pos].append(c_dict)
        
    return render_template('vote.html', election=election, candidates_by_pos=candidates_by_pos, voted_positions=voted_positions)

@app.route('/cast-vote', methods=['POST'])
@login_required
def cast_vote():
    candidate_id = request.form.get('candidate_id')
    election_id = request.form.get('election_id')
    position = request.form.get('position')
    db = get_db()
    
    e = db.execute("SELECT * FROM elections WHERE id = ?", (election_id,)).fetchone()
    if not is_within_time(e['election_start_date'], e['election_end_date']):
        return jsonify({'success': False, 'message': 'Voting closed.'}), 400

    try:
        db.execute("INSERT INTO votes (user_id, candidate_id, election_id, position) VALUES (?, ?, ?, ?)", 
                   (session['user_id'], int(candidate_id), int(election_id), position))
        db.commit()
        return jsonify({'success': True, 'message': 'Vote cast successfully!'})
    except sqlite3.IntegrityError:
        return jsonify({'success': False, 'message': 'Already voted.'}), 400

@app.route('/results/<int:election_id>')
@login_required
def results(election_id):
    db = get_db()
    election = db.execute("SELECT * FROM elections WHERE id = ?", (election_id,)).fetchone()
    if not election: return redirect(url_for('student_dashboard'))
    
    if session.get('role') == 'student' and not is_past(election['result_declaration_date']):
        flash('Results not yet declared.', 'warning')
        return redirect(url_for('student_dashboard'))

    candidates = db.execute('''
        SELECT c.*, COUNT(v.id) as vote_count
        FROM candidates c LEFT JOIN votes v ON c.id = v.candidate_id
        WHERE c.election_id = ? GROUP BY c.id ORDER BY vote_count DESC
    ''', (election_id,)).fetchall()
    
    total_votes = db.execute("SELECT COUNT(*) FROM votes WHERE election_id = ?", (election_id,)).fetchone()[0]
    return render_template('results.html', election=election, candidates=candidates, total_votes=total_votes)

if __name__ == '__main__':
    init_db()
    app.run(debug=True, port=5000)
