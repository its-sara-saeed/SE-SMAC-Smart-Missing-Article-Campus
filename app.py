# ============================================================
# SMAC - Smart Missing Articles Centre
# Beginner-friendly Python semester project
# Built with Streamlit, SQLite and Scikit-learn.
#
# IMPORTANT:
# 1. Public item details are shown to students.
# 2. Private identifying clues are visible ONLY to Admin.
# 3. AI gives possible matches; Admin must verify before handover.
# ============================================================

import streamlit as st
import sqlite3
import hashlib
import secrets
import os
import smtplib
import ssl
import re
from pathlib import Path
from email.message import EmailMessage
from datetime import datetime

# AI library: it compares the words used in lost and found reports.
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


# ------------------------------------------------------------
# PART 1: BASIC APPLICATION SETTINGS
# ------------------------------------------------------------

st.set_page_config(
    page_title="SMAC | Campus Recovery Desk",
    page_icon="🎒",
    layout="wide"
)

# Database is always stored beside app.py, not in a temporary working folder.
PROJECT_DIR = Path(__file__).resolve().parent
DB_NAME = str(PROJECT_DIR / "smac_database.db")

# These lists give students common choices.
# The student can also type a different item or colour.
ITEM_CATEGORIES = [
    "Bag / Backpack", "Laptop", "Mobile Phone", "Earphones",
    "Headphones", "Charger", "USB / Flash Drive", "Student ID Card",
    "Wallet / Purse", "Keys", "Watch", "Glasses", "Books",
    "Notebook", "Calculator", "Water Bottle", "Umbrella",
    "Clothing", "Shoes", "Stationery", "Other"
]

COLOURS = [
    "Black", "White", "Red", "Blue", "Dark Blue", "Light Blue",
    "Pink", "Purple", "Green", "Dark Green", "Yellow", "Orange",
    "Brown", "Grey", "Silver", "Golden", "Maroon", "Beige",
    "Multicolour", "Other / Not sure"
]

LOCATIONS = [
    "Classroom", "Computer Lab", "Library", "Cafeteria",
    "Main Gate", "Parking Area", "Auditorium", "Prayer Area",
    "Sports Ground", "Administration Office", "Corridor",
    "Hostel", "Bus / Transport", "Other"
]


# ------------------------------------------------------------
# PART 2: DATABASE
# SQLite saves users and item reports in a local database file.
# ------------------------------------------------------------

def connect_database():
    """Open a connection to our SQLite database."""
    return sqlite3.connect(DB_NAME)


def create_tables():
    """Create the required database tables if they do not exist."""
    connection = connect_database()
    cursor = connection.cursor()

    # Users table stores student and admin accounts.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            full_name TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL
        )
    """)

    # Reports table stores both LOST and FOUND item reports.
    # private_clue is never displayed on the public student pages.
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            report_type TEXT NOT NULL,
            item_name TEXT NOT NULL,
            category TEXT NOT NULL,
            colour TEXT NOT NULL,
            location TEXT NOT NULL,
            report_date TEXT NOT NULL,
            description TEXT NOT NULL,
            private_clue TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Open',
            created_at TEXT NOT NULL,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)

    # New tables are added safely without deleting old student data.
    cursor.execute("ALTER TABLE users ADD COLUMN email TEXT DEFAULT ''") if "email" not in [r[1] for r in cursor.execute("PRAGMA table_info(users)").fetchall()] else None
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS notifications (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL,
            is_read INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS claims (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            report_id INTEGER NOT NULL,
            claimant_id INTEGER NOT NULL,
            proof TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'Pending',
            created_at TEXT NOT NULL,
            FOREIGN KEY(report_id) REFERENCES reports(id),
            FOREIGN KEY(claimant_id) REFERENCES users(id)
        )
    """)
    connection.commit()
    connection.close()


# ------------------------------------------------------------
# PART 3: PASSWORD SECURITY
# We do not save plain text passwords in the database.
# We save a one-way password hash instead.
# ------------------------------------------------------------

def make_password_hash(password):
    """Convert a password into a secure hash."""
    salt = secrets.token_hex(16)
    password_bytes = password.encode("utf-8")
    salt_bytes = salt.encode("utf-8")

    password_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password_bytes,
        salt_bytes,
        200000
    )

    return salt + ":" + password_hash.hex()


def check_password(password, saved_hash):
    """Check whether the entered password matches the saved hash."""
    try:
        salt, old_hash = saved_hash.split(":")
        new_hash = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            200000
        )
        return secrets.compare_digest(new_hash.hex(), old_hash)
    except ValueError:
        return False


# ------------------------------------------------------------
# PART 4: ACCOUNT FUNCTIONS
# A username can be registered only once.
# ------------------------------------------------------------

def admin_exists():
    """Check whether the first admin account has been created."""
    connection = connect_database()
    cursor = connection.cursor()
    cursor.execute("SELECT id FROM users WHERE role = 'Admin' LIMIT 1")
    result = cursor.fetchone()
    connection.close()
    return result is not None


def create_account(username, full_name, password, role, email=""):
    """Create a new account. Duplicate usernames are not allowed."""
    connection = connect_database()
    cursor = connection.cursor()

    try:
        cursor.execute(
            """
            INSERT INTO users (username, full_name, password_hash, role, email)
            VALUES (?, ?, ?, ?, ?)
            """,
            (username.strip().lower(), full_name.strip(),
             make_password_hash(password), role, email.strip())
        )
        connection.commit()
        return True, "Account created successfully."
    except sqlite3.IntegrityError:
        return False, "This username is already registered. Choose another."
    finally:
        connection.close()


def login_user(username, password):
    """Find the account and check its password."""
    connection = connect_database()
    cursor = connection.cursor()

    cursor.execute(
        "SELECT id, username, full_name, password_hash, role, email FROM users WHERE username = ?",
        (username.strip().lower(),)
    )
    user = cursor.fetchone()
    connection.close()

    if user and check_password(password, user[3]):
        return {
            "id": user[0],
            "username": user[1],
            "full_name": user[2],
            "role": user[4],
            "email": user[5] or ""
        }

    return None


# ------------------------------------------------------------
# PART 4B: NOTIFICATIONS, EMAIL AND CLAIM VERIFICATION
# ------------------------------------------------------------

def add_notification(user_id, message):
    connection = connect_database()
    connection.execute(
        "INSERT INTO notifications (user_id, message, created_at) VALUES (?, ?, ?)",
        (user_id, message, datetime.now().strftime("%Y-%m-%d %H:%M"))
    )
    connection.commit()
    connection.close()


def get_notifications(user_id):
    connection = connect_database()
    rows = connection.execute(
        "SELECT id, message, created_at, is_read FROM notifications WHERE user_id=? ORDER BY id DESC",
        (user_id,)
    ).fetchall()
    connection.close()
    return rows


def send_email_if_configured(user_email, subject, body):
    """Send email only when SMTP settings are configured by the project owner."""
    if not user_email:
        return False
    try:
        smtp_host = st.secrets.get("SMTP_HOST", os.getenv("SMTP_HOST", ""))
        smtp_port = int(st.secrets.get("SMTP_PORT", os.getenv("SMTP_PORT", "587")))
        smtp_user = st.secrets.get("SMTP_USER", os.getenv("SMTP_USER", ""))
        smtp_password = st.secrets.get("SMTP_PASSWORD", os.getenv("SMTP_PASSWORD", ""))
        sender = st.secrets.get("SMTP_FROM", os.getenv("SMTP_FROM", smtp_user))
        if not all([smtp_host, smtp_user, smtp_password, sender]):
            return False
        message = EmailMessage()
        message["Subject"] = subject
        message["From"] = sender
        message["To"] = user_email
        message.set_content(body)
        context = ssl.create_default_context()
        with smtplib.SMTP(smtp_host, smtp_port, timeout=15) as server:
            server.starttls(context=context)
            server.login(smtp_user, smtp_password)
            server.send_message(message)
        return True
    except Exception:
        return False


def notify_user(user_id, message):
    add_notification(user_id, message)
    connection = connect_database()
    row = connection.execute("SELECT email FROM users WHERE id=?", (user_id,)).fetchone()
    connection.close()
    if row and row[0]:
        send_email_if_configured(row[0], "SMAC: Account update", message)


def submit_claim(report_id, claimant_id, proof):
    connection = connect_database()
    connection.execute(
        "INSERT INTO claims (report_id, claimant_id, proof, created_at) VALUES (?, ?, ?, ?)",
        (report_id, claimant_id, proof.strip(), datetime.now().strftime("%Y-%m-%d %H:%M"))
    )
    connection.commit()
    connection.close()
    notify_user(claimant_id, "Your ownership claim was submitted and is waiting for Admin verification.")


def get_claims():
    connection = connect_database()
    rows = connection.execute("""
        SELECT claims.id, claims.report_id, claims.claimant_id, users.full_name,
               reports.item_name, claims.proof, claims.status, claims.created_at
        FROM claims JOIN users ON claims.claimant_id=users.id
        JOIN reports ON claims.report_id=reports.id
        ORDER BY claims.id DESC
    """).fetchall()
    connection.close()
    return rows


def review_claim(claim_id, claimant_id, new_status):
    connection = connect_database()
    connection.execute("UPDATE claims SET status=? WHERE id=?", (new_status, claim_id))
    connection.commit()
    connection.close()
    notify_user(claimant_id, "Your SMAC ownership claim status is now: " + new_status + ".")


# ------------------------------------------------------------
# PART 5: REPORT FUNCTIONS
# ------------------------------------------------------------

def save_report(user_id, report_type, item_name, category, colour,
                location, report_date, description, private_clue):
    """Save a lost or found item report."""
    connection = connect_database()
    cursor = connection.cursor()

    cursor.execute(
        """
        INSERT INTO reports
        (user_id, report_type, item_name, category, colour, location,
         report_date, description, private_clue, status, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'Open', ?)
        """,
        (
            user_id, report_type, item_name, category, colour, location,
            report_date, description, private_clue,
            datetime.now().strftime("%Y-%m-%d %H:%M")
        )
    )

    connection.commit()
    connection.close()


def get_reports(report_type=None, user_id=None):
    """Read reports from the database."""
    connection = connect_database()
    cursor = connection.cursor()

    query = """
        SELECT reports.id, reports.user_id, users.full_name,
               reports.report_type, reports.item_name, reports.category,
               reports.colour, reports.location, reports.report_date,
               reports.description, reports.private_clue,
               reports.status, reports.created_at
        FROM reports
        JOIN users ON reports.user_id = users.id
    """
    conditions = []
    values = []

    if report_type:
        conditions.append("reports.report_type = ?")
        values.append(report_type)

    if user_id:
        conditions.append("reports.user_id = ?")
        values.append(user_id)

    if conditions:
        query += " WHERE " + " AND ".join(conditions)

    query += " ORDER BY reports.id DESC"

    cursor.execute(query, values)
    rows = cursor.fetchall()
    connection.close()
    return rows


def update_report_status(report_id, new_status):
    """Admin changes status and automatically notifies the report owner."""
    connection = connect_database()
    cursor = connection.cursor()
    cursor.execute("UPDATE reports SET status = ? WHERE id = ?", (new_status, report_id))
    owner = cursor.execute("SELECT user_id, item_name FROM reports WHERE id=?", (report_id,)).fetchone()
    connection.commit()
    connection.close()
    if owner:
        notify_user(owner[0], "Your report for '" + owner[1] + "' is now: " + new_status + ".")


# ------------------------------------------------------------
# PART 6: SIMPLE AI MATCHING
# TF-IDF changes text into numbers.
# Cosine Similarity compares the two text descriptions.
#
# Private clues are compared separately and are only shown to Admin.
# A high score is a suggestion, NOT proof of ownership.
# ------------------------------------------------------------

def normalize_multilingual_text(text):
    """Map common Urdu and Roman-Urdu words to shared English concepts.
    This lightweight dictionary helps cross-language matching without image AI
    or a large downloaded language model. Add more synonyms as needed.
    """
    synonym_groups = {
        "black": ["black", "کالا", "کالے", "کالی", "سیاہ", "kala", "kaala", "siyah"],
        "wallet": ["wallet", "purse", "بٹوا", "بٹوہ", "والٹ", "batwa", "butwa", "paisa rakhne wala"],
        "bag": ["bag", "backpack", "بیگ", "تھیلا", "bagpack"],
        "mobile": ["mobile", "phone", "موبائل", "فون", "cellphone"],
        "keys": ["key", "keys", "چابی", "چابیاں", "chaabi", "chabi"],
        "earphones": ["earphone", "earphones", "handsfree", "ہیڈفون", "ائیر فون", "hands free"],
        "blue": ["blue", "نیلا", "نیلی", "neela", "nela"],
        "red": ["red", "لال", "surkh"],
        "white": ["white", "سفید", "safaid"],
        "brown": ["brown", "بھورا", "بھوری", "bhoora"],
        "green": ["green", "سبز", "ہرا", "hara", "sabz"],
        "small": ["small", "little", "چھوٹا", "چھوٹی", "chota", "choti"],
        "large": ["large", "big", "بڑا", "بڑی", "bara", "bari"],
    }
    normalized = str(text).lower()
    for canonical, variants in synonym_groups.items():
        for variant in variants:
            normalized = normalized.replace(variant.lower(), " " + canonical + " ")
    normalized = re.sub(r"[^a-z0-9\s]", " ", normalized)
    return re.sub(r"\s+", " ", normalized).strip()


def text_similarity(text_one, text_two):
    """Compare normalized words plus character patterns; return 0..100."""
    if not str(text_one).strip() or not str(text_two).strip():
        return 0
    one = normalize_multilingual_text(text_one)
    two = normalize_multilingual_text(text_two)
    try:
        word_vectors = TfidfVectorizer(ngram_range=(1, 2), analyzer="word").fit_transform([one, two])
        word_score = cosine_similarity(word_vectors[0:1], word_vectors[1:2])[0][0]
    except ValueError:
        word_score = 0
    try:
        char_vectors = TfidfVectorizer(ngram_range=(2, 5), analyzer="char_wb").fit_transform([one, two])
        char_score = cosine_similarity(char_vectors[0:1], char_vectors[1:2])[0][0]
    except ValueError:
        char_score = 0
    return round(float(max(word_score, char_score)) * 100, 1)


def calculate_match(lost_report, found_report):
    """Compare one lost report with one found report."""
    # Public details are used for the normal AI text comparison.
    lost_text = " ".join([
        lost_report[5], lost_report[6], lost_report[7], lost_report[9]
    ])
    found_text = " ".join([
        found_report[5], found_report[6], found_report[7], found_report[9]
    ])

    ai_score = text_similarity(lost_text, found_text)

    # Category, colour and location provide simple extra clues.
    extra_score = 0
    if lost_report[5].lower() == found_report[5].lower():
        extra_score += 10
    if lost_report[6].lower() == found_report[6].lower():
        extra_score += 10
    if lost_report[7].lower() == found_report[7].lower():
        extra_score += 5

    # Private clue comparison is only for the Admin's review.
    # We never show either private clue to students.
    private_score = text_similarity(lost_report[10], found_report[10])

    final_score = (ai_score * 0.65) + (extra_score * 0.20) + (private_score * 0.15)
    return round(min(final_score, 100), 1), round(private_score, 1)


def get_all_matches():
    """Compare every open LOST report with every open FOUND report."""
    lost_reports = [
        report for report in get_reports("LOST")
        if report[11] == "Open"
    ]
    found_reports = [
        report for report in get_reports("FOUND")
        if report[11] == "Open"
    ]

    matches = []

    for lost_item in lost_reports:
        for found_item in found_reports:
            score, private_score = calculate_match(lost_item, found_item)

            # Keep possible matches for the Admin to review.
            if score >= 15:
                matches.append((score, private_score, lost_item, found_item))

    matches.sort(key=lambda item: item[0], reverse=True)
    return matches


# ------------------------------------------------------------
# PART 7: APPLICATION DESIGN
# These styles make the application neat and easy to use.
# ------------------------------------------------------------

st.markdown("""
<style>
    .stApp {
        background: linear-gradient(135deg, #f5f7ff 0%, #eef7f5 100%);
    }
    .main-title {
        color: #173b57;
        font-size: 38px;
        font-weight: 800;
        text-align: center;
        margin-bottom: 0;
    }
    .sub-title {
        color: #557184;
        text-align: center;
        font-size: 16px;
        margin-top: 4px;
    }
    .info-card {
        background: white;
        padding: 18px;
        border-radius: 14px;
        border: 1px solid #e3eaf0;
        margin-bottom: 12px;
    }
    div.stButton > button {
        border-radius: 10px;
        font-weight: 600;
    }
</style>
""", unsafe_allow_html=True)


# ------------------------------------------------------------
# PART 8: LOGIN, FIRST ADMIN SETUP AND REGISTRATION
# ------------------------------------------------------------

def show_account_page():
    """Show first-time Admin setup or normal login/registration."""

    st.markdown("<div class='main-title'>🎒 SMAC</div>", unsafe_allow_html=True)
    st.markdown(
        "<div class='sub-title'>Smart Missing Articles Centre | Campus Recovery Desk</div>",
        unsafe_allow_html=True
    )
    st.write("")

    # On the first run, create the Admin account before student use.
    if not admin_exists():
        st.info("First-time setup: Create your main Admin account.")
        with st.form("first_admin_form"):
            admin_name = st.text_input("Admin full name")
            admin_username = st.text_input("Admin username")
            admin_password = st.text_input("Create admin password", type="password")
            confirm_password = st.text_input("Confirm admin password", type="password")
            submitted = st.form_submit_button("Create Admin Account", use_container_width=True)

            if submitted:
                if not admin_name.strip() or not admin_username.strip():
                    st.error("Please enter the Admin name and username.")
                elif len(admin_password) < 6:
                    st.error("Password must contain at least 6 characters.")
                elif admin_password != confirm_password:
                    st.error("Both passwords do not match.")
                else:
                    success, message = create_account(
                        admin_username, admin_name, admin_password, "Admin"
                    )
                    if success:
                        st.success("Admin account created. You can now log in.")
                        st.rerun()
                    else:
                        st.error(message)
        return

    login_tab, register_tab = st.tabs(["🔐 Login", "📝 Student Registration"])

    with login_tab:
        st.subheader("Welcome back")
        with st.form("login_form"):
            username = st.text_input("Username")
            password = st.text_input("Password", type="password")
            login_button = st.form_submit_button("Login", use_container_width=True)

            if login_button:
                user = login_user(username, password)
                if user:
                    st.session_state["user"] = user
                    st.success("Login successful.")
                    st.rerun()
                else:
                    st.error("Incorrect username or password.")

    with register_tab:
        st.subheader("Create a student account")
        with st.form("student_register_form"):
            full_name = st.text_input("Full name")
            student_email = st.text_input("Email address (optional, for notifications)")
            new_username = st.text_input("Choose a username")
            new_password = st.text_input("Create your password", type="password")
            confirm_new_password = st.text_input("Confirm your password", type="password")
            register_button = st.form_submit_button(
                "Create Student Account", use_container_width=True
            )

            if register_button:
                if not full_name.strip() or not new_username.strip():
                    st.error("Please fill in your name and username.")
                elif len(new_password) < 6:
                    st.error("Password must contain at least 6 characters.")
                elif new_password != confirm_new_password:
                    st.error("Passwords do not match.")
                else:
                    success, message = create_account(
                        new_username, full_name, new_password, "Student", student_email
                    )
                    if success:
                        st.success("Registration complete. You can now log in.")
                    else:
                        st.error(message)


# ------------------------------------------------------------
# PART 9: STUDENT PAGES
# ------------------------------------------------------------

def show_report_form(user, report_type):
    """Display the form to report a lost or found item."""
    if report_type == "LOST":
        st.subheader("📢 Report a Lost Item")
        st.write("Tell us about the item you lost.")
    else:
        st.subheader("📦 Report a Found Item")
        st.write("Tell us about the item you found.")

    with st.form("report_" + report_type):
        item_name = st.text_input("Item name (example: Backpack)")
        category_choice = st.selectbox("Item category", ITEM_CATEGORIES)
        custom_category = ""
        if category_choice == "Other":
            custom_category = st.text_input("Write your item category")

        colour_choice = st.selectbox("Item colour", COLOURS)
        custom_colour = ""
        if colour_choice == "Other / Not sure":
            custom_colour = st.text_input("Write the colour, if known")

        location_choice = st.selectbox("University location", LOCATIONS)
        custom_location = ""
        if location_choice == "Other":
            custom_location = st.text_input("Write the location")

        report_date = st.date_input("Date of lost/found item")
        description = st.text_area(
            "Public description",
            placeholder="Example: Medium black backpack with two front pockets."
        )

        st.warning(
            "Private identification clue: Write a detail that only the real owner "
            "is likely to know. This detail is hidden from other students and shown "
            "only to Admin for verification."
        )
        private_clue = st.text_area(
            "Private clue (Admin only)",
            placeholder="Example: Inside pocket has a small pink keychain."
        )

        submit = st.form_submit_button("Submit Report", use_container_width=True)

        if submit:
            category = custom_category.strip() if custom_category.strip() else category_choice
            colour = custom_colour.strip() if custom_colour.strip() else colour_choice
            location = custom_location.strip() if custom_location.strip() else location_choice

            if not item_name.strip() or not description.strip() or not private_clue.strip():
                st.error("Please enter the item name, description and private clue.")
            else:
                save_report(
                    user["id"], report_type, item_name.strip(), category,
                    colour, location, str(report_date), description.strip(),
                    private_clue.strip()
                )
                st.success("Your report has been saved. Thank you!")
                st.rerun()


def show_public_reports():
    """Students can see public details, but never private clues."""
    st.subheader("🔎 Browse Lost & Found Reports")

    choice = st.selectbox("Show reports", ["All", "Lost Items", "Found Items"])
    report_type = None
    if choice == "Lost Items":
        report_type = "LOST"
    elif choice == "Found Items":
        report_type = "FOUND"

    reports = get_reports(report_type)

    if not reports:
        st.info("No reports are available yet.")
        return

    for report in reports:
        # Notice: report[10] is the private clue.
        # We intentionally do not display it on this student page.
        with st.container(border=True):
            st.write("**" + report[4] + "**")
            st.caption(report[3] + " report | " + report[5] +
                       " | " + report[6] + " | " + report[7])
            st.write(report[9])
            st.caption("Reported by: " + report[2] + " | Status: " + report[11])


def show_my_reports(user):
    """A student can see their own reports and their current status."""
    st.subheader("📋 My Reports")
    reports = get_reports(user_id=user["id"])

    if not reports:
        st.info("You have not submitted any reports yet.")
        return

    for report in reports:
        with st.container(border=True):
            st.write("**" + report[4] + "** — " + report[3])
            st.write("Category: " + report[5] + " | Colour: " + report[6])
            st.write("Location: " + report[7])
            st.write("Status: **" + report[11] + "**")


def show_student_dashboard(user):
    """Main dashboard for a student account."""
    st.title("🎓 Student Dashboard")
    st.write("Welcome, **" + user["full_name"] + "**!")
    st.caption("Unread notifications: " + str(sum(1 for n in get_notifications(user["id"]) if n[3] == 0)))

    page = st.sidebar.radio(
        "Student Menu",
        [
            "Home",
            "Report Lost Item",
            "Report Found Item",
            "Browse Reports",
            "My Reports",
            "Notifications",
            "Claim Found Item"
        ]
    )

    if page == "Home":
        st.subheader("Welcome to the Campus Recovery Desk")
        st.write(
            "Use SMAC to report a lost item, report an item you found, "
            "or browse public reports."
        )
        col1, col2 = st.columns(2)
        col1.metric("Your Lost Reports", len(get_reports("LOST", user["id"])))
        col2.metric("Your Found Reports", len(get_reports("FOUND", user["id"])))
        st.info(
            "For your safety, private identifying clues are never shown to other students."
        )

    elif page == "Report Lost Item":
        show_report_form(user, "LOST")

    elif page == "Report Found Item":
        show_report_form(user, "FOUND")

    elif page == "Browse Reports":
        show_public_reports()

    elif page == "My Reports":
        show_my_reports(user)

    elif page == "Notifications":
        st.subheader("🔔 Your Notifications")
        notices = get_notifications(user["id"])
        if not notices:
            st.info("No notifications yet.")
        for notice in notices:
            with st.container(border=True):
                st.write(notice[1])
                st.caption(notice[2])

    elif page == "Claim Found Item":
        st.subheader("🔐 Claim a Found Item")
        found_items = [r for r in get_reports("FOUND") if r[11] != "Closed" and r[1] != user["id"]]
        if not found_items:
            st.info("There are no found-item reports available to claim.")
        else:
            options = {f"#{r[0]} — {r[4]} | {r[5]} | {r[6]} | {r[7]}": r for r in found_items}
            chosen = st.selectbox("Choose the item you believe is yours", list(options.keys()))
            proof = st.text_area("Private ownership evidence (Admin only)", placeholder="Describe a unique detail, mark, contents, or other proof only the real owner should know.")
            if st.button("Submit Ownership Claim"):
                if len(proof.strip()) < 12:
                    st.error("Please provide enough private detail for Admin verification.")
                else:
                    submit_claim(options[chosen][0], user["id"], proof)
                    st.success("Claim submitted. Admin will verify it before any handover.")


# ------------------------------------------------------------
# PART 10: ADMIN DASHBOARD
# Admin can see private clues and review AI suggestions.
# ------------------------------------------------------------

def show_admin_dashboard(user):
    """Admin reviews reports and possible AI matches."""
    st.title("🛡️ Admin Dashboard")
    st.write("Welcome, **" + user["full_name"] + "**!")

    menu = st.sidebar.radio(
        "Admin Menu",
        ["Overview", "All Reports", "AI Possible Matches", "Ownership Claims"]
    )

    if menu == "Overview":
        all_reports = get_reports()
        lost_count = len([r for r in all_reports if r[3] == "LOST"])
        found_count = len([r for r in all_reports if r[3] == "FOUND"])

        first, second, third = st.columns(3)
        first.metric("Total Reports", len(all_reports))
        second.metric("Lost Reports", lost_count)
        third.metric("Found Reports", found_count)

        st.info(
            "Review AI suggestions carefully. AI scores are only a helpful guide. "
            "Always verify the private clue before approving a handover."
        )

    elif menu == "All Reports":
        st.subheader("All Student Reports")
        reports = get_reports()

        if not reports:
            st.info("No reports have been submitted.")
        else:
            for report in reports:
                with st.container(border=True):
                    st.write("**" + report[4] + "** — " + report[3])
                    st.write(
                        "Student: " + report[2] +
                        " | Category: " + report[5] +
                        " | Colour: " + report[6]
                    )
                    st.write("Location: " + report[7])
                    st.write("Public description: " + report[9])

                    # This private clue is displayed only inside Admin pages.
                    st.warning("ADMIN ONLY — Private clue: " + report[10])

                    new_status = st.selectbox(
                        "Report status",
                        ["Open", "Under Review", "Ready for Collection", "Closed"],
                        index=["Open", "Under Review", "Ready for Collection", "Closed"].index(
                            report[11]
                        ),
                        key="status_" + str(report[0])
                    )
                    if st.button("Save Status", key="save_" + str(report[0])):
                        update_report_status(report[0], new_status)
                        st.success("Status updated.")
                        st.rerun()

    elif menu == "Ownership Claims":
        st.subheader("🔐 Ownership Claims — Admin Verification")
        claims = get_claims()
        if not claims:
            st.info("No ownership claims have been submitted.")
        for claim in claims:
            with st.container(border=True):
                st.write("**" + claim[4] + "** — Claim #" + str(claim[0]))
                st.write("Claimant: " + claim[3] + " | Report ID: " + str(claim[1]))
                st.warning("PRIVATE CLAIM EVIDENCE (Admin only): " + claim[5])
                st.write("Current status: " + claim[6])
                c1, c2 = st.columns(2)
                if c1.button("Approve claim", key="approve_claim_" + str(claim[0])):
                    review_claim(claim[0], claim[2], "Approved")
                    st.success("Claim approved. Arrange handover only after checking student identity in person.")
                    st.rerun()
                if c2.button("Reject claim", key="reject_claim_" + str(claim[0])):
                    review_claim(claim[0], claim[2], "Rejected")
                    st.rerun()

    elif menu == "AI Possible Matches":
        st.subheader("🤖 AI Possible Matches")
        st.write(
            "The system compares category, colour, location, description "
            "and private clues. Private clues are visible only to Admin."
        )

        matches = get_all_matches()

        if not matches:
            st.info("No possible matches found yet. Add both lost and found reports first.")
        else:
            for score, private_score, lost_item, found_item in matches:
                with st.container(border=True):
                    st.markdown("### Match score: " + str(score) + "%")
                    left, right = st.columns(2)

                    with left:
                        st.write("**LOST REPORT**")
                        st.write("Item: " + lost_item[4])
                        st.write("Student: " + lost_item[2])
                        st.write("Category: " + lost_item[5])
                        st.write("Colour: " + lost_item[6])
                        st.write("Location: " + lost_item[7])
                        st.write("Description: " + lost_item[9])
                        st.warning("Private clue: " + lost_item[10])

                    with right:
                        st.write("**FOUND REPORT**")
                        st.write("Item: " + found_item[4])
                        st.write("Student: " + found_item[2])
                        st.write("Category: " + found_item[5])
                        st.write("Colour: " + found_item[6])
                        st.write("Location: " + found_item[7])
                        st.write("Description: " + found_item[9])
                        st.warning("Private clue: " + found_item[10])

                    st.caption(
                        "Private clue similarity: " + str(private_score) +
                        "%. This is an AI suggestion, not proof of ownership."
                    )

                    if score >= 65:
                        st.success("Strong possible match — Admin verification recommended.")
                    elif score >= 35:
                        st.info("Partial possible match — Please review carefully.")
                    else:
                        st.warning("Weak possible match — Check manually.")

                    if st.button(
                        "Mark both reports as Ready for Collection",
                        key="match_" + str(lost_item[0]) + "_" + str(found_item[0])
                    ):
                        update_report_status(lost_item[0], "Ready for Collection")
                        update_report_status(found_item[0], "Ready for Collection")
                        st.success("Both reports have been marked for collection.")
                        st.rerun()


# ------------------------------------------------------------
# PART 11: MAIN PROGRAM
# This is where the application starts.
# ------------------------------------------------------------

create_tables()

# If nobody is logged in, show the account page.
if "user" not in st.session_state:
    show_account_page()

else:
    current_user = st.session_state["user"]

    # Show different pages according to the account role.
    st.sidebar.success(
        current_user["full_name"] + " (" + current_user["role"] + ")"
    )

    if st.sidebar.button("Logout"):
        del st.session_state["user"]
        st.rerun()

    if current_user["role"] == "Admin":
        show_admin_dashboard(current_user)
    else:
        show_student_dashboard(current_user)
