"""Creates the SQLite hospital database and fills it with fake data."""
import sqlite3
from pathlib import Path

from security.authentication import hash_password

BASE_DIR = Path(__file__).resolve().parent
DB_NAME = BASE_DIR / "hospital.db"


# Connect to the database
def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


# Create the tables
def create_tables():
    conn = get_connection()
    # Delete old tables so that every run starts with clean data
    conn.execute("DROP TABLE IF EXISTS patients")
    conn.execute("DROP TABLE IF EXISTS users")

    # The plaintext "password" column exists only for the vulnerable mode.
    # A real system must store "password_hash" and nothing else.
    conn.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            role TEXT NOT NULL,
            password TEXT NOT NULL,
            password_hash TEXT NOT NULL
        )
    """)

    conn.execute("""
        CREATE TABLE patients (
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            diagnosis TEXT NOT NULL,
            record_file TEXT UNIQUE NOT NULL,
            doctor_id INTEGER,
            FOREIGN KEY (doctor_id) REFERENCES users(id)
        )
    """)

    conn.commit()
    conn.close()


# Insert fake users and patients
def seed_data():
    conn = get_connection()
    users = [
        ("admin", "admin", "admin123"),
        ("doc", "doctor", "doctor123"),
        ("doc2", "doctor", "doctor456"),
        ("nur", "nurse", "nur123"),
        ("o'brien", "nurse", "obrien123"),  # a real-world name with a quote
    ]
    conn.executemany(
        "INSERT INTO users (username, role, password, password_hash) VALUES (?, ?, ?, ?)",
        [(name, role, pw, hash_password(pw)) for name, role, pw in users],
    )

    patients = [
        ("Patient A", "dizzy", "patient_1.txt", 2),
        ("Patient B", "stomachache", "patient_2.txt", 3),
        ("Patient C", "headache", "patient_3.txt", 2),
    ]
    conn.executemany(
        "INSERT INTO patients (name, diagnosis, record_file, doctor_id) VALUES (?, ?, ?, ?)",
        patients,
    )

    conn.commit()
    conn.close()


def reset_database():
    create_tables()
    seed_data()


if __name__ == "__main__":
    reset_database()
    conn = get_connection()
    print(conn.execute("SELECT id, username, role FROM users").fetchall())
    print(conn.execute("SELECT * FROM patients").fetchall())
    conn.close()
