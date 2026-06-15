import sqlite3


def init_db():

    conn = sqlite3.connect("history.db")

    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT,
            score INTEGER,
            risk TEXT,
            scan_date TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)

    conn.commit()
    conn.close()

def save_scan(url, score, risk):

    conn = sqlite3.connect("history.db")

    cursor = conn.cursor()

    cursor.execute(
        """
        INSERT INTO scans (
            url,
            score,
            risk
        )
        VALUES (?, ?, ?)
        """,
        (
            url,
            score,
            risk
        )
    )

    conn.commit()
    conn.close()

def get_history():

    conn = sqlite3.connect("history.db")

    cursor = conn.cursor()

    cursor.execute("""
        SELECT
            url,
            score,
            risk,
            scan_date
        FROM scans
        ORDER BY id DESC
        LIMIT 20
    """)

    results = cursor.fetchall()

    conn.close()

    return results