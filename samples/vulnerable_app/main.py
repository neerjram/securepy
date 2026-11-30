"""Sample Vulnerable Application for SecurePy Demonstration."""

import sqlite3


def search_user(username: str):
    """Vulnerability 1: SQL Injection via concatenated query (CWE-89)."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    query = "SELECT * FROM users WHERE username = '" + username + "'"
    cursor.execute(query)
    return cursor.fetchall()


def evaluate_calc(expression: str):
    """Vulnerability 2: Dynamic Code Execution via eval (CWE-95)."""
    return eval(expression)
