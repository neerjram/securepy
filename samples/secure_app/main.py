"""Sample Secure Application for SecurePy Demonstration."""

import ast
import sqlite3


def search_user(username: str):
    """Secure: Parameterized SQL query prevents injection."""
    conn = sqlite3.connect("app.db")
    cursor = conn.cursor()
    # Placeholder ensures database engine handles input strictly as data
    cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
    return cursor.fetchall()


def evaluate_calc(expression: str):
    """Secure: ast.literal_eval only evaluates safe literal Python types."""
    return ast.literal_eval(expression)
