"""Small Flask example demonstrating safe, ordinary application patterns."""

import sqlite3

from flask import Flask, render_template, request

app = Flask(__name__)
app.config["DEBUG"] = False


def find_account(database_path: str, account_id: int):
    """Use a bound SQL parameter rather than building SQL from input."""
    with sqlite3.connect(database_path) as connection:
        return connection.execute(
            "SELECT id, display_name FROM accounts WHERE id = ?",
            (account_id,),
        ).fetchone()


@app.get("/")
def home():
    # Flask/Jinja autoescapes values rendered into an HTML template.
    display_name = request.args.get("name", "visitor")
    return render_template("hello.html", display_name=display_name)
