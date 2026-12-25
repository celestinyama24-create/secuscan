"""Representative safe Flask patterns used by a small production-style app."""

from flask import Flask, redirect, render_template, request, url_for

app = Flask(__name__)


@app.get("/users")
def users():
    page = request.args.get("page", "1")
    # User-controlled values are passed as bound parameters by the data layer.
    rows = fetch_users(page=page)
    return render_template("users.html", users=rows)


@app.get("/profile")
def profile():
    user_id = request.args.get("id", type=int)
    return redirect(url_for("user_detail", user_id=user_id))


def fetch_users(page: str):
    # A repository layer would bind this value through the database driver.
    return []
