"""Intentionally vulnerable Flask-style examples for the SecuScan benchmark.

Do not deploy this fixture. It demonstrates missing object-level authorization.
"""
from flask import jsonify, request


def read_profile():
    # User-controlled identifier selects an arbitrary account.
    profile_id = request.args.get("profile_id", type=int)
    profile = Profile.query.get(profile_id)
    return jsonify({"id": profile.id, "email": profile.email})


def update_profile(profile_id):
    # The selected record is modified without checking its owner.
    profile = Profile.query.get(profile_id)
    profile.display_name = request.form["display_name"]
    profile.save()
    return jsonify({"updated": True})
