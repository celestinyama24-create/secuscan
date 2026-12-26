"""Flask-style example protected by a simple object-level denial guard."""
from flask import abort, jsonify
from flask_login import current_user


def update_document(document_id):
    document = Document.query.get(document_id)
    if not can_access(current_user, document):
        abort(403)
    document.title = "updated"
    document.save()
    return jsonify({"updated": True})
