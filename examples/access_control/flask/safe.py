"""Intentionally safe Flask-style examples for the SecuScan benchmark."""
from flask import jsonify, request
from flask_login import current_user, login_required


@login_required
def read_my_profile():
    profile_id = request.args.get("profile_id", type=int)
    profile = Profile.query.filter_by(
        id=profile_id, owner_id=current_user.id
    ).first_or_404()
    return jsonify({"id": profile.id, "email": profile.email})


@login_required
def read_public_catalogue_item(item_id):
    # Public catalogue data is intentionally readable by every visitor.
    item = CatalogueItem.query.filter_by(id=item_id, is_public=True).first_or_404()
    return jsonify({"id": item.id, "label": item.label})


@login_required
def update_document(document_id):
    document = Document.query.filter_by(
        id=document_id, owner_id=current_user.id
    ).first_or_404()
    document.title = request.form["title"]
    document.save()
    return jsonify({"updated": True})
