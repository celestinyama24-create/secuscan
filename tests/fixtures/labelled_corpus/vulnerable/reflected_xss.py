from flask import request
from markupsafe import Markup


def render_name():
    return Markup(request.args.get("name"))
