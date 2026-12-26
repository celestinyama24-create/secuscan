from urllib.request import urlopen
from flask import request


def fetch_preview():
    return urlopen(request.args.get("url"))
