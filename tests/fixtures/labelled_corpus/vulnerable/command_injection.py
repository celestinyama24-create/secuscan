import subprocess
from flask import request


def run_report():
    value = request.args.get("value")
    return subprocess.run(f"echo {value}", shell=True)
