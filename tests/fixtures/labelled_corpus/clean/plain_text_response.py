from flask import request, Response


def echo_name():
    return Response(request.args.get("name", ""), mimetype="text/plain")
