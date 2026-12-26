from urllib.request import urlopen


def fetch_status():
    return urlopen("https://status.example.com/health")
