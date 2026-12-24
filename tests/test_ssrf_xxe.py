from pathlib import Path

from secuscan.scanner import scan_directory


def _rules(tmp_path: Path, source: str) -> set[str]:
    (tmp_path / "app.py").write_text(source, encoding="utf-8")
    result = scan_directory(tmp_path)
    return {finding.rule for finding in result.findings}


def test_detects_ssrf_from_flask_request_parameter(tmp_path):
    source = (
        "from flask import request\n"
        "import requests\n"
        "def fetch():\n"
        "    requests.get(request.args.get('url'))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_detects_ssrf_through_intermediate_url_variable(tmp_path):
    source = (
        "from django.http import HttpRequest\n"
        "import requests\n"
        "def fetch(request):\n"
        "    target = request.POST.get('target')\n"
        "    requests.request('GET', target)\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_detects_ssrf_url_keyword_argument(tmp_path):
    source = (
        "from flask import request\n"
        "import httpx\n"
        "httpx.get(url=request.json.get('url'))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_does_not_flag_constant_http_url(tmp_path):
    source = "import requests\nrequests.get('https://api.example.com/status')\n"
    assert "SSRF-001" not in _rules(tmp_path, source)


def test_does_not_flag_unrelated_get_method(tmp_path):
    source = "response.get('url')\n"
    assert "SSRF-001" not in _rules(tmp_path, source)


def test_detects_sax_external_general_entities(tmp_path):
    source = (
        "from xml.sax.handler import feature_external_ges\n"
        "parser.setFeature(feature_external_ges, True)\n"
    )
    assert "XXE-001" in _rules(tmp_path, source)


def test_detects_sax_external_parameter_entities_alias(tmp_path):
    source = (
        "from xml.sax.handler import feature_external_pes as external_parameter_entities\n"
        "parser.setFeature(external_parameter_entities, True)\n"
    )
    assert "XXE-001" in _rules(tmp_path, source)


def test_detects_sax_external_entities_feature_url(tmp_path):
    source = (
        "parser.setFeature('http://xml.org/sax/features/external-general-entities', True)\n"
    )
    assert "XXE-001" in _rules(tmp_path, source)


def test_does_not_flag_disabled_external_entities(tmp_path):
    source = (
        "from xml.sax.handler import feature_external_ges\n"
        "parser.setFeature(feature_external_ges, False)\n"
    )
    assert "XXE-001" not in _rules(tmp_path, source)


def test_does_not_flag_unrelated_sax_feature(tmp_path):
    source = "parser.setFeature('namespaces', True)\n"
    assert "XXE-001" not in _rules(tmp_path, source)


def test_detects_ssrf_through_class_level_http_client_attribute(tmp_path):
    source = (
        "import requests\n"
        "from flask import request\n"
        "class Gateway:\n"
        "    session = requests.Session()\n"
        "    def fetch(self):\n"
        "        return self.session.get(request.args.get('url'))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_does_not_flag_class_attribute_reassigned_to_non_client(tmp_path):
    source = (
        "import requests\n"
        "class Gateway:\n"
        "    session = requests.Session()\n"
        "    session = object()\n"
        "    def fetch(self, url):\n"
        "        return self.session.get(url)\n"
    )
    assert "SSRF-001" not in _rules(tmp_path, source)



def test_detects_ssrf_through_class_level_client_in_classmethod(tmp_path):
    source = (
        "import requests\n"
        "from flask import request\n"
        "class Gateway:\n"
        "    session = requests.Session()\n"
        "    @classmethod\n"
        "    def fetch(cls):\n"
        "        return cls.session.get(request.args.get('url'))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_does_not_leak_class_http_client_to_another_class(tmp_path):
    source = (
        "import requests\n"
        "class TrustedGateway:\n"
        "    session = requests.Session()\n"
        "class UnrelatedGateway:\n"
        "    def fetch(self, url):\n"
        "        return self.session.get(url)\n"
    )
    assert "SSRF-001" not in _rules(tmp_path, source)



def test_detects_ssrf_through_class_qualified_http_client(tmp_path):
    source = (
        "import requests\n"
        "from flask import request\n"
        "class Gateway:\n"
        "    session = requests.Session()\n"
        "    @staticmethod\n"
        "    def fetch():\n"
        "        return Gateway.session.get(request.args.get('url'))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)



def test_detects_ssrf_through_inherited_class_http_client(tmp_path):
    source = (
        "import requests\n"
        "from flask import request\n"
        "class BaseGateway:\n"
        "    session = requests.Session()\n"
        "class ChildGateway(BaseGateway):\n"
        "    @staticmethod\n"
        "    def fetch():\n"
        "        return ChildGateway.session.get(request.args.get('url'))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_child_class_can_override_inherited_http_client(tmp_path):
    source = (
        "import requests\n"
        "from flask import request\n"
        "class BaseGateway:\n"
        "    session = requests.Session()\n"
        "class ChildGateway(BaseGateway):\n"
        "    session = object()\n"
        "    @staticmethod\n"
        "    def fetch():\n"
        "        return ChildGateway.session.get(request.args.get('url'))\n"
    )
    assert "SSRF-001" not in _rules(tmp_path, source)



def test_detects_ssrf_through_second_parent_http_client(tmp_path):
    source = (
        "import requests\n"
        "from flask import request\n"
        "class FirstGateway:\n"
        "    pass\n"
        "class HttpGateway:\n"
        "    session = requests.Session()\n"
        "class CombinedGateway(FirstGateway, HttpGateway):\n"
        "    @staticmethod\n"
        "    def fetch():\n"
        "        return CombinedGateway.session.get(request.args.get('url'))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_first_parent_wins_http_client_attribute_conflict(tmp_path):
    source = (
        "import requests\n"
        "from flask import request\n"
        "class FirstGateway:\n"
        "    session = object()\n"
        "class SecondGateway:\n"
        "    session = requests.Session()\n"
        "class CombinedGateway(FirstGateway, SecondGateway):\n"
        "    @staticmethod\n"
        "    def fetch():\n"
        "        return CombinedGateway.session.get(request.args.get('url'))\n"
    )
    assert "SSRF-001" not in _rules(tmp_path, source)


def test_detects_ssrf_through_aliased_class_base(tmp_path):
    source = (
        "import requests\n"
        "from flask import request\n"
        "class HttpGateway:\n"
        "    session = requests.Session()\n"
        "GatewayAlias = HttpGateway\n"
        "class CombinedGateway(GatewayAlias):\n"
        "    @staticmethod\n"
        "    def fetch():\n"
        "        return CombinedGateway.session.get(request.args.get('url'))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_non_client_override_through_aliased_first_parent_wins(tmp_path):
    source = (
        "import requests\n"
        "from flask import request\n"
        "class FirstGateway:\n"
        "    session = object()\n"
        "FirstAlias = FirstGateway\n"
        "class SecondGateway:\n"
        "    session = requests.Session()\n"
        "class CombinedGateway(FirstAlias, SecondGateway):\n"
        "    @staticmethod\n"
        "    def fetch():\n"
        "        return CombinedGateway.session.get(request.args.get('url'))\n"
    )
    assert "SSRF-001" not in _rules(tmp_path, source)

def test_diamond_inheritance_uses_python_mro_for_http_client_attributes(tmp_path):
    source = (
        "import requests\n"
        "from flask import request\n"
        "class RootGateway:\n"
        "    session = requests.Session()\n"
        "class LeftGateway(RootGateway):\n"
        "    session = object()\n"
        "class RightGateway(RootGateway):\n"
        "    pass\n"
        "class DiamondGateway(LeftGateway, RightGateway):\n"
        "    @staticmethod\n"
        "    def fetch():\n"
        "        return DiamondGateway.session.get(request.args.get('url'))\n"
    )
    assert "SSRF-001" not in _rules(tmp_path, source)


def test_diamond_inheritance_finds_http_client_from_shared_ancestor(tmp_path):
    source = (
        "import requests\n"
        "from flask import request\n"
        "class RootGateway:\n"
        "    session = requests.Session()\n"
        "class LeftGateway(RootGateway):\n"
        "    pass\n"
        "class RightGateway(RootGateway):\n"
        "    pass\n"
        "class DiamondGateway(LeftGateway, RightGateway):\n"
        "    @staticmethod\n"
        "    def fetch():\n"
        "        return DiamondGateway.session.get(request.args.get('url'))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)




def test_inherited_constructor_from_secondary_base_follows_c3_mro(tmp_path):
    source = (
        "from flask import request\n"
        "import requests\n"
        "class FirstBase:\n"
        "    pass\n"
        "class ConstructorBase:\n"
        "    def __init__(self, url):\n"
        "        self.url = url\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "class CombinedClient(FirstBase, ConstructorBase):\n"
        "    pass\n"
        "CombinedClient(request.args.get('url')).fetch()\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_super_constructor_from_secondary_mro_base_preserves_taint(tmp_path):
    source = (
        "from flask import request\n"
        "import requests\n"
        "class FirstBase:\n"
        "    pass\n"
        "class ConstructorBase:\n"
        "    def __init__(self, url):\n"
        "        self.url = url\n"
        "    def fetch(self):\n"
        "        requests.get(self.url)\n"
        "class CombinedClient(FirstBase, ConstructorBase):\n"
        "    def __init__(self, endpoint):\n"
        "        super().__init__(endpoint)\n"
        "CombinedClient(request.args.get('url')).fetch()\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_inherited_method_resolution_follows_c3_mro_not_depth_first_search():
    import ast

    from secuscan.scanner import ScanResult, _Visitor

    source = """
class RootGateway:
    def fetch(self):
        pass

class LeftGateway(RootGateway):
    pass

class RightGateway(RootGateway):
    def fetch(self):
        return 'right'

class CombinedGateway(LeftGateway, RightGateway):
    pass
"""
    visitor = _Visitor("app.py", ScanResult())
    visitor.visit(ast.parse(source))

    method, owner = visitor._resolve_class_method_owner("CombinedGateway", "fetch")
    assert method is not None
    assert owner == "RightGateway"





def test_detects_ssrf_through_urllib_urlretrieve(tmp_path):
    source = (
        "from urllib.request import urlretrieve\n"
        "from flask import request\n"
        "urlretrieve(request.args.get('url'), '/tmp/download')\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_detects_ssrf_through_aliased_urllib_urlretrieve(tmp_path):
    source = (
        "from urllib.request import urlretrieve as download\n"
        "from flask import request\n"
        "download(request.args.get('url'), '/tmp/download')\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_does_not_flag_static_urllib_urlretrieve(tmp_path):
    source = (
        "from urllib.request import urlretrieve\n"
        "urlretrieve('https://example.com/file.zip', '/tmp/file.zip')\n"
    )
    assert "SSRF-001" not in _rules(tmp_path, source)


def test_detects_ssrf_through_http_client_httpconnection_host(tmp_path):
    source = (
        "import http.client\n"
        "from flask import request\n"
        "connection = http.client.HTTPConnection(request.args.get('host'))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_detects_ssrf_through_aliased_httpsconnection_host_keyword(tmp_path):
    source = (
        "from http.client import HTTPSConnection as SecureConnection\n"
        "from flask import request\n"
        "connection = SecureConnection(host=request.args.get('host'))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_does_not_flag_static_http_client_connection_host(tmp_path):
    source = (
        "from http.client import HTTPSConnection\n"
        "connection = HTTPSConnection('api.example.com')\n"
    )
    assert "SSRF-001" not in _rules(tmp_path, source)


def test_detects_ssrf_through_socket_create_connection(tmp_path):
    source = (
        "import socket\n"
        "from flask import request\n"
        "socket.create_connection((request.args.get('host'), 443))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_detects_ssrf_through_aliased_socket_create_connection(tmp_path):
    source = (
        "from socket import create_connection as connect\n"
        "from flask import request\n"
        "connect((request.args.get('host'), 443))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_does_not_flag_static_socket_create_connection(tmp_path):
    source = (
        "import socket\n"
        "socket.create_connection(('api.example.com', 443))\n"
    )
    assert "SSRF-001" not in _rules(tmp_path, source)


def test_detects_ssrf_through_requests_api_namespace(tmp_path):
    source = (
        "import requests\n"
        "from flask import request\n"
        "requests.api.get(request.args.get('url'))\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_does_not_flag_static_requests_api_url(tmp_path):
    source = "import requests\nrequests.api.get('https://example.com/status')\n"
    assert "SSRF-001" not in _rules(tmp_path, source)


def test_detects_lxml_external_entity_resolution(tmp_path):
    source = (
        "from lxml import etree\n"
        "parser = etree.XMLParser(resolve_entities=True, load_dtd=True)\n"
    )
    assert "XXE-001" in _rules(tmp_path, source)


def test_does_not_flag_lxml_parser_with_external_features_disabled(tmp_path):
    source = (
        "from lxml import etree\n"
        "parser = etree.XMLParser(resolve_entities=False, load_dtd=False, no_network=True)\n"
    )
    assert "XXE-001" not in _rules(tmp_path, source)


def test_detects_ssrf_through_urllib3_poolmanager_urlopen(tmp_path):
    source = (
        "import urllib3\\n"
        "from flask import request\\n"
        "pool = urllib3.PoolManager()\\n"
        "pool.urlopen('GET', request.args.get('url'))\\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_detects_ssrf_through_chained_urllib3_urlopen(tmp_path):
    source = (
        "import urllib3\\n"
        "from flask import request\\n"
        "urllib3.PoolManager().urlopen('GET', request.args.get('url'))\\n"
    )
    assert "SSRF-001" in _rules(tmp_path, source)


def test_does_not_flag_static_urllib3_poolmanager_urlopen(tmp_path):
    source = (
        "import urllib3\\n"
        "pool = urllib3.PoolManager()\\n"
        "pool.urlopen('GET', 'https://example.com/status')\\n"
    )
    assert "SSRF-001" not in _rules(tmp_path, source)
