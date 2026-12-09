import re

from app.main import CONTENT_SECURITY_POLICY, STATIC_DIR


def test_index_is_served_with_security_headers(client):
    r = client.get("/")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/html")
    assert r.headers["content-security-policy"] == CONTENT_SECURITY_POLICY
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert "MQTT Lab Dashboard" in r.text


def test_static_assets_are_served(client):
    assets = [
        ("app.js", "javascript"),
        ("admin.js", "javascript"),
        ("ui.js", "javascript"),
        ("logic.js", "javascript"),
        ("icons.js", "javascript"),
        ("style.css", "css"),
    ]
    for name, mime in assets:
        r = client.get(f"/static/{name}")
        assert r.status_code == 200, name
        assert mime in r.headers["content-type"], name
        assert "content-security-policy" in r.headers, name


def test_static_does_not_expose_other_files(client):
    assert client.get("/static/../main.py").status_code == 404
    assert client.get("/static/%2e%2e/main.py").status_code == 404
    assert client.get("/static/nope.js").status_code == 404


def test_api_responses_do_not_get_the_ui_policy(client):
    assert "content-security-policy" not in client.get("/health").headers


def test_csp_forbids_inline_and_remote_code():
    csp = CONTENT_SECURITY_POLICY
    assert "script-src 'self'" in csp and "'unsafe-inline'" not in csp and "'unsafe-eval'" not in csp
    assert "default-src 'none'" in csp and "frame-ancestors 'none'" in csp


def test_index_html_is_csp_clean():
    """The policy blocks inline scripts, inline styles and inline event handlers, so the page must not use them."""
    html = (STATIC_DIR / "index.html").read_text()
    assert not re.search(r"<script(?![^>]*\bsrc=)", html), "inline <script>"
    assert not re.search(r"\sstyle\s*=", html), "inline style attribute"
    assert not re.search(r"\son[a-z]+\s*=", html), "inline event handler"
    assert "<style" not in html


def test_scripts_never_assign_untrusted_data_with_innerhtml():
    """innerHTML may be assigned only the constant SVG icons; everything else must use text nodes."""
    assignments = []
    for path in STATIC_DIR.glob("*.js"):
        source = path.read_text()
        assert "outerHTML" not in source, path.name
        assert "insertAdjacentHTML" not in source, path.name
        assert "document.write" not in source, path.name
        for n, line in enumerate(source.splitlines(), 1):
            if re.search(r"\.innerHTML\s*=", line):
                assignments.append(f"{path.name}:{n}: {line.strip()}")
    assert assignments, "expected the icon assignments to be found"
    assert all("deviceIcon(" in a for a in assignments), assignments