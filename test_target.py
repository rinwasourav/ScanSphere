import re
import secrets
import time

from flask import Flask, make_response, redirect, request
from flask import session as flask_session

app = Flask(__name__)
app.secret_key = "test-only-not-secure"


@app.route("/")
def home():
    resp = make_response("""
    <html><body>
      <h1>Home</h1>
      <a href="/search">Search</a>
      <a href="/login">Login</a>
      <form action="/search" method="get">
        <input type="text" name="q">
        <input type="submit">
      </form>
    </body></html>
    """)
    resp.set_cookie("session", "abc123")  # no HttpOnly, no Secure -> should be flagged
    return resp


@app.route("/search")
def search():
    q = request.args.get("q", "")
    if "'" in q:
        # simulate a leaked SQL error
        return f"Error: you have an error in your sql syntax near '{q}'", 500
    return f"<html><body>Results for: {q}</body></html>"


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        user = request.form.get("username", "")
        return f"<html><body>Welcome {user}</body></html>"
    return """
    <html><body>
      <form action="/login" method="post">
        <input type="text" name="username">
        <input type="password" name="password">
        <input type="hidden" name="csrf_token" value="tok123">
        <input type="submit">
      </form>
    </body></html>
    """


@app.route("/login.php", methods=["GET", "POST"])
def login_php():
    if request.method == "POST":
        token = request.form.get("user_token", "")
        if token != flask_session.get("csrf_token"):
            return "CSRF token mismatch", 403
        if (
            request.form.get("username") == "admin"
            and request.form.get("password") == "password"
        ):
            flask_session["logged_in"] = True
            return redirect("/vuln.php")
        return "Login failed", 401

    token = secrets.token_hex(8)
    flask_session["csrf_token"] = token
    return f"""
    <html><body>
      <form action="login.php" method="post">
        <input type="text" name="username">
        <input type="password" name="password">
        <input type="hidden" name="user_token" value="{token}">
        <input type="submit" value="Login">
      </form>
    </body></html>
    """


@app.route("/vuln.php")
def vuln_php():
    if not flask_session.get("logged_in"):
        return redirect("/login.php")
    q = request.args.get("id", "")
    if "'" in q:
        return f"Error: you have an error in your sql syntax near '{q}'", 500
    return f"""
    <html><body>
      <h1>Authenticated area</h1>
      <form action="vuln.php" method="get">
        <input type="text" name="id">
        <input type="submit">
      </form>
      <p>Result for id: {q}</p>
    </body></html>
    """


@app.route("/vulnerabilities/exec.php", methods=["GET", "POST"])
def exec_php():
    """Simulates a blind command-injection sink WITHOUT actually invoking a
    shell — just sleeps if it sees an injection-style payload, so we can
    verify the scanner's timing detection safely in this sandbox.
    """
    ip = request.values.get("ip", "")
    m = re.search(r"sleep\s+(\d+)", ip)
    if m:
        time.sleep(min(int(m.group(1)), 6))
    return f"""
    <html><body>
      <form action="exec.php" method="get">
        <input type="text" name="ip">
        <input type="submit">
      </form>
      <p>Ping results for: {ip}</p>
    </body></html>
    """


@app.route("/vulnerabilities/redirect.php")
def redirect_php():
    target = request.args.get("target", "/")
    if target.startswith(("http", "//")):
        return redirect(target)  # deliberately unsafe: no allow-list
    return """
    <html><body>
      <form action="redirect.php" method="get">
        <input type="text" name="target">
        <input type="submit">
      </form>
    </body></html>
    """


@app.route("/vulnerabilities/fileview.php")
def fileview_php():
    filename = request.args.get("file", "welcome.txt")
    form_html = """
    <html><body>
      <form action="fileview.php" method="get">
        <input type="text" name="file">
        <input type="submit">
      </form>
      <pre>%s</pre>
    </body></html>
    """
    if ".." in filename or filename == "/etc/passwd":
        # Simulated LFI: return realistic /etc/passwd-shaped content
        # WITHOUT actually reading the real filesystem file.
        fake_passwd = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        return form_html % fake_passwd
    return form_html % f"contents of {filename}"


@app.route("/spa")
def spa_page():
    # The link to /spa/hidden and the form on it only exist after this
    # script runs client-side — a plain requests.get() will never see them,
    # only a real (headless) browser will.
    return """
    <html><body>
      <h1>SPA shell</h1>
      <div id="app"></div>
      <script>
        document.getElementById('app').innerHTML =
          '<a href="/spa/hidden">Hidden JS-only link</a>';
      </script>
    </body></html>
    """


@app.route("/spa/hidden")
def spa_hidden_page():
    return """
    <html><body>
      <h1>JS-only reachable page</h1>
      <form action="/spa/hidden" method="get">
        <input type="text" name="q">
        <input type="submit">
      </form>
    </body></html>
    """


if __name__ == "__main__":
    app.run(port=5050)
