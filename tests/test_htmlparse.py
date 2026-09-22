from bob.htmlparse import parse

HTML = """<html><head><title>Hi</title><meta name="generator" content="WordPress 6.4.1">
<link rel="stylesheet" href="/s.css" integrity="sha384-x">
<script src="https://cdn.example/lib.js"></script><script>var api = "/api/v1/users";</script>
</head><body><!-- TODO remove debug -->
<a href="/a">a</a><img src="/i.png">
<form action="/login" method="POST"><input name="user"><input type="password" name="pw">
<textarea name="msg">hello</textarea><input type="submit" value="Go"></form>
</body></html>"""


def test_parse():
    p = parse(HTML)
    assert p.title == "Hi"
    assert p.meta["generator"] == "WordPress 6.4.1"
    assert "/a" in p.links and "/i.png" in p.links and "/s.css" in p.links
    assert p.stylesheets == [("/s.css", "sha384-x")]
    assert p.scripts[0].src == "https://cdn.example/lib.js"
    assert "/api/v1/users" in p.scripts[1].inline
    form = p.forms[0]
    assert form.method == "post" and form.action == "/login" and form.has_password
    assert [f.name for f in form.fields] == ["user", "pw", "msg"]
    assert form.fields[2].value == "hello"
    assert p.comments == ["TODO remove debug"]


def test_broken_html_does_not_raise():
    p = parse("<a href='/x'><form><input name=q")
    assert "/x" in p.links
