import hashlib
import io
import json
import zipfile

from server.umn_dashbird_updates import FORMAT, MARKER, inspect_package, services_for_files


def make_package(files):
    manifest = {
        "format": FORMAT, "schema_version": 1, "version": "2.3.0",
        "title": "Test update", "summary": "A test package.",
        "improvements": ["Adds a tested change."],
        "restart_services": services_for_files(files),
        "files": {p: {"sha256": hashlib.sha256(v).hexdigest(), "size": len(v)} for p, v in files.items()},
    }
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr(MARKER, json.dumps(manifest))
        for p, data in files.items():
            z.writestr("payload/" + p, data)
    return out.getvalue()


def test_valid_python_update_package():
    source = b"VALUE = 42\n"
    result = inspect_package(make_package({"server/example.py": source}))
    assert result["manifest"]["version"] == "2.3.0"
    assert result["manifest"]["restart_services"] == ["admin_api"]
    assert result["files"]["server/example.py"] == source


def test_rejects_zip_slip():
    source = {"server/example.py": b"VALUE = 42\n"}
    raw = make_package(source)
    altered = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw), "r") as original, zipfile.ZipFile(altered, "w") as z:
        for item in original.infolist():
            z.writestr(item.filename, original.read(item))
        z.writestr("payload/../../evil.py", b"pass\n")
    try:
        inspect_package(altered.getvalue())
    except ValueError as exc:
        assert "unsafe path" in str(exc).lower()
    else:
        raise AssertionError("ZIP traversal must be rejected")


def test_rejects_python_syntax_error():
    raw = make_package({"server/example.py": b"def broken(:\n"})
    try:
        inspect_package(raw)
    except SyntaxError:
        pass
    else:
        raise AssertionError("Invalid Python syntax must be rejected")
