import os
import tempfile
import uuid
from flask import (
    Flask,
    abort,
    flash,
    redirect,
    render_template,
    render_template_string,
    request,
    send_file,
    url_for,
)
from werkzeug.utils import secure_filename

from config import Config
from database import (
    clear_history,
    get_dashboard_stats,
    get_operation_by_id,
    get_operations,
    init_db,
    record_operation,
)
from encryption import decrypt_file, encrypt_file


def format_size(size_bytes) -> str:
    """Turn a byte count into a short human-readable string."""
    try:
        size = float(size_bytes)
    except (TypeError, ValueError):
        return "0 B"
    if size < 1024:
        return f"{int(size)} B"
    for unit in ("KB", "MB", "GB"):
        size /= 1024.0
        if size < 1024 or unit == "GB":
            return f"{size:.1f} {unit}"
    return f"{size:.1f} GB"


def _allowed_for_encrypt(filename: str, allowed_extensions: set) -> bool:
    if "." not in filename:
        return False
    return filename.rsplit(".", 1)[1].lower() in allowed_extensions


def _is_safe_child_path(base_dir: str, candidate_path: str) -> bool:
    """Ensure resolved candidate_path stays inside base_dir (prevents path traversal)."""
    real_base = os.path.realpath(base_dir)
    real_candidate = os.path.realpath(candidate_path)
    return os.path.commonpath([real_base, real_candidate]) == real_base


def _output_dir_for_operation(app: Flask, operation_type: str) -> str:
    """Return the storage directory corresponding to an operation type."""
    if operation_type == "Encrypt":
        return app.config["ENCRYPTED_FOLDER"]
    return app.config["DECRYPTED_FOLDER"]


def create_app(test_config=None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)

    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)
    os.makedirs(app.config["ENCRYPTED_FOLDER"], exist_ok=True)
    os.makedirs(app.config["DECRYPTED_FOLDER"], exist_ok=True)
    init_db(
        app.config["DATABASE_PATH"],
        default_output_path=app.config["ENCRYPTED_FOLDER"],
    )

    app.jinja_env.filters["format_size"] = format_size

    @app.context_processor
    def inject_globals():
        return {
            "allowed_list": ", ".join(sorted(app.config["ALLOWED_EXTENSIONS"])),
            "max_size_mb": int(app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024)),
        }

    @app.errorhandler(413)
    def file_too_large(_error):
        max_mb = int(app.config["MAX_CONTENT_LENGTH"] / (1024 * 1024))
        flash(f"File is too large. Maximum allowed size is {max_mb} MB.", "error")
        return redirect(request.referrer or url_for("index"))

    @app.errorhandler(404)
    def page_not_found(_error):
        return (
            render_template_string(
                '{% extends "base.html" %}{% block title %}Not Found{% endblock %}'
                '{% block content %}<section class="panel empty-state">'
                '<h1>404 &mdash; Not Found</h1>'
                '<p class="muted">The requested page or file is unavailable.</p>'
                '<p><a href="{{ url_for(\'index\') }}" class="btn btn-primary">Dashboard</a></p>'
                '</section>{% endblock %}'
            ),
            404,
        )

    @app.route("/")
    def index():
        db_path = app.config["DATABASE_PATH"]
        return render_template(
            "index.html",
            stats=get_dashboard_stats(db_path),
            recent_ops=get_operations(db_path, limit=6),
        )

    @app.route("/encrypt", methods=["GET", "POST"])
    def encrypt():
        result = None
        if request.method == "POST":
            uploaded = request.files.get("file")
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            if not uploaded or not uploaded.filename:
                flash("Please choose a file to encrypt.", "error")
                return render_template("encrypt.html", result=None), 400

            original_name = secure_filename(uploaded.filename)
            if not original_name:
                flash("Invalid filename. Please rename the file and try again.", "error")
                return render_template("encrypt.html", result=None), 400

            if not _allowed_for_encrypt(original_name, app.config["ALLOWED_EXTENSIONS"]):
                record_operation(
                    app.config["DATABASE_PATH"],
                    original_filename=original_name,
                    operation_type="Encrypt",
                    algorithm=app.config["ALGORITHM_NAME"],
                    file_size=0,
                    operation_status="Failed",
                    notes="Unsupported file type",
                )
                flash("That file type is not supported for encryption.", "error")
                return render_template("encrypt.html", result=None), 400

            if not password:
                flash("Please enter a password.", "error")
                return render_template("encrypt.html", result=None), 400

            if len(password) < 4:
                flash("Please use a password with at least 4 characters.", "error")
                return render_template("encrypt.html", result=None), 400

            if confirm_password and password != confirm_password:
                flash("Passwords do not match.", "error")
                return render_template("encrypt.html", result=None), 400

            token = uuid.uuid4().hex[:12]
            download_name = f"{original_name}.enc"
            stored_name = f"{token}_{download_name}"
            output_path = os.path.join(app.config["ENCRYPTED_FOLDER"], stored_name)

            try:
                # Stage the upload in a temporary folder inside uploads/ and remove it right after
                with tempfile.TemporaryDirectory(dir=app.config["UPLOAD_FOLDER"]) as tmp_dir:
                    temp_path = os.path.join(tmp_dir, original_name)
                    uploaded.save(temp_path)
                    file_size = encrypt_file(
                        temp_path,
                        output_path,
                        password,
                        iterations=app.config["PBKDF2_ITERATIONS"],
                    )

                enc_size = os.path.getsize(output_path)
                op_id = record_operation(
                    app.config["DATABASE_PATH"],
                    original_filename=original_name,
                    encrypted_filename=download_name,
                    output_filename=download_name,
                    stored_filename=stored_name,
                    operation_type="Encrypt",
                    algorithm=app.config["ALGORITHM_NAME"],
                    file_size=file_size,
                    operation_status="Success",
                    notes="Encrypted successfully",
                )
                result = {
                    "id": op_id,
                    "original_filename": original_name,
                    "output_filename": download_name,
                    "original_size": file_size,
                    "output_size": enc_size,
                }
                flash("File encrypted successfully. You can download it below.", "success")
            except Exception:
                if os.path.exists(output_path):
                    os.remove(output_path)
                record_operation(
                    app.config["DATABASE_PATH"],
                    original_filename=original_name,
                    operation_type="Encrypt",
                    algorithm=app.config["ALGORITHM_NAME"],
                    file_size=0,
                    operation_status="Failed",
                    notes="Encryption error",
                )
                flash("Could not encrypt the file. Please try again.", "error")
                return render_template("encrypt.html", result=None), 500

        return render_template("encrypt.html", result=result)

    @app.route("/decrypt", methods=["GET", "POST"])
    def decrypt():
        result = None
        if request.method == "POST":
            uploaded = request.files.get("file")
            password = request.form.get("password", "")

            if not uploaded or not uploaded.filename:
                flash("Please choose an encrypted (.enc) file to decrypt.", "error")
                return render_template("decrypt.html", result=None), 400

            uploaded_name = secure_filename(uploaded.filename)
            if not uploaded_name:
                flash("Invalid filename. Please rename the file and try again.", "error")
                return render_template("decrypt.html", result=None), 400

            if not uploaded_name.lower().endswith(".enc"):
                record_operation(
                    app.config["DATABASE_PATH"],
                    original_filename=uploaded_name,
                    encrypted_filename=uploaded_name,
                    operation_type="Decrypt",
                    algorithm=app.config["ALGORITHM_NAME"],
                    file_size=0,
                    operation_status="Failed",
                    notes="Expected a .enc file",
                )
                flash("Please select a valid .enc file.", "error")
                return render_template("decrypt.html", result=None), 400

            if not password:
                flash("Please enter the decryption password.", "error")
                return render_template("decrypt.html", result=None), 400

            token = uuid.uuid4().hex[:12]
            restored_name = secure_filename(uploaded_name[:-4]) or "decrypted_file"
            stored_name = f"{token}_{restored_name}"
            output_path = os.path.join(app.config["DECRYPTED_FOLDER"], stored_name)

            file_size = 0
            try:
                with tempfile.TemporaryDirectory(dir=app.config["UPLOAD_FOLDER"]) as tmp_dir:
                    temp_path = os.path.join(tmp_dir, uploaded_name)
                    uploaded.save(temp_path)
                    file_size = os.path.getsize(temp_path)
                    restored_size = decrypt_file(
                        temp_path,
                        output_path,
                        password,
                        iterations=app.config["PBKDF2_ITERATIONS"],
                    )

                op_id = record_operation(
                    app.config["DATABASE_PATH"],
                    original_filename=restored_name,
                    encrypted_filename=uploaded_name,
                    output_filename=restored_name,
                    stored_filename=stored_name,
                    operation_type="Decrypt",
                    algorithm=app.config["ALGORITHM_NAME"],
                    file_size=restored_size,
                    operation_status="Success",
                    notes="Decrypted and verified",
                )
                result = {
                    "id": op_id,
                    "encrypted_filename": uploaded_name,
                    "output_filename": restored_name,
                    "output_size": restored_size,
                }
                flash("File decrypted and verified successfully.", "success")
            except ValueError as err:
                if os.path.exists(output_path):
                    os.remove(output_path)
                record_operation(
                    app.config["DATABASE_PATH"],
                    original_filename=restored_name,
                    encrypted_filename=uploaded_name,
                    operation_type="Decrypt",
                    algorithm=app.config["ALGORITHM_NAME"],
                    file_size=file_size,
                    operation_status="Failed",
                    notes=str(err)[:200],
                )
                flash(str(err), "error")
                return render_template("decrypt.html", result=None), 400
            except Exception:
                if os.path.exists(output_path):
                    os.remove(output_path)
                record_operation(
                    app.config["DATABASE_PATH"],
                    original_filename=restored_name,
                    encrypted_filename=uploaded_name,
                    operation_type="Decrypt",
                    algorithm=app.config["ALGORITHM_NAME"],
                    file_size=file_size,
                    operation_status="Failed",
                    notes="Decryption error",
                )
                flash("Could not decrypt the file. Please try again.", "error")
                return render_template("decrypt.html", result=None), 500

        return render_template("decrypt.html", result=result)

    @app.route("/history")
    def history():
        selected_filter = request.args.get("filter", "All")
        if selected_filter not in ("All", "Encrypt", "Decrypt", "Failed"):
            selected_filter = "All"

        ops = get_operations(
            app.config["DATABASE_PATH"],
            filter_type=None if selected_filter == "All" else selected_filter,
        )

        for op in ops:
            op["can_download"] = False
            if op["operation_status"] == "Success" and op["stored_filename"]:
                output_dir = _output_dir_for_operation(app, op["operation_type"])
                path = os.path.join(output_dir, op["stored_filename"])
                if _is_safe_child_path(output_dir, path) and os.path.isfile(path):
                    op["can_download"] = True

        return render_template("history.html", operations=ops, selected_filter=selected_filter)

    @app.route("/history/clear", methods=["POST"])
    def clear_history_route():
        clear_history(app.config["DATABASE_PATH"])
        flash("Activity history cleared.", "success")
        return redirect(url_for("history"))

    @app.route("/download/<int:op_id>")
    def download(op_id: int):
        op = get_operation_by_id(app.config["DATABASE_PATH"], op_id)
        if not op or op["operation_status"] != "Success" or not op["stored_filename"]:
            abort(404)

        output_dir = _output_dir_for_operation(app, op["operation_type"])
        file_path = os.path.join(output_dir, op["stored_filename"])

        if not _is_safe_child_path(output_dir, file_path) or not os.path.isfile(file_path):
            abort(404)

        download_name = op["output_filename"] or op["original_filename"]
        return send_file(file_path, as_attachment=True, download_name=download_name)

    return app


app = create_app()

if __name__ == "__main__":
    app.run(debug=False, host="127.0.0.1", port=5000)
