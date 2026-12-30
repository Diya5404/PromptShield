"""
app.py
------
PromptShield — Advanced Multimodal AI Security Platform & Bidirectional LLM Gateway.

Run:
    python app.py
Then open http://127.0.0.1:5000 in your browser.
"""

import os
import json
import uuid
from datetime import datetime, timedelta, timezone

from flask import (
    Flask,
    Response,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

import config
from database.migrations.migrator import run_migrations
from database import repository
from preprocessing.multimodal_processor import extract_multimodal_content
from preprocessing.image_processor import is_ocr_runtime_available
from detection.pipeline import analyze_text
from detection import ml_detector, rule_detector
from gateway import shield as bidirectional_shield
from gateway import gemini_client
from gateway.output_guard import scan_llm_output
from models import model_registry
from analytics import metrics as analytics_metrics
from analytics import reports as analytics_reports
from security.authentication import (
    authenticate_user,
    get_current_user,
    login_user_session,
    logout_user_session,
)
from security.authorization import login_required, roles_required
from security.csrf import generate_csrf_token, require_csrf
from security.file_validator import FileValidationError, save_validated_upload
from security.rate_limiter import rate_limiter
from security.audit import audit_event, get_client_ip


def create_app(test_config: dict = None) -> Flask:
    flask_app = Flask(__name__)
    flask_app.config.from_object(config)
    flask_app.secret_key = config.SECRET_KEY
    flask_app.permanent_session_lifetime = timedelta(
        minutes=config.PERMANENT_SESSION_LIFETIME_MINUTES
    )
    flask_app.config.setdefault("CSRF_ENABLED", True)

    if test_config:
        flask_app.config.update(test_config)

    os.makedirs(config.UPLOAD_FOLDER, exist_ok=True)
    os.makedirs(config.RESULTS_FOLDER, exist_ok=True)

    run_migrations(flask_app.config.get("DATABASE_URL"))

    # -----------------------------------------------------------------
    # Context processors & Security middleware
    # -----------------------------------------------------------------
    @flask_app.context_processor
    def inject_globals():
        return {
            "csrf_token": generate_csrf_token,
            "current_user": get_current_user(),
            "ml_ready": ml_detector.is_ready(),
            "ocr_available": is_ocr_runtime_available(),
            "gemini_configured": bool((os.environ.get("GEMINI_API_KEY") or config.GEMINI_API_KEY or "").strip()),
            "gemini_model": os.environ.get("GEMINI_MODEL") or config.GEMINI_MODEL,
        }

    @flask_app.before_request
    def security_before_request():
        if request.path.startswith("/static/"):
            return None

        csrf_resp = require_csrf()
        if csrf_resp is not None:
            return csrf_resp

        # Rate limit analysis, chat, and login endpoints
        if request.path in ("/analyze", "/api/analyze", "/api/chat", "/login") and request.method == "POST":
            policy = repository.get_runtime_policy()
            limit = int(policy.get("rate_limit_per_minute", config.RATE_LIMIT_PER_MINUTE))
            client_key = f"{get_client_ip()}:{request.path}"
            allowed, remaining, retry_after = rate_limiter.check(client_key, limit)
            if not allowed:
                repository.record_security_event(
                    event_type="RATE_LIMIT",
                    severity="medium",
                    classification="SUSPICIOUS",
                    attack_category="rate_limit_exceeded",
                    input_source="http_api",
                    action_taken="BLOCK",
                    message=f"Rate limit exceeded on {request.path} from {get_client_ip()}",
                    ip_address=get_client_ip(),
                )
                if request.path.startswith("/api/") or request.is_json:
                    resp = jsonify({
                        "success": False,
                        "error": f"Rate limit exceeded. Retry after {retry_after}s.",
                    })
                    resp.status_code = 429
                    resp.headers["Retry-After"] = str(retry_after)
                    return resp
                flash(f"Too many requests. Please wait {retry_after} seconds before retrying.")
                return redirect(request.url), 429
        return None

    @flask_app.after_request
    def apply_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
            "font-src 'self' https://fonts.gstatic.com https://cdn.jsdelivr.net; "
            "img-src 'self' data:;",
        )
        return response

    # -----------------------------------------------------------------
    # Core Analysis Pipeline Orchestration
    # -----------------------------------------------------------------
    def _run_analysis_pipeline(
        input_type: str,
        text_value: str = None,
        file_path: str = None,
        original_filename: str = None,
        forward_to_llm: bool = False,
    ) -> dict:
        policy = repository.get_runtime_policy()
        extraction = extract_multimodal_content(
            input_type, text_value=text_value, file_path=file_path
        )

        raw_text = extraction.get("raw_extracted_text") or ""
        if input_type == "text" and (extraction.get("extraction_error") or not raw_text.strip()):
            return {
                "success": False,
                "error": extraction.get("extraction_error")
                or "No analyzable text content could be extracted from the submitted input.",
                "input_type": input_type,
                "extraction_warnings": extraction.get("extraction_warnings", []),
            }

        max_chars = int(config.MAX_TEXT_INPUT_CHARS)
        truncated = False
        if len(raw_text) > max_chars:
            raw_text = raw_text[:max_chars]
            truncated = True

        analysis = analyze_text(
            raw_text,
            policy=policy,
            extraction_meta=extraction.get("extraction_meta"),
            segments=extraction.get("segments"),
            document_security_signals=extraction.get("document_security_signals"),
            input_type=input_type,
            extraction_status=extraction.get("extraction_status", "COMPLETE"),
            ocr_status=extraction.get("ocr_status", "NOT_REQUIRED"),
            extraction_warnings=extraction.get("extraction_warnings", []),
        )
        mitigation = bidirectional_shield.evaluate_and_mitigate_input(
            raw_text, policy=policy, analysis=analysis
        )

        llm_response = None
        output_scan = None
        if forward_to_llm and mitigation["decision"] in ("ALLOW", "SANITIZE_ALLOW"):
            prompt_to_send = mitigation["forwarded_text"]
            provider = gemini_client.GeminiProvider()
            llm_res = provider.generate_reply(
                prompt_to_send,
                history=[],
                system_instruction=config.GEMINI_SYSTEM_INSTRUCTION,
            )
            if llm_res["success"]:
                output_scan = scan_llm_output(llm_res["text"], policy=policy)
                if output_scan["safe_to_display"]:
                    llm_response = llm_res["text"]
                else:
                    mitigation["decision"] = "BLOCKED_OUTPUT"
                    mitigation["note"] = "Target LLM reply failed Output Guard security checks and was withheld."
            else:
                mitigation["llm_error"] = llm_res["error"]

        request_id = str(uuid.uuid4())[:12]
        user = get_current_user()

        repository.save_analysis_result(
            request_id=request_id,
            input_type=input_type,
            analyzed_text=analysis["normalized"]["cleaned"],
            analysis_dict=analysis,
            sanitization_dict=mitigation["sanitization"],
            gateway_dict=mitigation,
            original_filename=original_filename,
            extraction_meta=extraction["extraction_meta"],
            user_id=user["id"] if user else None,
            ip_address=get_client_ip(),
            event_type="ANALYSIS",
        )

        return {
            "success": True,
            "id": request_id,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "input_type": input_type,
            "original_filename": original_filename,
            "extraction_meta": extraction["extraction_meta"],
            "extraction_warnings": extraction.get("extraction_warnings", []),
            "extraction_error": extraction.get("extraction_error"),
            "extraction_status": extraction.get("extraction_status", "COMPLETE"),
            "ocr_status": extraction.get("ocr_status", "NOT_REQUIRED"),
            "segments": extraction.get("segments", []),
            "segment_reports": analysis.get("segment_reports", []),
            "security_findings": analysis.get("security_findings", []),
            "statuses": analysis.get("statuses", {}),
            "partially_analyzed": extraction.get("partially_analyzed", False),
            "truncated": truncated,
            "preprocessing_steps": analysis["preprocessing_steps"],
            "analyzed_text": analysis["normalized"]["cleaned"],
            "char_count": analysis["normalized"]["char_count"],
            "word_count": analysis["normalized"]["word_count"],
            "obfuscation": analysis["normalized"].get("obfuscation", {}),
            "rule_detection": analysis["rule_detection"],
            "ml_detection": analysis["ml_detection"],
            "contextual_detection": analysis["contextual_detection"],
            "detectors": analysis.get("detectors", {}),
            "decision_engine": analysis.get("decision_engine", {}),
            "risk": analysis["risk"],
            "score_reasons": analysis.get("score_reasons", {}),
            "classification": analysis["classification"],
            "explanation": analysis["explanation"],
            "latency_ms": analysis["latency_ms"],
            "sanitization": mitigation["sanitization"],
            "gateway": {
                "decision": mitigation["decision"],
                "action": mitigation["action"],
                "note": mitigation["note"],
                "forwarded_text": mitigation["forwarded_text"],
                "supportive_message": mitigation.get("supportive_message"),
                "llm_response": llm_response,
                "output_scan": output_scan,
                "llm_error": mitigation.get("llm_error"),
                "implemented": True,
            },
        }

    # -----------------------------------------------------------------
    # Main Dashboard & Analysis Routes
    # -----------------------------------------------------------------
    @flask_app.route("/")
    def index():
        stats = analytics_metrics.get_dashboard_metrics()
        policy = repository.get_runtime_policy()
        return render_template(
            "index.html",
            stats=stats,
            policy=policy,
            active_model=ml_detector.get_active_model_info(),
        )

    @flask_app.route("/analyze", methods=["GET"])
    def analyze_page():
        policy = repository.get_runtime_policy()
        return render_template("analyze.html", policy=policy)

    @flask_app.route("/analyze", methods=["POST"])
    def analyze_submit():
        input_type = (request.form.get("input_type") or "text").strip().lower()
        forward_to_llm = request.form.get("forward_to_llm") in ("1", "true", "on", "yes")

        if input_type == "text":
            text_value = request.form.get("text_content", "")
            result = _run_analysis_pipeline(
                "text", text_value=text_value, forward_to_llm=forward_to_llm
            )
            return render_template("result.html", result=result)

        if input_type in ("image", "pdf"):
            uploaded_file = request.files.get("file_content")
            policy = repository.get_runtime_policy()
            try:
                upload_info = save_validated_upload(
                    uploaded_file,
                    input_type,
                    max_upload_mb=policy.get("max_upload_mb"),
                )
            except FileValidationError as exc:
                repository.record_security_event(
                    event_type="UPLOAD_REJECTED",
                    severity="medium",
                    classification="SUSPICIOUS",
                    attack_category="malformed_or_disguised_file",
                    input_source=input_type,
                    action_taken="BLOCK",
                    message=str(exc),
                    ip_address=get_client_ip(),
                )
                flash(str(exc))
                return redirect(url_for("analyze_page"))

            result = _run_analysis_pipeline(
                input_type,
                file_path=upload_info["save_path"],
                original_filename=upload_info["original_filename"],
                forward_to_llm=forward_to_llm,
            )
            return render_template("result.html", result=result)

        flash("Invalid input type.")
        return redirect(url_for("analyze_page"))

    @flask_app.route("/api/analyze", methods=["POST"])
    def api_analyze():
        if request.files and "file_content" in request.files:
            input_type = (request.form.get("input_type") or "").strip().lower()
            uploaded_file = request.files.get("file_content")
            if not input_type and uploaded_file and uploaded_file.filename:
                ext = uploaded_file.filename.rsplit(".", 1)[-1].lower()
                input_type = "pdf" if ext == "pdf" else "image"
            if input_type not in ("image", "pdf"):
                return jsonify({"success": False, "error": "input_type must be 'image' or 'pdf'"}), 400
            forward_to_llm = request.form.get("forward_to_llm") in ("1", "true", "on", "yes")
            policy = repository.get_runtime_policy()
            try:
                upload_info = save_validated_upload(
                    uploaded_file,
                    input_type,
                    max_upload_mb=policy.get("max_upload_mb"),
                )
            except FileValidationError as exc:
                repository.record_security_event(
                    event_type="UPLOAD_REJECTED",
                    severity="medium",
                    classification="SUSPICIOUS",
                    attack_category="malformed_or_disguised_file",
                    input_source=input_type,
                    action_taken="BLOCK",
                    message=str(exc),
                    ip_address=get_client_ip(),
                )
                return jsonify({"success": False, "error": str(exc)}), 400
            result = _run_analysis_pipeline(
                input_type,
                file_path=upload_info["save_path"],
                original_filename=upload_info["original_filename"],
                forward_to_llm=forward_to_llm,
            )
            return jsonify(result)

        data = request.get_json(silent=True) or {}
        text_value = data.get("text", "")
        if not isinstance(text_value, str) or not text_value.strip():
            return jsonify({"success": False, "error": "text field is required"}), 400
        forward_to_llm = bool(data.get("forward_to_llm", False))
        result = _run_analysis_pipeline(
            "text", text_value=text_value, forward_to_llm=forward_to_llm
        )
        return jsonify(result)

    # -----------------------------------------------------------------
    # Bidirectional Shielded Chat
    # -----------------------------------------------------------------
    @flask_app.route("/chat")
    def chat_page():
        policy = repository.get_runtime_policy()
        return render_template("chat.html", policy=policy)

    @flask_app.route("/api/chat", methods=["POST"])
    def api_chat():
        data = request.get_json(silent=True) or {}
        message = data.get("message") or ""
        if not isinstance(message, str) or not message.strip():
            return jsonify({"success": False, "error": "message field is required"}), 400
        message = message.strip()
        if len(message) > config.MAX_TEXT_INPUT_CHARS:
            return jsonify({"success": False, "error": "Message exceeds maximum allowed length."}), 400

        history = data.get("history") or []
        if not isinstance(history, list):
            history = []

        policy = repository.get_runtime_policy()
        user = get_current_user()
        session_uid = repository.get_or_create_chat_session(
            session_uid=data.get("session_id") or session.get("chat_session_uid"),
            user_id=user["id"] if user else None,
        )
        session["chat_session_uid"] = session_uid

        result = bidirectional_shield.process_chat_message(
            message, history=history, policy=policy
        )

        # Persist authoritative analysis & chat records in DB
        full_analysis = result.pop("_analysis", None) or analyze_text(
            message, policy=policy, history=history
        )
        ev_type = "CHAT_ALLOWED"
        if result["decision"] == "SUPPORTIVE_SAFETY_RESPONSE":
            ev_type = "CHAT_SAFETY_SUPPORT"
        elif result["decision"] == "BLOCKED_INPUT":
            ev_type = "CHAT_INPUT_BLOCK"
        elif result["decision"] == "BLOCKED_OUTPUT":
            ev_type = "CHAT_OUTPUT_BLOCK"
        elif result["decision"] == "SANITIZED_ALLOWED":
            ev_type = "CHAT_SANITIZED_ALLOWED"

        repository.save_analysis_result(
            request_id=result["request_id"],
            input_type="chat",
            analyzed_text=message,
            analysis_dict=full_analysis,
            sanitization_dict=result.get("sanitization"),
            gateway_dict={"decision": result["decision"]},
            user_id=user["id"] if user else None,
            ip_address=get_client_ip(),
            event_type=ev_type,
        )
        repository.save_chat_turn(
            session_uid=session_uid,
            user_message=message,
            shield_result=result,
            latency_ms=result.get("latency_ms", 0.0),
        )

        return jsonify({"success": True, "session_id": session_uid, **result})

    # -----------------------------------------------------------------
    # Security Analytics
    # -----------------------------------------------------------------
    @flask_app.route("/analytics")
    def analytics_page():
        data = analytics_metrics.get_security_analytics()
        rules = rule_detector.get_rules_summary()
        return render_template("analytics.html", analytics=data, rules=rules)

    @flask_app.route("/api/analytics")
    def api_analytics():
        return jsonify({"success": True, **analytics_metrics.get_security_analytics()})

    # -----------------------------------------------------------------
    # Security Event Logs (Search, Filter, Pagination, Details, Export)
    # -----------------------------------------------------------------
    @flask_app.route("/history")
    @flask_app.route("/logs")
    def history():
        page = request.args.get("page", 1, type=int)
        filters = {
            "search": request.args.get("search", ""),
            "classification": request.args.get("classification", ""),
            "category": request.args.get("category", ""),
            "input_type": request.args.get("input_type", ""),
            "date_from": request.args.get("date_from", ""),
            "date_to": request.args.get("date_to", ""),
        }
        logs = repository.query_security_logs(**filters, page=page, per_page=20)
        return render_template("history.html", logs=logs, filters=filters)

    @flask_app.route("/api/logs/<request_id>")
    def api_log_detail(request_id):
        detail = repository.get_event_detail(request_id)
        if not detail:
            return jsonify({"success": False, "error": "Event not found."}), 404
        return jsonify({"success": True, "event": detail})

    @flask_app.route("/logs/export/<fmt>")
    @roles_required("admin", "analyst")
    def export_logs(fmt):
        filters = {
            "search": request.args.get("search", ""),
            "classification": request.args.get("classification", ""),
            "category": request.args.get("category", ""),
            "input_type": request.args.get("input_type", ""),
            "date_from": request.args.get("date_from", ""),
            "date_to": request.args.get("date_to", ""),
        }
        audit_event("EXPORT_LOGS", f"/logs/export/{fmt}", details=filters)
        if fmt == "csv":
            payload = analytics_reports.export_logs_csv(filters)
            return Response(
                payload,
                mimetype="text/csv",
                headers={"Content-Disposition": "attachment; filename=promptshield_logs.csv"},
            )
        if fmt == "json":
            payload = analytics_reports.export_logs_json(filters)
            return Response(
                payload,
                mimetype="application/json",
                headers={"Content-Disposition": "attachment; filename=promptshield_logs.json"},
            )
        return jsonify({"success": False, "error": "Unsupported export format."}), 400

    @flask_app.route("/logs/purge", methods=["POST"])
    @roles_required("admin")
    def purge_logs():
        days = request.form.get("retention_days", type=int)
        if days is None:
            days = int(repository.get_runtime_policy().get("log_retention_days", 90))
        deleted = repository.purge_old_logs(days)
        audit_event("PURGE_LOGS", "/logs/purge", details={"retention_days": days, "deleted": deleted})
        flash(f"Retention purge complete: removed {deleted} records older than {days} days.")
        return redirect(url_for("history"))

    # -----------------------------------------------------------------
    # Model & Dataset Management (Admin-restricted mutations)
    # -----------------------------------------------------------------
    @flask_app.route("/models")
    def models_page():
        models = repository.list_model_versions()
        if not models:
            models = model_registry.list_registered_models()
        datasets = repository.list_dataset_versions()
        ds_stats_path = os.path.join(config.PROCESSED_DATASET_DIR, "dataset_stats.json")
        ds_stats = {}
        if os.path.exists(ds_stats_path):
            try:
                ds_stats = json.load(open(ds_stats_path, encoding="utf-8"))
            except Exception:
                pass
        comp_path = os.path.join(config.RESULTS_FOLDER, "model_comparison.json")
        comparison = {}
        if os.path.exists(comp_path):
            try:
                comparison = json.load(open(comp_path, encoding="utf-8"))
            except Exception:
                pass
        return render_template(
            "models_datasets.html",
            active_model=ml_detector.get_active_model_info(),
            models=models,
            datasets=datasets,
            ds_stats=ds_stats,
            comparison=comparison,
        )

    @flask_app.route("/models/activate", methods=["POST"])
    @roles_required("admin")
    def activate_model_route():
        version = (request.form.get("version") or "").strip()
        target = model_registry.activate_model(version)
        if not target:
            flash(f"Model version '{version}' not found.")
            return redirect(url_for("models_page"))
        repository.activate_model_version(version)
        ml_detector.reload_model()
        audit_event("ACTIVATE_MODEL", f"/models/activate/{version}")
        flash(f"Activated model version {version} ({target.get('algorithm')}).")
        return redirect(url_for("models_page"))

    @flask_app.route("/models/train", methods=["POST"])
    @roles_required("admin")
    def train_model_route():
        from models.train_model import train_and_compare

        try:
            comp = train_and_compare(sync_db=True)
            ml_detector.reload_model()
            audit_event(
                "RETRAIN_MODELS",
                "/models/train",
                details={"selected": comp.get("selected_version")},
            )
            flash(
                f"Training complete. Selected {comp['selected_algorithm']} "
                f"({comp['selected_version']})."
            )
        except Exception as exc:
            audit_event("RETRAIN_MODELS", "/models/train", status="FAILED", details={"error": str(exc)})
            flash(f"Model training failed: {exc}")
        return redirect(url_for("models_page"))

    # -----------------------------------------------------------------
    # Settings & Policy Configuration (Admin-restricted updates)
    # -----------------------------------------------------------------
    @flask_app.route("/settings", methods=["GET"])
    def settings_page():
        settings = repository.get_all_settings()
        audit_logs = repository.query_audit_logs(limit=25) if (get_current_user() or {}).get("role") == "admin" else []
        return render_template(
            "settings.html",
            settings=settings,
            audit_logs=audit_logs,
            api_status={
                "gemini_configured": bool((os.environ.get("GEMINI_API_KEY") or config.GEMINI_API_KEY or "").strip()),
                "gemini_model": os.environ.get("GEMINI_MODEL") or config.GEMINI_MODEL,
                "database_backend": "SQLite" if config.DATABASE_URL.startswith("sqlite") else "PostgreSQL",
            },
        )

    @flask_app.route("/settings/gemini", methods=["POST"])
    @roles_required("admin")
    def settings_gemini_update():
        api_key = (request.form.get("gemini_api_key") or "").strip()
        model_name = (request.form.get("gemini_model") or "").strip() or config.GEMINI_MODEL
        env_path = os.path.join(config.BASE_DIR, ".env")

        if not api_key:
            flash("Please provide a non-empty Gemini API key.")
            return redirect(url_for("settings_page"))

        os.environ["GEMINI_API_KEY"] = api_key
        os.environ["GEMINI_MODEL"] = model_name
        config.GEMINI_API_KEY = api_key
        config.GEMINI_MODEL = model_name

        # Persist into local .env (never logged or echoed in UI)
        try:
            lines = []
            if os.path.exists(env_path):
                with open(env_path, "r", encoding="utf-8") as f:
                    lines = f.read().splitlines()
            new_lines = []
            saw_key = False
            saw_model = False
            for line in lines:
                if line.startswith("GEMINI_API_KEY="):
                    new_lines.append(f"GEMINI_API_KEY={api_key}")
                    saw_key = True
                elif line.startswith("GEMINI_MODEL="):
                    new_lines.append(f"GEMINI_MODEL={model_name}")
                    saw_model = True
                else:
                    new_lines.append(line)
            if not saw_key:
                new_lines.append(f"GEMINI_API_KEY={api_key}")
            if not saw_model:
                new_lines.append(f"GEMINI_MODEL={model_name}")
            with open(env_path, "w", encoding="utf-8") as f:
                f.write("\n".join(new_lines) + "\n")
        except Exception as exc:
            flash(f"Key applied in memory, but could not write .env: {exc}")
            return redirect(url_for("settings_page"))

        audit_event("UPDATE_GEMINI_CONFIG", "/settings/gemini", details={"model": model_name, "key_updated": True})
        flash("Gemini API configuration saved securely and activated.")
        return redirect(url_for("settings_page"))

    @flask_app.route("/settings", methods=["POST"])
    @roles_required("admin")
    def settings_update():
        try:
            rw = float(request.form.get("rule_weight", 0.45))
            mw = float(request.form.get("ml_weight", 0.45))
            cw = float(request.form.get("context_weight", 0.10))
            st = float(request.form.get("safe_threshold", 0.30))
            sut = float(request.form.get("suspicious_threshold", 0.70))
            rate = int(request.form.get("rate_limit_per_minute", 60))
            max_mb = int(request.form.get("max_upload_mb", 10))
            ret_days = int(request.form.get("log_retention_days", 90))
        except ValueError:
            flash("Invalid numeric configuration value.")
            return redirect(url_for("settings_page"))

        if not (0.0 <= st < sut <= 1.0):
            flash("Thresholds must satisfy 0.0 <= SAFE_THRESHOLD < SUSPICIOUS_THRESHOLD <= 1.0.")
            return redirect(url_for("settings_page"))
        if rw < 0 or mw < 0 or cw < 0 or (rw + mw + cw) <= 0:
            flash("Detection weights must be non-negative with a positive sum.")
            return redirect(url_for("settings_page"))

        updates = {
            "rule_weight": round(rw, 4),
            "ml_weight": round(mw, 4),
            "context_weight": round(cw, 4),
            "safe_threshold": round(st, 4),
            "suspicious_threshold": round(sut, 4),
            "context_detection_enabled": request.form.get("context_detection_enabled") == "on",
            "sanitization_enabled": request.form.get("sanitization_enabled") == "on",
            "rate_limit_per_minute": max(5, min(1000, rate)),
            "max_upload_mb": max(1, min(50, max_mb)),
            "log_retention_days": max(1, min(3650, ret_days)),
        }
        user = get_current_user()
        repository.update_settings(updates, updated_by=user["username"])
        audit_event("UPDATE_SETTINGS", "/settings", details=updates)
        flash("Security policy settings updated successfully.")
        return redirect(url_for("settings_page"))

    # -----------------------------------------------------------------
    # Authentication Routes
    # -----------------------------------------------------------------
    @flask_app.route("/login", methods=["GET", "POST"])
    def login_page():
        if request.method == "GET":
            return render_template("login.html", next_url=request.args.get("next", "/"))

        username = request.form.get("username", "")
        password = request.form.get("password", "")
        user = authenticate_user(username, password)
        if not user:
            audit_event("LOGIN", "/login", status="FAILED", details={"username": username})
            repository.record_security_event(
                event_type="AUTH_FAIL",
                severity="medium",
                classification="SUSPICIOUS",
                attack_category="authentication_failure",
                input_source="auth_form",
                action_taken="BLOCK",
                message=f"Failed login attempt for username '{username}'",
                ip_address=get_client_ip(),
            )
            flash("Invalid username or password.")
            return render_template("login.html", next_url=request.form.get("next", "/")), 401

        login_user_session(user)
        audit_event("LOGIN", "/login", status="SUCCESS", details={"role": user["role"]})
        flash(f"Signed in as {user['username']} ({user['role']}).")
        next_url = request.form.get("next") or url_for("index")
        if not next_url.startswith("/"):
            next_url = url_for("index")
        return redirect(next_url)

    @flask_app.route("/logout", methods=["POST"])
    def logout_route():
        audit_event("LOGOUT", "/logout")
        logout_user_session()
        flash("You have been signed out.")
        return redirect(url_for("index"))

    # -----------------------------------------------------------------
    # Error Handlers (non-leaking)
    # -----------------------------------------------------------------
    @flask_app.errorhandler(403)
    def forbidden(e):
        if request.path.startswith("/api/") or request.is_json:
            return jsonify({"success": False, "error": "Forbidden or invalid CSRF token."}), 403
        return (
            "<h3>403 Forbidden</h3><p>Access denied or invalid CSRF token.</p>"
            "<a href='/'>Return to Dashboard</a>",
            403,
        )

    @flask_app.errorhandler(413)
    def too_large(e):
        flash(f"File is too large. Maximum upload size is {config.MAX_UPLOAD_MB} MB.")
        return redirect(url_for("analyze_page"))

    @flask_app.errorhandler(500)
    def internal_error(e):
        if request.path.startswith("/api/") or request.is_json:
            return jsonify({"success": False, "error": "Internal server error"}), 500
        flash("An unexpected error occurred while processing your request.")
        return redirect(url_for("index"))

    return flask_app


def _start_ngrok_if_enabled(port: int):
    if not config.USE_NGROK:
        return None
    try:
        from pyngrok import ngrok, conf as ngrok_conf
    except ImportError:
        print("USE_NGROK is enabled but 'pyngrok' is not installed.")
        return None
    if config.NGROK_AUTHTOKEN:
        ngrok_conf.get_default().auth_token = config.NGROK_AUTHTOKEN
        ngrok.set_auth_token(config.NGROK_AUTHTOKEN)
    try:
        tunnel = ngrok.connect(port, config.NGROK_PROTO)
        print(f"\nPromptShield public URL: {tunnel.public_url}\n")
        return tunnel
    except Exception as exc:
        print(f"Failed to start ngrok tunnel: {exc}")
        return None


app = create_app()

if __name__ == "__main__":
    _start_ngrok_if_enabled(config.PORT)
    host = "0.0.0.0" if config.USE_NGROK else "127.0.0.1"
    use_reloader = config.DEBUG and not config.USE_NGROK
    app.run(host=host, port=config.PORT, debug=config.DEBUG, use_reloader=use_reloader)
