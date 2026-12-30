
# ==========================================
# CYBERSHIELD AI
# COMPLETE FASTAPI BACKEND - DAY 18
# ==========================================

import os
import math

from datetime import datetime
from ipaddress import ip_address
from typing import Literal

from fastapi import (
    FastAPI,
    HTTPException,
    Request,
    Depends,
    UploadFile,
    File,
    Form
)

from fastapi.staticfiles import StaticFiles

from fastapi.responses import (
    FileResponse,
    RedirectResponse
)

from pydantic import (
    BaseModel,
    Field,
    ValidationError
)


# ==========================================
# CYBERSHIELD MODULE IMPORTS
# ==========================================

from phishing_detector import detect_phishing

from hybrid_engine import detect_threat, features

from database import (
    create_database,
    save_alert,
    get_alerts,
    get_statistics,
    create_users_table,
    get_user,
    get_daily_activity
)

from auth import (
    verify_password,
    create_token,
    verify_token
)

from rule_engine import (
    detect_brute_force,
    detect_port_scan,
    detect_dos
)

from log_upload import parse_csv

from file_analyzer import analyze_file

from threat_intelligence import check_reputation

from prevention_engine import (
    create_blocklist,
    block_ip,
    unblock_ip,
    get_blocklist,
    get_prevention_history
)

from auto_response import automatic_response


# ==========================================
# APPLICATION INITIALIZATION
# ==========================================

app = FastAPI(
    title="AI-Powered CyberShield",
    description="Intelligent Threat Detection and Response System",
    version="1.0.0"
)

create_database()

create_users_table()

create_blocklist()

auto_response_enabled = False


# ==========================================
# REQUEST MODELS
# ==========================================

class URLRequest(BaseModel):

    url: str = Field(
        min_length=1,
        max_length=4096
    )


class NetworkRequest(BaseModel):

    network_data: list[int | float | str]


class LoginRequest(BaseModel):

    username: str = Field(
        min_length=1,
        max_length=100
    )

    password: str = Field(
        min_length=1,
        max_length=256
    )


class LoginLog(BaseModel):

    ip: str

    status: Literal["failed", "success"]

    timestamp: datetime


class PortLog(BaseModel):

    source_ip: str

    destination_ip: str

    destination_port: int = Field(
        ge=1,
        le=65535
    )


class TrafficLog(BaseModel):

    source_ip: str

    destination_ip: str

    packet_count: int = Field(ge=0)


class BruteForceRequest(BaseModel):

    logs: list[LoginLog] = Field(
        min_length=1,
        max_length=1000
    )


class PortScanRequest(BaseModel):

    logs: list[PortLog] = Field(
        min_length=1,
        max_length=1000
    )


class DoSRequest(BaseModel):

    logs: list[TrafficLog] = Field(
        min_length=1,
        max_length=1000
    )


class ReputationRequest(BaseModel):

    indicator: str = Field(
        min_length=1,
        max_length=253
    )

    indicator_type: Literal[
        "ip",
        "domain",
        "hash"
    ]


class BlockRequest(BaseModel):

    ip: str = Field(
        min_length=1,
        max_length=45
    )

    reason: str = Field(
        min_length=1,
        max_length=250
    )


class UnblockRequest(BaseModel):

    ip: str = Field(
        min_length=1,
        max_length=45
    )


class AutoResponseSettings(BaseModel):

    enabled: bool


# ==========================================
# AUTHENTICATION HELPER
# ==========================================

def require_login(request: Request):

    token = request.cookies.get("access_token")
    username = verify_token(token) if token else None

    if not username or not get_user(username):
        raise HTTPException(
            status_code=401,
            detail="Login required"
        )

    return username


# ==========================================
# IP VALIDATION
# ==========================================

def validate_ips(logs):

    try:

        for log in logs:

            for key in [
                "ip",
                "source_ip",
                "destination_ip"
            ]:

                if key in log:

                    ip_address(log[key])

    except ValueError:

        raise HTTPException(
            status_code=400,
            detail="Invalid IP address"
        )


# ==========================================
# LOGIN AND AUTHENTICATION
# ==========================================

@app.get("/login")
def login_page():

    return FileResponse("static/login.html")


@app.post("/login")
def login(data: LoginRequest):

    user = get_user(data.username)

    if not user or not verify_password(
        data.password,
        user["password_hash"]
    ):

        raise HTTPException(
            status_code=401,
            detail="Invalid credentials"
        )

    token = create_token(user["username"])

    response = RedirectResponse(
        "/dashboard",
        status_code=303
    )

    response.set_cookie(

        key="access_token",

        value=token,

        httponly=True,

        secure=os.getenv("CYBERSHIELD_HTTPS") == "1",

        samesite="strict",

        max_age=3600

    )

    return response


@app.post("/logout")
def logout():

    response = RedirectResponse(
        "/login",
        status_code=303
    )

    response.delete_cookie("access_token")

    return response


# ==========================================
# HOME AND DASHBOARD
# ==========================================

@app.get("/")
def home():

    return RedirectResponse("/dashboard")


@app.get("/health")
def health():

    return {
        "status": "healthy"
    }


@app.get("/dashboard")
def dashboard(request: Request):

    token = request.cookies.get("access_token")

    if not token or not verify_token(token):

        return RedirectResponse("/login")

    return FileResponse("templates/index.html")


# ==========================================
# PHISHING DETECTION
# ==========================================

@app.post("/detect/phishing")
def phishing_detection(
    request: URLRequest,
    user=Depends(require_login)
):

    from input_validator import validate_url

    try:

        url = request.url.strip()

        validate_url(url)

        result = detect_phishing(url)

    except ValueError as error:

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    save_alert(
        "Phishing",
        result["prediction"],
        {
            "phishing_probability":
                result["phishing_probability"]
        }
    )

    return result


# ==========================================
# BRUTE FORCE DETECTION
# ==========================================

@app.post("/detect/brute-force")
def brute_force_api(
    request: BruteForceRequest,
    user=Depends(require_login)
):

    logs = [

        log.model_dump(mode="json")

        for log in request.logs

    ]

    validate_ips(logs)

    try:

        result = detect_brute_force(logs)

    except (ValueError, TypeError):

        raise HTTPException(
            status_code=400,
            detail="Invalid or inconsistent timestamps"
        )

    result["automatic_response"] = automatic_response(

        result["alerts"],

        enabled=auto_response_enabled

    )

    save_alert(

        "Brute Force",

        result["prediction"],

        {
            "total_alerts": result["total_alerts"]
        }

    )

    return result


# ==========================================
# PORT SCAN DETECTION
# ==========================================

@app.post("/detect/port-scan")
def port_scan_api(
    request: PortScanRequest,
    user=Depends(require_login)
):

    logs = [

        log.model_dump()

        for log in request.logs

    ]

    validate_ips(logs)

    result = detect_port_scan(logs)

    save_alert(

        "Port Scan",

        result["prediction"],

        {
            "total_alerts": result["total_alerts"]
        }

    )

    return result


# ==========================================
# DOS DETECTION
# ==========================================

@app.post("/detect/dos")
def dos_api(
    request: DoSRequest,
    user=Depends(require_login)
):

    logs = [

        log.model_dump()

        for log in request.logs

    ]

    validate_ips(logs)

    result = detect_dos(logs)

    result["automatic_response"] = automatic_response(

        result["alerts"],

        enabled=auto_response_enabled

    )

    save_alert(

        "DoS",

        result["prediction"],

        {
            "total_alerts": result["total_alerts"]
        }

    )

    return result


# ==========================================
# CSV LOG ANALYZER
# ==========================================

@app.post("/upload/logs")
async def upload_logs(

    detection_type: str = Form(...),

    file: UploadFile = File(...),

    user=Depends(require_login)

):

    try:

        if detection_type not in [

            "brute-force",
            "port-scan",
            "dos"

        ]:

            raise HTTPException(
                status_code=400,
                detail="Invalid detection type"
            )

        if not (file.filename or "").lower().endswith(".csv"):

            raise HTTPException(
                status_code=400,
                detail="Only CSV files are allowed"
            )

        content = await file.read(
            1024 * 1024 + 1
        )

        logs = parse_csv(content)

        if detection_type == "brute-force":

            result = brute_force_api(

                BruteForceRequest(logs=logs),

                user

            )

        elif detection_type == "port-scan":

            result = port_scan_api(

                PortScanRequest(logs=logs),

                user

            )

        else:

            result = dos_api(

                DoSRequest(logs=logs),

                user

            )

        return {

            "filename": file.filename,

            "detection_type": detection_type,

            "result": result

        }

    except ValidationError:

        raise HTTPException(
            status_code=400,
            detail="Invalid CSV columns or values"
        )

    except ValueError as error:

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )

    finally:

        await file.close()


# ==========================================
# SUSPICIOUS FILE ANALYZER
# ==========================================

@app.post("/detect/file")
async def file_detection(

    file: UploadFile = File(...),

    user=Depends(require_login)

):

    try:

        content = await file.read(
            5 * 1024 * 1024 + 1
        )

        if len(content) > 5 * 1024 * 1024:

            raise HTTPException(
                status_code=400,
                detail="Maximum file size is 5 MB"
            )

        if not content:

            raise HTTPException(
                status_code=400,
                detail="File is empty"
            )

        result = analyze_file(

            file.filename or "unknown",

            content

        )

        prediction = (

            "ATTACK"

            if result["prediction"] == "SUSPICIOUS"

            else "NORMAL"

        )

        save_alert(

            "Suspicious File",

            prediction,

            {

                "risk_score": result["risk_score"],

                "risk_level": result["risk_level"],

                "sha256": result["sha256"]

            }

        )

        return result

    finally:

        await file.close()


# ==========================================
# THREAT INTELLIGENCE
# ==========================================

@app.post("/detect/reputation")
def reputation_detection(

    request: ReputationRequest,

    user=Depends(require_login)

):

    try:

        return check_reputation(

            request.indicator,

            request.indicator_type

        )

    except ValueError as error:

        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


# ==========================================
# ALERT HISTORY AND STATISTICS
# ==========================================

@app.get("/alerts")
def alert_history(user=Depends(require_login)):

    return get_alerts()


@app.get("/statistics")
def statistics(user=Depends(require_login)):

    return get_statistics()


@app.get("/analytics/daily")
def daily_activity_api(user=Depends(require_login)):

    return get_daily_activity()


# ==========================================
# THREAT PREVENTION
# ==========================================

@app.post("/prevention/block")
def block_ip_api(

    request: BlockRequest,

    user=Depends(require_login)

):

    try:

        return block_ip(

            request.ip,

            request.reason

        )

    except ValueError:

        raise HTTPException(
            status_code=400,
            detail="Invalid IP address"
        )


@app.post("/prevention/unblock")
def unblock_ip_api(

    request: UnblockRequest,

    user=Depends(require_login)

):

    try:

        return unblock_ip(request.ip)

    except ValueError:

        raise HTTPException(
            status_code=400,
            detail="Invalid IP address"
        )


@app.get("/prevention/blocklist")
def blocklist_api(user=Depends(require_login)):

    return get_blocklist()


@app.get("/prevention/history")
def prevention_history_api(user=Depends(require_login)):

    return get_prevention_history()


# ==========================================
# AUTOMATIC THREAT RESPONSE
# ==========================================

@app.get("/prevention/auto-response/status")
def auto_response_status(user=Depends(require_login)):

    return {

        "enabled": auto_response_enabled,

        "mode": "SIMULATION"

    }


@app.post("/prevention/auto-response/settings")
def update_auto_response(

    request: AutoResponseSettings,

    user=Depends(require_login)

):

    global auto_response_enabled

    auto_response_enabled = request.enabled

    return {

        "enabled": auto_response_enabled,

        "status": "SETTINGS_UPDATED",

        "mode": "SIMULATION"

    }


# ==========================================
# STATIC FRONTEND FILES
# ==========================================



@app.post("/detect/network")
def network_detection(
    request: NetworkRequest,
    user=Depends(require_login)
):

    data = request.network_data

    if len(data) != len(features):
        raise HTTPException(
            status_code=400,
            detail=f"Expected {len(features)} network features"
        )

    categorical = ["protocol_type", "service", "flag"]

    for name, value in zip(features, data):

        if name in categorical:

            if not isinstance(value, str):
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid categorical feature: {name}"
                )

        else:

            if not isinstance(value, (int, float)):
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid numeric feature: {name}"
                )

            if not math.isfinite(value):
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid numeric value: {name}"
                )

    result = detect_threat(data)

    save_alert(
        "Network Intrusion",
        result["prediction"],
        result
    )

    return result


app.mount(

    "/static",

    StaticFiles(directory="static"),

    name="static"

)
# VIRUSTOTAL THREAT INTELLIGENCE API

from virustotal_engine import check_virustotal


@app.post("/detect/virustotal")
def virustotal_detection(
    request: ReputationRequest,
    user=Depends(require_login)
):

    if os.getenv("CYBERSHIELD_DEMO_MODE") == "1":
        raise HTTPException(
            status_code=403,
            detail="VirusTotal is disabled in public demo mode."
        )

    result = check_virustotal(
        request.indicator,
        request.indicator_type
    )

    if "error" in result:

        raise HTTPException(
            status_code=400,
            detail=result["error"]
        )

    return result

# API SECURITY MIDDLEWARE

# API SECURITY MIDDLEWARE

from rate_limiter import rate_limiter
from fastapi.responses import JSONResponse


@app.middleware("http")
async def security_middleware(request: Request, call_next):

    client_ip = (
        request.client.host
        if request.client else "unknown"
    )

    path = request.url.path
    method = request.method

    # Request size protection
    if method in {"POST", "PUT", "PATCH", "DELETE"}:

        max_size = 6 * 1024 * 1024

        content_length = request.headers.get("content-length")

        if content_length is None:
            return JSONResponse(
                status_code=411,
                content={"detail": "Content-Length required"}
            )

        try:
            size = int(content_length)
            if size < 0:
                raise ValueError
        except ValueError:
            return JSONResponse(
                status_code=400,
                content={"detail": "Invalid Content-Length"}
            )

        if size > max_size:
            return JSONResponse(
                status_code=413,
                content={"detail": "Request too large"}
            )

    # Cross-site request protection
    if method in {"POST", "PUT", "PATCH", "DELETE"}:

        origin = request.headers.get("origin")

        if os.getenv("CYBERSHIELD_DEMO_MODE") == "1":

            allowed_origin = os.getenv(
                "CYBERSHIELD_ALLOWED_ORIGIN", ""
            ).rstrip("/")

            if not allowed_origin or origin != allowed_origin:
                return JSONResponse(
                    status_code=403,
                    content={"detail": "Origin not allowed"}
                )


    key = None
    limit = 0
    window = 60

    # Login protection

    if path == "/login" and method == "POST":

        key = f"login:{client_ip}"
        limit = 5

    # VirusTotal quota protection

    elif path == "/detect/virustotal" and method == "POST":

        token = request.cookies.get("access_token")

        username = verify_token(token) if token else None

        if username:
            key = "virustotal_global"
            limit = 4

    # File scanning protection

    elif path in ["/detect/file", "/upload/logs"]:

        key = f"upload:{client_ip}"
        limit = 5

    # General detection protection

    elif path.startswith("/detect/"):

        key = f"detection:{client_ip}"
        limit = 30

    # Rate limit checking

    if key and not rate_limiter.allow_request(
        key, limit, window
    ):

        response = JSONResponse(
            status_code=429,
            content={
                "detail": "Too many requests. Try again later."
            },
            headers={"Retry-After": "60"}
        )

    else:

        response = await call_next(request)

    # Security headers

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = "no-referrer"

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    return response




# ==========================================
# PUBLIC GUEST DEMO
# ==========================================

@app.get("/demo")
def guest_demo_page():
    return FileResponse("templates/demo.html")


@app.post("/detect/demo/phishing")
def guest_phishing(request: URLRequest):

    from input_validator import validate_url

    try:
        url = request.url.strip()
        validate_url(url)
        return detect_phishing(url)

    except ValueError as error:
        raise HTTPException(
            status_code=400,
            detail=str(error)
        )


@app.post("/detect/demo/brute-force")
def guest_brute_force(request: BruteForceRequest):

    logs = [
        log.model_dump(mode="json")
        for log in request.logs
    ]

    validate_ips(logs)

    try:
        return detect_brute_force(logs)

    except (ValueError, TypeError):
        raise HTTPException(
            status_code=400,
            detail="Invalid or inconsistent timestamps"
        )


@app.post("/detect/demo/port-scan")
def guest_port_scan(request: PortScanRequest):

    logs = [
        log.model_dump()
        for log in request.logs
    ]

    validate_ips(logs)

    return detect_port_scan(logs)


@app.post("/detect/demo/dos")
def guest_dos(request: DoSRequest):

    logs = [
        log.model_dump()
        for log in request.logs
    ]

    validate_ips(logs)

    return detect_dos(logs)


@app.post("/detect/demo/network")
def guest_network(request: NetworkRequest):

    data = request.network_data

    if len(data) != len(features):
        raise HTTPException(
            status_code=400,
            detail=f"Expected {len(features)} network features"
        )

    categorical = ["protocol_type", "service", "flag"]

    for name, value in zip(features, data):

        if name in categorical:

            if not isinstance(value, str) or len(value) > 100:
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid categorical feature: {name}"
                )

        else:

            if not isinstance(value, (int, float)):
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid numeric feature: {name}"
                )

            if not math.isfinite(value) or not 0 <= value <= 10**12:
                raise HTTPException(
                    status_code=400,
                    detail=f"Invalid numeric value: {name}"
                )

    return detect_threat(data)
