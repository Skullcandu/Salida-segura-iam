import base64
import csv
import json
import os
import re
import secrets
import string
import subprocess
import time
from datetime import datetime, date, timedelta
from functools import wraps
import requests
import urllib3
from dotenv import load_dotenv
from flask import Flask, render_template, request, jsonify, session, redirect, url_for, send_file

load_dotenv()

# Deshabilitar advertencias TLS solo si se usa certificado autofirmado en laboratorio local
if os.getenv("VW_VERIFY_SSL", "false").lower() != "true":
    urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

# Validación estricta de secretos obligatorios (sin contraseñas por defecto hardcodeadas)
SECRET_KEY = os.getenv("SECRET_KEY", "").strip()
ADMIN_USER = os.getenv("ADMIN_USER", "").strip()
ADMIN_PASS = os.getenv("ADMIN_PASS", "").strip()

if not SECRET_KEY or len(SECRET_KEY) < 32:
    raise RuntimeError("Seguridad: Configura SECRET_KEY (>= 32 caracteres) en el archivo .env antes de iniciar.")
if not ADMIN_USER or not ADMIN_PASS:
    raise RuntimeError("Seguridad: Configura ADMIN_USER y ADMIN_PASS en el archivo .env antes de iniciar.")

app.secret_key = SECRET_KEY
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.getenv("SESSION_COOKIE_SECURE", "false").lower() == "true",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)

WEBHOOK_OFFBOARD = os.getenv("RUNDECK_WEBHOOK_URL", "").strip()
WEBHOOK_CREATE = os.getenv("RUNDECK_CREATE_URL", "").strip()
WEBHOOK_REACTIVATE = os.getenv("RUNDECK_REACTIVATE_URL", "").strip()

VW_URL = os.getenv("VW_URL", "https://127.0.0.1").rstrip("/")
VW_ORG_ID = os.getenv("VW_ORG_ID", "").strip()
VW_VERIFY_SSL = os.getenv("VW_VERIFY_SSL", "false").lower() == "true"
BW_CLIENTID = os.getenv("BW_CLIENTID", "").strip()
BW_CLIENTSECRET = os.getenv("BW_CLIENTSECRET", "").strip()
BW_PASSWORD = os.getenv("BW_PASSWORD", "").strip()

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
CSV_FILE = os.path.join(BASE_DIR, "auditoria_iam.csv")
EMP_FILE = os.path.join(BASE_DIR, "empleados.json")

# Control anti fuerza bruta en /login (máx. 5 intentos fallidos cada 5 minutos por IP)
LOGIN_INTENTOS = {}
MAX_LOGIN_INTENTOS = 5
BLOQUEO_SEGUNDOS = 300

PLATAFORMAS_CATALOGO = [
    {"nombre": "WhatsApp Business", "categoria": "Atención y Pedidos", "criticidad": "Alta"},
    {"nombre": "Instagram Corporativo", "categoria": "Redes Sociales", "criticidad": "Media"},
    {"nombre": "Correo M365", "categoria": "Comunicación Interna", "criticidad": "Alta"},
    {"nombre": "Portal Bancario", "categoria": "Finanzas y Caja", "criticidad": "Crítica"},
    {"nombre": "Cámaras CCTV", "categoria": "Seguridad Física", "criticidad": "Alta"},
    {"nombre": "Control de Acceso", "categoria": "Infraestructura Local", "criticidad": "Alta"},
]

EMPLEADOS_INICIALES = []


def obtener_csrf_token():
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_hex(32)
    return session["csrf_token"]


@app.context_processor
def inyectar_seguridad_plantilla():
    return {
        "csrf_token": obtener_csrf_token(),
        "vw_url": VW_URL,
        "vw_org_id": VW_ORG_ID,
    }


@app.before_request
def proteger_csrf():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        token_sesion = session.get("csrf_token", "")
        token_req = (
            request.headers.get("X-CSRFToken")
            or request.form.get("csrf_token")
            or ((request.get_json(silent=True) or {}).get("csrf_token") if request.is_json else "")
        )
        if not token_sesion or not token_req or not secrets.compare_digest(token_sesion, str(token_req)):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Token CSRF inválido o sesión expirada. Recarga la página."}), 403
            return render_template("login.html", error="Solicitud rechazada por validación CSRF. Intenta nuevamente."), 403


@app.after_request
def agregar_cabeceras_seguridad(response):
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; "
        "frame-ancestors 'none';"
    )
    return response


def sanitizar_celda_csv(valor):
    texto = str(valor or "")
    if texto and texto[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + texto
    return texto


def validar_complejidad_password(pwd):
    if len(pwd) < 12 or len(pwd) > 64:
        return False
    if not re.match(r"^[a-zA-Z0-9!@#%._-]+$", pwd):
        return False
    tiene_mayus = any(c.isupper() for c in pwd)
    tiene_minus = any(c.islower() for c in pwd)
    tiene_num = any(c.isdigit() for c in pwd)
    tiene_simb = any(c in "!@#%._-" for c in pwd)
    return tiene_mayus and tiene_minus and tiene_num and tiene_simb


def calcular_estado_contrato(emp):
    if emp.get("estado") != "Activo":
        return {"tipo": emp.get("tipo_contrato", "Indefinido"), "dias_restantes": None, "etiqueta": "Inactivo", "nivel": "inactivo", "fecha_fin": emp.get("fecha_fin_contrato", "")}
    tipo = emp.get("tipo_contrato", "Indefinido")
    fecha_str = (emp.get("fecha_fin_contrato") or "").strip()
    if tipo == "Indefinido" or not fecha_str:
        return {"tipo": "Indefinido", "dias_restantes": None, "etiqueta": "Indefinido", "nivel": "indefinido", "fecha_fin": ""}
    try:
        fecha_fin = datetime.strptime(fecha_str, "%Y-%m-%d").date()
        delta = (fecha_fin - date.today()).days
        if delta < 0:
            return {"tipo": "Plazo Fijo", "dias_restantes": delta, "etiqueta": f"Vencido hace {abs(delta)}d", "nivel": "vencido", "fecha_fin": fecha_str}
        if delta == 0:
            return {"tipo": "Plazo Fijo", "dias_restantes": 0, "etiqueta": "Vence hoy", "nivel": "critico", "fecha_fin": fecha_str}
        if delta <= 7:
            return {"tipo": "Plazo Fijo", "dias_restantes": delta, "etiqueta": f"Quedan {delta} día(s)", "nivel": "por_vencer", "fecha_fin": fecha_str}
        return {"tipo": "Plazo Fijo", "dias_restantes": delta, "etiqueta": f"Quedan {delta} días", "nivel": "vigente", "fecha_fin": fecha_str}
    except ValueError:
        return {"tipo": "Indefinido", "dias_restantes": None, "etiqueta": "Indefinido", "nivel": "indefinido", "fecha_fin": ""}


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if not session.get("logged_in"):
            if request.path.startswith("/api/"):
                return jsonify({"error": "Sesión expirada. Vuelve a iniciar sesión."}), 401
            return redirect(url_for("login"))
        return f(*args, **kwargs)
    return decorated


def cargar_empleados():
    if not os.path.exists(EMP_FILE):
        guardar_empleados(EMPLEADOS_INICIALES)
        return EMPLEADOS_INICIALES
    with open(EMP_FILE, mode="r", encoding="utf-8") as f:
        return json.load(f)


def guardar_empleados(lista):
    with open(EMP_FILE, mode="w", encoding="utf-8") as f:
        json.dump(lista, f, indent=2, ensure_ascii=False)


def leer_auditoria():
    if not os.path.exists(CSV_FILE):
        return []
    with open(CSV_FILE, mode="r", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def registrar_auditoria(usuario, accion, detalle, operador, origen, estado):
    existe = os.path.exists(CSV_FILE)
    with open(CSV_FILE, mode="a", newline="", encoding="utf-8") as f:
        campos = ["hora", "usuario", "accion", "detalle", "operador", "origen", "estado"]
        writer = csv.DictWriter(f, fieldnames=campos)
        if not existe:
            writer.writeheader()
        writer.writerow({
            "hora": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "usuario": sanitizar_celda_csv(usuario),
            "accion": sanitizar_celda_csv(accion),
            "detalle": sanitizar_celda_csv(detalle),
            "operador": sanitizar_celda_csv(operador),
            "origen": sanitizar_celda_csv(origen),
            "estado": sanitizar_celda_csv(estado),
        })


def generar_password_segura(longitud=16):
    mayus = string.ascii_uppercase
    minus = string.ascii_lowercase
    digitos = string.digits
    simbolos = "!@#$%&*_-"
    base = [
        secrets.choice(mayus),
        secrets.choice(minus),
        secrets.choice(digitos),
        secrets.choice(simbolos),
    ]
    alfabeto = mayus + minus + digitos + simbolos
    base += [secrets.choice(alfabeto) for _ in range(longitud - 4)]
    secrets.SystemRandom().shuffle(base)
    return "".join(base)


def vw_obtener_token_org():
    if not BW_CLIENTID or not BW_CLIENTSECRET:
        return None, "Falta configurar BW_CLIENTID y BW_CLIENTSECRET en .env."
    try:
        resp = requests.post(
            f"{VW_URL}/identity/connect/token",
            data={
                "grant_type": "client_credentials",
                "scope": "api",
                "client_id": BW_CLIENTID,
                "client_secret": BW_CLIENTSECRET,
                "deviceType": "10",
                "deviceIdentifier": "nexora-salidasegura-iam",
                "deviceName": "SalidaSegura",
            },
            verify=VW_VERIFY_SSL,
            timeout=6,
        )
        if resp.status_code == 200:
            return resp.json().get("access_token"), None
        return None, f"Vaultwarden OAuth respondió HTTP {resp.status_code}"
    except requests.exceptions.RequestException as exc:
        return None, f"Sin conexión con Vaultwarden: {exc}"


def vw_listar_miembros():
    token, err = vw_obtener_token_org()
    if err:
        return [], err
    try:
        resp = requests.get(
            f"{VW_URL}/api/organizations/{VW_ORG_ID}/users",
            headers={"Authorization": f"Bearer {token}"},
            verify=VW_VERIFY_SSL,
            timeout=6,
        )
        if resp.status_code == 200:
            data = resp.json()
            return data.get("data", data if isinstance(data, list) else []), None
        return [], f"Error consultando miembros (HTTP {resp.status_code})"
    except requests.exceptions.RequestException as exc:
        return [], str(exc)


KEYWORDS_COLECCION = {
    "WhatsApp Business": ["whatsapp", "atencion", "atención", "pedidos", "comercial", "ventas"],
    "Instagram Corporativo": ["instagram", "redes", "sociales", "marketing", "comercial"],
    "Correo M365": ["correo", "m365", "comunicacion", "comunicación", "oficina", "ti"],
    "Portal Bancario": ["banco", "bancario", "finanzas", "caja", "administracion", "administración"],
    "Cámaras CCTV": ["cctv", "camaras", "cámaras", "seguridad", "fisica", "física"],
    "Control de Acceso": ["acceso", "control", "seguridad", "infraestructura", "local"],
}


def vw_listar_colecciones(token):
    try:
        resp = requests.get(
            f"{VW_URL}/api/organizations/{VW_ORG_ID}/collections",
            headers={"Authorization": f"Bearer {token}"},
            verify=VW_VERIFY_SSL,
            timeout=6,
        )
        if resp.status_code == 200:
            data = resp.json()
            return data.get("data", data if isinstance(data, list) else [])
    except requests.exceptions.RequestException:
        pass
    return []


def vw_invitar_usuario(email, alcances=None, tipo_rol=2):
    token, err = vw_obtener_token_org()
    if err:
        return False, err

    colecciones_vw = vw_listar_colecciones(token)
    seleccionadas = {}
    for plat in (alcances or []):
        claves = KEYWORDS_COLECCION.get(plat, [plat.lower()])
        for col in colecciones_vw:
            col_id = col.get("id")
            col_name = (col.get("name") or "").lower()
            if col_id and any(k in col_name for k in claves):
                seleccionadas[col_id] = {
                    "id": col_id,
                    "readOnly": False,
                    "hidePasswords": False,
                    "manage": False,
                }

    payload = {
        "emails": [email],
        "type": int(tipo_rol),
        "accessAll": False,
        "collections": list(seleccionadas.values()),
        "groups": [],
    }
    try:
        resp = requests.post(
            f"{VW_URL}/api/organizations/{VW_ORG_ID}/users/invite",
            json=payload,
            headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
            verify=VW_VERIFY_SSL,
            timeout=8,
        )
        if resp.status_code in (200, 201, 204):
            n_cols = len(seleccionadas)
            extra = f" ({n_cols} colección(es) asignada(s))" if n_cols else ""
            return True, f"Invitado a Vaultwarden ({email}){extra}"
        return False, f"Vaultwarden rechazó invitación (HTTP {resp.status_code})"
    except requests.exceptions.RequestException as exc:
        return False, f"Error de red invitando a Vaultwarden: {exc}"


def vw_revocar_usuario(usuario, email_registrado=""):
    token, err = vw_obtener_token_org()
    if err:
        return False, err
    miembros, err_m = vw_listar_miembros()
    if err_m:
        return False, err_m

    objetivo = None
    email_ref = (email_registrado or "").lower()
    for m in miembros:
        email = (m.get("email") or "").lower()
        nombre = (m.get("name") or "").lower()
        if (email_ref and email == email_ref) or email == usuario or email.startswith(f"{usuario}@") or nombre == usuario:
            objetivo = m
            break

    if not objetivo:
        return True, "Sin cuenta asociada en organización Vaultwarden"

    member_id = objetivo.get("id")
    try:
        del_resp = requests.delete(
            f"{VW_URL}/api/organizations/{VW_ORG_ID}/users/{member_id}",
            headers={"Authorization": f"Bearer {token}"},
            verify=VW_VERIFY_SSL,
            timeout=6,
        )
        if del_resp.status_code in (200, 204):
            return True, f"Acceso revocado en Vaultwarden ({objetivo.get('email')})"
        return False, f"Vaultwarden rechazó revocación (HTTP {del_resp.status_code})"
    except requests.exceptions.RequestException as exc:
        return False, f"Error de red revocando en Vaultwarden: {exc}"


def bw_rotar_item(nombre_plataforma, nueva_clave):
    bw_bin = "/usr/local/bin/bw"
    if not os.path.exists(bw_bin):
        return False, "Bitwarden CLI no instalado en el servidor.", ""
    if not (BW_CLIENTID and BW_CLIENTSECRET and BW_PASSWORD):
        return False, "Clave generada localmente (falta BW_CLIENTID / BW_PASSWORD en .env para sincronizar bóveda).", ""

    env = os.environ.copy()
    env["HOME"] = os.path.expanduser("~")
    if not VW_VERIFY_SSL:
        env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0"
    env["BW_CLIENTID"] = BW_CLIENTID
    env["BW_CLIENTSECRET"] = BW_CLIENTSECRET
    env["BW_PASSWORD"] = BW_PASSWORD

    try:
        status_out = subprocess.check_output([bw_bin, "status"], env=env, text=True, timeout=10)
        status_json = json.loads(status_out)
        if status_json.get("status") == "unauthenticated":
            subprocess.run([bw_bin, "config", "server", VW_URL], env=env, check=True, timeout=10)
            subprocess.run([bw_bin, "login", "--apikey"], env=env, check=True, timeout=15)

        session_key = subprocess.check_output(
            [bw_bin, "unlock", "--passwordenv", "BW_PASSWORD", "--raw"],
            env=env,
            text=True,
            timeout=15,
        ).strip()

        subprocess.run([bw_bin, "sync", "--session", session_key], env=env, check=True, timeout=15)
        items_raw = subprocess.check_output(
            [bw_bin, "list", "items", "--search", nombre_plataforma, "--session", session_key],
            env=env,
            text=True,
            timeout=15,
        )
        items = json.loads(items_raw)
        item_objetivo = None
        for it in items:
            if it.get("name", "").strip().lower() == nombre_plataforma.strip().lower():
                item_objetivo = it
                break
        if not item_objetivo and items:
            item_objetivo = items[0]

        if not item_objetivo or "login" not in item_objetivo:
            return False, f"Ítem '{nombre_plataforma}' no encontrado en Vaultwarden; clave lista para crear/pegar.", ""

        clave_anterior = item_objetivo["login"].get("password", "")
        item_objetivo["login"]["password"] = nueva_clave
        encoded = base64.b64encode(json.dumps(item_objetivo).encode("utf-8")).decode("utf-8")
        subprocess.run(
            [bw_bin, "edit", "item", item_objetivo["id"], encoded, "--session", session_key],
            env=env,
            check=True,
            timeout=15,
        )
        subprocess.run([bw_bin, "sync", "--session", session_key], env=env, check=True, timeout=15)
        return True, f"Sincronizado en Vaultwarden ({item_objetivo.get('name')})", clave_anterior
    except Exception as exc:
        return False, f"Clave generada (aviso CLI: {exc})", ""


@app.route("/favicon.ico")
def favicon():
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><defs><linearGradient id="g" x1="15%" y1="85%" x2="85%" y2="15%"><stop offset="0%" stop-color="#2563eb"/><stop offset="55%" stop-color="#38bdf8"/><stop offset="100%" stop-color="#34d399"/></linearGradient></defs><rect x="6" y="6" width="88" height="88" rx="22" fill="#0d1b33" stroke="url(#g)" stroke-width="5"/><path d="M30 28 L50 20 L70 28" fill="none" stroke="url(#g)" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M30 35 L30 52 C 30 64 40 73 50 79 C 60 73 70 64 70 52 L 70 35" fill="none" stroke="url(#g)" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M37 61 L37 34 L63 61 L63 34" fill="none" stroke="url(#g)" stroke-width="9" stroke-linecap="round" stroke-linejoin="round"/><path d="M37 61 L37 34 L63 61 L63 34" fill="none" stroke="#0d1b33" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/></svg>', 200, {"Content-Type": "image/svg+xml"})


@app.route("/login", methods=["GET", "POST"])
def login():
    error = None
    ip_cliente = request.remote_addr or "desconocida"
    ahora = time.time()

    if request.method == "POST":
        registro = LOGIN_INTENTOS.get(ip_cliente, {"count": 0, "blocked_until": 0})
        if registro["blocked_until"] > ahora:
            restante = int(registro["blocked_until"] - ahora)
            registrar_auditoria("SISTEMA", "Bloqueo Fuerza Bruta", f"IP bloqueada: {ip_cliente}", "N/A", ip_cliente, "Denegado")
            return render_template("login.html", error=f"Demasiados intentos fallidos. Espera {restante}s."), 429

        user = request.form.get("username", "").strip()
        pwd = request.form.get("password", "").strip()

        user_ok = secrets.compare_digest(user, ADMIN_USER)
        pass_ok = secrets.compare_digest(pwd, ADMIN_PASS)

        if user_ok and pass_ok:
            LOGIN_INTENTOS.pop(ip_cliente, None)
            session.clear()
            session.permanent = True
            session["logged_in"] = True
            session["operator"] = user
            session["csrf_token"] = secrets.token_hex(32)
            registrar_auditoria(user, "Inicio Sesión", "Acceso exitoso al panel IAM", user, ip_cliente, "OK")
            return redirect(url_for("index"))

        registro["count"] += 1
        if registro["count"] >= MAX_LOGIN_INTENTOS:
            registro["blocked_until"] = ahora + BLOQUEO_SEGUNDOS
            registro["count"] = 0
        LOGIN_INTENTOS[ip_cliente] = registro
        registrar_auditoria(user or "desconocido", "Intento Fallido", "Credenciales incorrectas en login", "N/A", ip_cliente, "Denegado")
        error = "Credenciales incorrectas. Acceso denegado."

    return render_template("login.html", error=error)


@app.route("/logout", methods=["POST", "GET"])
def logout():
    op = session.get("operator")
    if op:
        registrar_auditoria(op, "Cierre Sesión", "Salida segura del operador", op, request.remote_addr, "OK")
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    empleados = cargar_empleados()
    logs = list(reversed(leer_auditoria()))
    contratos_alerta = []
    for e in empleados:
        info_c = calcular_estado_contrato(e)
        e["contrato_info"] = info_c
        if e.get("estado") == "Activo" and info_c["nivel"] in ("vencido", "critico", "por_vencer"):
            contratos_alerta.append(e)

    activos = sum(1 for e in empleados if e["estado"] == "Activo")
    desvinculados = sum(1 for e in empleados if e["estado"] != "Activo")
    pendientes_lista = []
    for e in empleados:
        for p in e.get("pendientes_manuales", []):
            pendientes_lista.append({
                "usuario": e["usuario"],
                "nombre": e["nombre"],
                "departamento": e["departamento"],
                "plataforma": p
            })

    plataformas_uso = {}
    for e in empleados:
        if e["estado"] == "Activo":
            for p in e.get("alcance_externo", []):
                plataformas_uso[p] = plataformas_uso.get(p, 0) + 1

    ultimas_rotaciones = {}
    for l in logs:
        if "Rotación" in l.get("accion", "") or "Revocación Manual" in l.get("accion", ""):
            det = l.get("detalle", "")
            for cat in PLATAFORMAS_CATALOGO:
                if cat["nombre"] in det and cat["nombre"] not in ultimas_rotaciones:
                    ultimas_rotaciones[cat["nombre"]] = l.get("hora", "Reciente")

    miembros_vw, vw_err = vw_listar_miembros()
    vault_status = {
        "conectado": vw_err is None,
        "mensaje": "API Organización Activa" if vw_err is None else vw_err,
        "miembros_count": len(miembros_vw),
        "cli_listo": bool(os.path.exists("/usr/local/bin/bw") and BW_CLIENTID and BW_PASSWORD),
    }

    return render_template(
        "index.html",
        operator=session.get("operator"),
        empleados=empleados,
        logs=logs,
        pendientes_lista=pendientes_lista,
        contratos_alerta=contratos_alerta,
        catalogo_plataformas=PLATAFORMAS_CATALOGO,
        ultimas_rotaciones=ultimas_rotaciones,
        miembros_vw=miembros_vw,
        vault_status=vault_status,
        kpi={
            "activos": activos,
            "desvinculados": desvinculados,
            "pendientes": len(pendientes_lista),
            "total": len(empleados),
        },
        plataformas=plataformas_uso,
    )


@app.route("/exportar-csv")
@login_required
def exportar_csv():
    if not os.path.exists(CSV_FILE):
        registrar_auditoria("SISTEMA", "Exportación", "Inicialización de bitácora", session.get("operator"), request.remote_addr, "OK")
    return send_file(CSV_FILE, as_attachment=True, download_name="nexora_auditoria_iam.csv")


@app.route("/api/crear", methods=["POST"])
@login_required
def crear_usuario():
    if not WEBHOOK_CREATE or "PEGA_AQUI" in WEBHOOK_CREATE:
        return jsonify({"error": "Falta configurar RUNDECK_CREATE_URL en el archivo .env."}), 500

    data = request.get_json(silent=True) or {}
    usuario = data.get("usuario", "").strip().lower()
    nombre = data.get("nombre", "").strip()
    departamento = data.get("departamento", "").strip()
    email = data.get("email", "").strip().lower() or f"{usuario}@nexo.cybertech.com"
    password = data.get("password", "").strip()
    alcances = data.get("alcances", [])
    tipo_contrato = data.get("tipo_contrato", "Indefinido").strip()
    fecha_fin_contrato = data.get("fecha_fin_contrato", "").strip()

    if tipo_contrato == "Plazo Fijo":
        if not fecha_fin_contrato:
            return jsonify({"error": "Selecciona la fecha de término del contrato a plazo fijo."}), 400
        try:
            datetime.strptime(fecha_fin_contrato, "%Y-%m-%d")
        except ValueError:
            return jsonify({"error": "Formato de fecha inválido (usa AAAA-MM-DD)."}), 400
    else:
        tipo_contrato = "Indefinido"
        fecha_fin_contrato = ""

    if not usuario or not re.match(r"^[a-zA-Z0-9._-]{3,32}$", usuario):
        return jsonify({"error": "SamAccountName inválido (usa formato nombre.apellido, 3-32 caracteres)."}), 400
    if not nombre or not re.match(r"^[a-zA-Z0-9 áéíóúÁÉÍÓÚñÑ.-]{2,80}$", nombre):
        return jsonify({"error": "Nombre completo contiene caracteres no permitidos."}), 400
    if not departamento or not re.match(r"^[a-zA-Z0-9 áéíóúÁÉÍÓÚñÑ.-]{2,60}$", departamento):
        return jsonify({"error": "Departamento inválido."}), 400
    if not re.match(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", email):
        return jsonify({"error": "Formato de correo electrónico inválido."}), 400
    if not validar_complejidad_password(password):
        return jsonify({"error": "La contraseña temporal debe tener al menos 12 caracteres, mayúsculas, minúsculas, número y símbolo."}), 400
    if usuario in password.lower():
        return jsonify({"error": "La contraseña no puede contener el nombre de usuario (política Active Directory)."}), 400

    catalogo_valido = {c["nombre"] for c in PLATAFORMAS_CATALOGO}
    alcances_filtrados = [a for a in alcances if a in catalogo_valido]

    payload = {
        "usuario": usuario,
        "nombre": nombre.replace(" ", "_"),
        "departamento": departamento.replace(" ", "_"),
        "password": password,
    }

    try:
        resp = requests.post(WEBHOOK_CREATE, json=payload, headers={"Content-Type": "application/json"}, timeout=10)
        if resp.status_code in (200, 202):
            vw_ok = False
            vw_msg = "Sin plataformas compartidas asignadas (solo dominio)"
            if alcances_filtrados:
                vw_ok, vw_msg = vw_invitar_usuario(email, alcances_filtrados)

            empleados = cargar_empleados()
            empleados = [e for e in empleados if e["usuario"] != usuario]
            empleados.append({
                "usuario": usuario,
                "nombre": nombre,
                "email": email,
                "departamento": departamento,
                "estado": "Activo",
                "tipo_contrato": tipo_contrato,
                "fecha_fin_contrato": fecha_fin_contrato,
                "alcance_externo": alcances_filtrados,
                "pendientes_manuales": []
            })
            guardar_empleados(empleados)
            registrar_auditoria(
                usuario,
                "Alta AD + VW" if vw_ok else "Alta AD",
                f"Depto: {departamento} | {vw_msg}",
                session.get("operator"),
                request.remote_addr,
                "Habilitado en AD + VW" if vw_ok else "Habilitado en AD"
            )
            return jsonify({"message": f"Usuario '{usuario}' creado en AD. {vw_msg}."})
        return jsonify({"error": f"Rundeck respondió HTTP {resp.status_code}."}), 502
    except requests.exceptions.RequestException as exc:
        return jsonify({"error": f"Error de red con Rundeck: {exc}"}), 500


@app.route("/api/desvincular", methods=["POST"])
@login_required
def desvincular():
    data = request.get_json(silent=True) or {}
    usuario = data.get("usuario", "").strip().lower()
    causal = data.get("causal", "Término de contrato").strip()

    if not usuario or not re.match(r"^[a-zA-Z0-9._-]{3,32}$", usuario):
        return jsonify({"error": "Identificador inválido."}), 400

    causal_limpia = re.sub(r"[^a-zA-Z0-9._-]", "_", causal)

    try:
        resp = requests.post(
            WEBHOOK_OFFBOARD,
            json={"usuario": usuario, "causal": causal_limpia},
            headers={"Content-Type": "application/json"},
            timeout=10,
        )
        if resp.status_code in (200, 202):
            empleados = cargar_empleados()
            email_reg = next((e.get("email", "") for e in empleados if e["usuario"] == usuario), "")
            vw_ok, vw_msg = vw_revocar_usuario(usuario, email_reg)
            tareas_manuales = []
            encontrado = False
            for emp in empleados:
                if emp["usuario"] == usuario:
                    emp["estado"] = "Desvinculado"
                    tareas_manuales = list(emp.get("alcance_externo", []))
                    emp["pendientes_manuales"] = tareas_manuales
                    encontrado = True
                    break

            if not encontrado:
                empleados.append({
                    "usuario": usuario,
                    "nombre": usuario,
                    "departamento": "No catalogado",
                    "estado": "Desvinculado",
                    "alcance_externo": [],
                    "pendientes_manuales": []
                })

            guardar_empleados(empleados)
            registrar_auditoria(
                usuario,
                "Desvinculación",
                f"{causal} | {vw_msg}",
                session.get("operator"),
                request.remote_addr,
                "Revocado en AD + VW" if vw_ok else "Revocado en AD"
            )
            return jsonify({
                "message": f"Cuenta '{usuario}' bloqueada en Active Directory y grupos revocados.",
                "vaultwarden_status": vw_msg,
                "pendientes_manuales": tareas_manuales
            })
        return jsonify({"error": f"Rundeck rechazó la orden (HTTP {resp.status_code})."}), 502
    except requests.exceptions.RequestException as exc:
        return jsonify({"error": f"Error de conexión con Rundeck: {exc}"}), 500


@app.route("/api/reactivar", methods=["POST"])
@login_required
def reactivar():
    if not WEBHOOK_REACTIVATE or "PEGA_AQUI" in WEBHOOK_REACTIVATE:
        return jsonify({"error": "Falta configurar RUNDECK_REACTIVATE_URL en el archivo .env."}), 500

    data = request.get_json(silent=True) or {}
    usuario = data.get("usuario", "").strip().lower()

    if not usuario or not re.match(r"^[a-zA-Z0-9._-]{3,32}$", usuario):
        return jsonify({"error": "Identificador inválido."}), 400

    try:
        resp = requests.post(WEBHOOK_REACTIVATE, json={"usuario": usuario}, headers={"Content-Type": "application/json"}, timeout=10)
        if resp.status_code in (200, 202):
            empleados = cargar_empleados()
            for emp in empleados:
                if emp["usuario"] == usuario:
                    emp["estado"] = "Activo"
                    emp["pendientes_manuales"] = []
                    break
            guardar_empleados(empleados)
            registrar_auditoria(usuario, "Reactivación", "Habilitación de prueba/reingreso", session.get("operator"), request.remote_addr, "Habilitado en AD")
            return jsonify({"message": f"Cuenta '{usuario}' reactivada en Active Directory."})
        return jsonify({"error": f"Rundeck respondió HTTP {resp.status_code}."}), 502
    except requests.exceptions.RequestException as exc:
        return jsonify({"error": f"Error de red con Rundeck: {exc}"}), 500


@app.route("/api/vault/rotar-clave", methods=["POST"])
@login_required
def rotar_clave_vault():
    data = request.get_json(silent=True) or {}
    plataforma = data.get("plataforma", "").strip()
    usuario_afectado = data.get("usuario", "").strip().lower()

    catalogo_valido = {c["nombre"] for c in PLATAFORMAS_CATALOGO}
    if not plataforma or plataforma not in catalogo_valido:
        return jsonify({"error": "Plataforma no válida dentro del catálogo corporativo."}), 400

    nueva_clave = generar_password_segura(16)
    sincronizado, detalle_vw, clave_anterior = bw_rotar_item(plataforma, nueva_clave)

    sujeto = usuario_afectado if usuario_afectado else "BÓVEDA-COMPARTIDA"
    registrar_auditoria(
        sujeto,
        "Rotación Vaultwarden",
        f"Recurso: {plataforma} | {detalle_vw}",
        session.get("operator"),
        request.remote_addr,
        "Sincronizado VW" if sincronizado else "Clave Generada"
    )

    return jsonify({
        "plataforma": plataforma,
        "clave_anterior": clave_anterior,
        "nueva_clave": nueva_clave,
        "sincronizado": sincronizado,
        "detalle": detalle_vw
    })


@app.route("/api/vault/invitar-miembro", methods=["POST"])
@login_required
def invitar_miembro_vault():
    data = request.get_json(silent=True) or {}
    email = data.get("email", "").strip().lower()
    try:
        tipo_rol = int(data.get("tipo_rol", 2))
    except (ValueError, TypeError):
        tipo_rol = 2
    alcances = data.get("alcances", [])

    if not re.match(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", email):
        return jsonify({"error": "Ingresa un correo electrónico válido."}), 400

    ok, msg = vw_invitar_usuario(email, alcances, tipo_rol)
    if ok:
        registrar_auditoria(email, "Invitación Vaultwarden", msg, session.get("operator"), request.remote_addr, "Invitado VW")
        return jsonify({"message": msg})
    return jsonify({"error": msg}), 502


@app.route("/api/vault/revocar-miembro", methods=["POST"])
@login_required
def revocar_miembro_vault():
    data = request.get_json(silent=True) or {}
    member_id = data.get("id", "").strip()
    email = data.get("email", "").strip()

    if not member_id or not re.match(r"^[a-fA-F0-9-]{36}$", member_id):
        return jsonify({"error": "ID de miembro inválido."}), 400

    token, err = vw_obtener_token_org()
    if err:
        return jsonify({"error": err}), 502

    try:
        resp = requests.delete(
            f"{VW_URL}/api/organizations/{VW_ORG_ID}/users/{member_id}",
            headers={"Authorization": f"Bearer {token}"},
            verify=VW_VERIFY_SSL,
            timeout=6,
        )
        if resp.status_code in (200, 204):
            registrar_auditoria(email or member_id, "Revocación Vaultwarden", "Expulsado de Organización VW", session.get("operator"), request.remote_addr, "Revocado en VW")
            return jsonify({"message": f"Acceso de '{email}' revocado en Vaultwarden."})
        return jsonify({"error": f"Vaultwarden respondió HTTP {resp.status_code}"}), 502
    except requests.exceptions.RequestException as exc:
        return jsonify({"error": str(exc)}), 500


@app.route("/api/eliminar-registro", methods=["POST"])
@login_required
def eliminar_registro():
    data = request.get_json(silent=True) or {}
    usuario = data.get("usuario", "").strip().lower()

    if not usuario or not re.match(r"^[a-zA-Z0-9._-]{3,32}$", usuario):
        return jsonify({"error": "Identificador inválido."}), 400

    empleados = cargar_empleados()
    objetivo = next((e for e in empleados if e["usuario"] == usuario), None)
    if not objetivo:
        return jsonify({"error": "El trabajador no existe en la nómina."}), 404
    if objetivo.get("estado") == "Activo":
        return jsonify({"error": "Debes desvincular al trabajador antes de quitarlo de la tabla."}), 400

    nuevos = [e for e in empleados if e["usuario"] != usuario]
    guardar_empleados(nuevos)
    registrar_auditoria(
        usuario,
        "Depuración Nómina",
        "Retirado de tabla operativa (historial conservado)",
        session.get("operator"),
        request.remote_addr,
        "Archivado",
    )
    return jsonify({"message": f"Registro de '{usuario}' quitado de la tabla operativa. Su historial sigue en Auditoría."})


@app.route("/api/renovar-contrato", methods=["POST"])
@login_required
def renovar_contrato():
    data = request.get_json(silent=True) or {}
    usuario = data.get("usuario", "").strip().lower()
    tipo_contrato = data.get("tipo_contrato", "Indefinido").strip()
    fecha_fin_contrato = data.get("fecha_fin_contrato", "").strip()

    if not usuario:
        return jsonify({"error": "Usuario inválido."}), 400

    if tipo_contrato == "Plazo Fijo":
        if not fecha_fin_contrato:
            return jsonify({"error": "Debes indicar la nueva fecha de término."}), 400
        try:
            datetime.strptime(fecha_fin_contrato, "%Y-%m-%d")
        except ValueError:
            return jsonify({"error": "Fecha inválida."}), 400
    else:
        tipo_contrato = "Indefinido"
        fecha_fin_contrato = ""

    empleados = cargar_empleados()
    encontrado = False
    for emp in empleados:
        if emp["usuario"] == usuario:
            emp["tipo_contrato"] = tipo_contrato
            emp["fecha_fin_contrato"] = fecha_fin_contrato
            encontrado = True
            break

    if not encontrado:
        return jsonify({"error": "Trabajador no encontrado."}), 404

    guardar_empleados(empleados)
    detalle = "Contrato pasado a Indefinido" if tipo_contrato == "Indefinido" else f"Plazo Fijo extendido hasta {fecha_fin_contrato}"
    registrar_auditoria(usuario, "Renovación Contrato", detalle, session.get("operator"), request.remote_addr, "Vigente")
    return jsonify({"message": f"Contrato de '{usuario}' actualizado: {detalle}."})


@app.route("/api/cerrar-pendiente", methods=["POST"])
@login_required
def cerrar_pendiente():
    data = request.get_json(silent=True) or {}
    usuario = data.get("usuario", "").strip().lower()
    plataforma = data.get("plataforma", "").strip()

    empleados = cargar_empleados()
    for emp in empleados:
        if emp["usuario"] == usuario:
            emp["pendientes_manuales"] = [p for p in emp.get("pendientes_manuales", []) if p != plataforma]
            break
    guardar_empleados(empleados)
    registrar_auditoria(usuario, "Cierre Verificado", f"Clave actualizada en plataforma: {plataforma}", session.get("operator"), request.remote_addr, "Completado")
    return jsonify({"message": f"Cierre de '{plataforma}' verificado y registrado en auditoría."})


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=False)
