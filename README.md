# Salida Segura — Automatización del Ciclo de Vida IAM para PYME

![Python](https://img.shields.io/badge/Python-3.10+-2563eb?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-Web%20IAM-0f172a?style=flat-square&logo=flask&logoColor=white)
![Active Directory](https://img.shields.io/badge/Windows%20Server-Active%20Directory-0284c7?style=flat-square&logo=windows&logoColor=white)
![Vaultwarden](https://img.shields.io/badge/Vaultwarden-Zero--Knowledge-059669?style=flat-square&logo=bitwarden&logoColor=white)
![Ley 21.719](https://img.shields.io/badge/Cumplimiento-Ley%20N°%2021.719-334155?style=flat-square)

**Salida Segura** (desarrollado bajo la iniciativa **Nexora CyberTech**) es una plataforma web de gestión del ciclo de vida de identidades digitales (**IAM**) diseñada para pequeñas y medianas empresas. Orquesta en un solo flujo el **Onboarding**, la activación bajo modelo **Zero-Knowledge** y el **Offboarding en 1 clic**, eliminando cuentas huérfanas y generando trazabilidad verificable conforme a la **Ley N° 21.719** sobre Protección de Datos Personales en Chile.

---

## Arquitectura del Sistema

![Arquitectura Salida Segura](docs/arquitectura.svg)

| Capa | Tecnología | Responsabilidad Técnica |
| :--- | :--- | :--- |
| **Panel de Control IAM** | Ubuntu Server + Python (Flask) | Gestión de nómina, vencimiento de contratos, generación criptográfica de claves y bitácora CSV. |
| **Directorio Corporativo** | Windows Server AD + Rundeck (WinRM) | Ejecución remota de PowerShell para altas, bloqueos inmediatos y estampa de causal legal en `Description`. |
| **Bóveda de Credenciales** | Vaultwarden (OAuth2 API + Bitwarden CLI) | Provisión por colecciones con mínimo privilegio, expulsión instantánea y rotación de claves compartidas. |

---

## Ciclo de Operaciones

1. **Onboarding Centralizado:** Desde un único formulario se crea la cuenta en Active Directory (`Enabled = True`) con su departamento y vigencia contractual (Indefinido o Plazo Fijo), mientras la API de Vaultwarden envía la invitación asignando únicamente las colecciones de su área.
2. **Activación Zero-Knowledge:** El trabajador acepta la invitación definiendo su propia clave maestra y el administrador valida su identidad en *Necesita confirmación*, asegurando que ningún operador conozca contraseñas personales.
3. **Offboarding en 1 Clic:** Al seleccionar la causal legal (*Término de contrato*, *Renuncia voluntaria*, *Despido* o *Fin de temporada*), el sistema deshabilita la cuenta en AD, registra fecha/hora/causal en el objeto del directorio y expulsa al usuario de Vaultwarden en simultáneo.
4. **Rotación Segura de Credenciales Compartidas:** Alerta automáticamente sobre las cuentas compartidas a las que el excolaborador tenía acceso (*WhatsApp Business*, *Instagram Corporativo*, *Cámaras CCTV*, *Portal Bancario*) para rotar sus claves dentro de la bóveda con ocultamiento automático tras 30 segundos.
5. **Auditoría y Respaldo Normativo:** Registra cada evento con sello de tiempo, operador, IP de origen y resultado, permitiendo descargar `nexora_auditoria_iam.csv` como evidencia ante auditorías.

---

## Resultados Cronometrados (Automatizado vs. Manual)

| Métrica Evaluada | Flujo Automatizado (`Salida Segura`) | Flujo Manual Tradicional (`dsa.msc` + Vault) |
| :--- | :--- | :--- |
| **Volumen de prueba** | **3 trabajadores** desvinculados en secuencia | **1 trabajador** desvinculado paso a paso |
| **Tiempo total cronometrado** | **37,8 segundos** (~12,6 s por usuario) | **2 minutos y 37,3 segundos** (157,3 s por usuario) |
| **Reducción de tiempo operativo** | **> 90 % más rápido** por baja ejecutada | Línea base manual |
| **Riesgo de cuentas huérfanas** | **Nulo** (revocación simultánea AD + Vaultwarden) | **Alto** (depende de revisión manual por plataforma) |
| **Integridad de bitácora** | **Automática** en CSV sanitizado con causal legal | Manual en planillas o notas sin control de integridad |

---

## Evidencia Visual del Laboratorio

| 1. Panel Ejecutivo e Integración | 2. Activación Zero-Knowledge (Vaultwarden) | 3. Offboarding en 1 Clic (37,8 s / 3 bajas) |
| :---: | :---: | :---: |
| ![Dashboard Salida Segura](docs/01-Dashboard.png) | ![Vaultwarden Zero-Knowledge](docs/02-Vault-zero-knowledge.png) | ![Offboarding Automatizado](docs/03-offboarding-37s.png) |

| 4. Rotación Segura de Claves Compartidas | 5. Bloqueo y Causal Legal en Active Directory | 6. Bitácora CSV (Ley N° 21.719) |
| :---: | :---: | :---: |
| ![Rotacion de Clave](docs/04-rotacion-clave.png) | ![PowerShell AD](docs/05-ad-powershell.png) | ![Auditoria CSV](docs/06-auditoria-csv.png) |
---

## Controles de Seguridad Implementados (AppSec)

* **Gestión Segura de Secretos:** Carga obligatoria de variables críticas (`SECRET_KEY`, credenciales administrativas, tokens de webhook y API keys) desde `.env`, entregando `.env.example` y `.gitignore` para evitar fugas en el repositorio.
* **Protección CSRF y Cabeceras HTTP:** Validación de `X-CSRFToken` en tiempo constante (`secrets.compare_digest`) en todas las peticiones mutadoras (`/login` y `/api/*`), cookies `HttpOnly` + `SameSite=Lax`, `Content-Security-Policy`, `X-Frame-Options: DENY` y `X-Content-Type-Options: nosniff`.
* **Mitigación de Fuerza Bruta:** Bloqueo temporal por dirección IP tras 5 intentos fallidos de inicio de sesión y registro de eventos denegados en auditoría.
* **Política de Contraseñas Alineada a AD:** Generación mediante `secrets.SystemRandom()` y validación mínima de 12 caracteres con complejidad (mayúsculas, minúsculas, dígitos y símbolos) sin incluir el `SamAccountName`.
* **Sanitización XSS y CSV Injection:** Escape de salida en el DOM (`escapeHtml`) y neutralización de caracteres de fórmula (`=`, `+`, `-`, `@`) al exportar reportes CSV.

---

## Documentación Operativa

* 📘 **[Manual Oficial de Operación y Uso (PDF)](docs/Manual_de_Uso_Salida_Segura_Nexora.pdf)** — Guía paso a paso de onboarding en Active Directory, activación Zero-Knowledge en Vaultwarden, offboarding en 1 clic, rotación de credenciales compartidas y auditoría Ley N° 21.719.

---

## Despliegue Local

```bash
# 1. Clonar el repositorio
git clone https://github.com/Skullcandu/salida-segura-iam.git
cd salida-segura-iam

# 2. Configurar variables de entorno
cp .env.example .env
# Editar .env con tus credenciales de Rundeck, Active Directory y Vaultwarden

# 3. Instalar dependencias y ejecutar
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
python3 app.py
```
