from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.responses import HTMLResponse
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded

from app.auth.router import router as auth_router
from app.rbac.router import router as rbac_router
from app.audit.router import router as audit_router
from app.middleware.security_headers import SecurityHeadersMiddleware
from app.middleware.rate_limiter import limiter
from app.config import get_settings

settings = get_settings()

app = FastAPI(
    title="IAM Cloud Security",
    description="Production-grade Identity and Access Management System",
    version="1.0.0",
    docs_url=None,      # disable default docs
    redoc_url=None,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)

app.add_middleware(SecurityHeadersMiddleware)
app.add_middleware(CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router,  prefix="/auth",  tags=["Authentication"])
app.include_router(rbac_router,  prefix="/rbac",  tags=["Roles and Permissions"])
app.include_router(audit_router, prefix="/audit", tags=["Audit Logs"])


@app.get("/health", tags=["System"])
async def health():
    return {"status": "ok", "service": "IAM Cloud Security"}


@app.get("/docs", include_in_schema=False)
async def custom_swagger():
    return HTMLResponse("""
<!DOCTYPE html>
<html>
<head>
  <title>IAM Cloud Security — API</title>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist/swagger-ui.css">
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }

    body {
      background: #0d1117;
      font-family: 'Segoe UI', system-ui, sans-serif;
      color: #e6edf3;
    }

    /* Top header bar */
    .topbar {
      background: linear-gradient(135deg, #1a1f2e 0%, #0d1117 100%);
      border-bottom: 1px solid #21262d;
      padding: 16px 32px;
      display: flex;
      align-items: center;
      gap: 16px;
      position: sticky;
      top: 0;
      z-index: 100;
    }

    .topbar-logo {
      width: 36px;
      height: 36px;
      background: linear-gradient(135deg, #238636, #2ea043);
      border-radius: 8px;
      display: flex;
      align-items: center;
      justify-content: center;
      font-size: 18px;
      font-weight: 700;
      color: white;
      flex-shrink: 0;
    }

    .topbar-title {
      font-size: 18px;
      font-weight: 600;
      color: #e6edf3;
    }

    .topbar-subtitle {
      font-size: 12px;
      color: #8b949e;
      margin-top: 2px;
    }

    .topbar-badge {
      margin-left: auto;
      background: #238636;
      color: #fff;
      font-size: 11px;
      font-weight: 600;
      padding: 4px 10px;
      border-radius: 20px;
      letter-spacing: 0.5px;
    }

    /* Stats bar */
    .statsbar {
      background: #161b22;
      border-bottom: 1px solid #21262d;
      padding: 12px 32px;
      display: flex;
      gap: 32px;
    }

    .stat {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .stat-value {
      font-size: 18px;
      font-weight: 700;
      color: #58a6ff;
    }

    .stat-label {
      font-size: 11px;
      color: #8b949e;
      text-transform: uppercase;
      letter-spacing: 0.5px;
    }

    /* Swagger container */
    #swagger-ui {
      max-width: 1200px;
      margin: 0 auto;
      padding: 24px 32px;
    }

    /* Override swagger dark theme */
    .swagger-ui { background: transparent !important; }

    .swagger-ui .info { margin: 0 0 24px 0; }

    .swagger-ui .info .title {
      color: #e6edf3 !important;
      font-size: 24px !important;
    }

    .swagger-ui .info p,
    .swagger-ui .info li,
    .swagger-ui .info table {
      color: #8b949e !important;
    }

    /* Operation blocks */
    .swagger-ui .opblock {
      background: #161b22 !important;
      border: 1px solid #21262d !important;
      border-radius: 8px !important;
      margin-bottom: 8px !important;
      box-shadow: none !important;
    }

    .swagger-ui .opblock:hover {
      border-color: #388bfd !important;
    }

    .swagger-ui .opblock .opblock-summary {
      border: none !important;
      padding: 12px 16px !important;
    }

    .swagger-ui .opblock .opblock-summary-method {
      border-radius: 6px !important;
      font-size: 12px !important;
      font-weight: 700 !important;
      min-width: 70px !important;
      text-align: center !important;
    }

    /* Method colors */
    .swagger-ui .opblock-get    { border-left: 3px solid #238636 !important; }
    .swagger-ui .opblock-post   { border-left: 3px solid #1f6feb !important; }
    .swagger-ui .opblock-put    { border-left: 3px solid #9a6700 !important; }
    .swagger-ui .opblock-delete { border-left: 3px solid #b91c1c !important; }

    .swagger-ui .opblock-get    .opblock-summary-method { background: #238636 !important; }
    .swagger-ui .opblock-post   .opblock-summary-method { background: #1f6feb !important; }
    .swagger-ui .opblock-put    .opblock-summary-method { background: #9a6700 !important; }
    .swagger-ui .opblock-delete .opblock-summary-method { background: #b91c1c !important; }

    .swagger-ui .opblock-summary-path {
      color: #e6edf3 !important;
      font-size: 14px !important;
      font-weight: 500 !important;
    }

    .swagger-ui .opblock-summary-description {
      color: #8b949e !important;
      font-size: 13px !important;
    }

    /* Tag sections */
    .swagger-ui .opblock-tag {
      color: #58a6ff !important;
      border-bottom: 1px solid #21262d !important;
      font-size: 16px !important;
      font-weight: 600 !important;
      padding: 12px 0 !important;
      margin: 24px 0 12px 0 !important;
    }

    .swagger-ui .opblock-tag:hover {
      background: transparent !important;
    }

    /* Expanded content */
    .swagger-ui .opblock-body {
      background: #0d1117 !important;
      border-top: 1px solid #21262d !important;
      padding: 16px !important;
    }

    /* Authorize button */
    .swagger-ui .btn.authorize {
      background: #238636 !important;
      border: 1px solid #2ea043 !important;
      color: #fff !important;
      border-radius: 6px !important;
      font-weight: 600 !important;
      padding: 8px 20px !important;
      font-size: 13px !important;
    }

    .swagger-ui .btn.authorize:hover {
      background: #2ea043 !important;
    }

    /* Try it out button */
    .swagger-ui .btn.try-out__btn {
      background: #1f6feb !important;
      border-color: #388bfd !important;
      color: #fff !important;
      border-radius: 6px !important;
      font-weight: 600 !important;
    }

    /* Execute button */
    .swagger-ui .btn.execute {
      background: #238636 !important;
      border-color: #2ea043 !important;
      color: #fff !important;
      border-radius: 6px !important;
      font-weight: 600 !important;
    }

    /* Input fields */
    .swagger-ui input,
    .swagger-ui textarea,
    .swagger-ui select {
      background: #0d1117 !important;
      border: 1px solid #30363d !important;
      color: #e6edf3 !important;
      border-radius: 6px !important;
    }

    .swagger-ui input:focus,
    .swagger-ui textarea:focus {
      border-color: #388bfd !important;
      outline: none !important;
      box-shadow: 0 0 0 3px rgba(56,139,253,0.15) !important;
    }

    /* Response section */
    .swagger-ui .responses-inner {
      background: #0d1117 !important;
    }

    .swagger-ui .response-col_status {
      color: #2ea043 !important;
      font-weight: 700 !important;
    }

    /* Code blocks */
    .swagger-ui .microlight,
    .swagger-ui pre {
      background: #161b22 !important;
      border: 1px solid #21262d !important;
      border-radius: 6px !important;
      color: #e6edf3 !important;
      font-size: 13px !important;
      padding: 12px !important;
    }

    /* Schema */
    .swagger-ui .model-box {
      background: #161b22 !important;
      border-radius: 6px !important;
    }

    .swagger-ui .model {
      color: #e6edf3 !important;
    }

    /* Labels and text */
    .swagger-ui label,
    .swagger-ui .parameter__name,
    .swagger-ui table thead tr th,
    .swagger-ui .col_header {
      color: #8b949e !important;
      font-size: 12px !important;
    }

    .swagger-ui .parameter__type {
      color: #58a6ff !important;
      font-size: 11px !important;
    }

    /* Modal */
    .swagger-ui .dialog-ux .modal-ux {
      background: #161b22 !important;
      border: 1px solid #30363d !important;
      border-radius: 12px !important;
    }

    .swagger-ui .dialog-ux .modal-ux-header {
      background: #0d1117 !important;
      border-bottom: 1px solid #21262d !important;
    }

    .swagger-ui .dialog-ux .modal-ux-header h3 {
      color: #e6edf3 !important;
    }

    /* Hide default topbar */
    .swagger-ui .topbar { display: none !important; }

    /* Info section */
    .swagger-ui .info hgroup.main { display: none; }

    /* Scrollbar */
    ::-webkit-scrollbar { width: 8px; }
    ::-webkit-scrollbar-track { background: #0d1117; }
    ::-webkit-scrollbar-thumb { background: #30363d; border-radius: 4px; }
    ::-webkit-scrollbar-thumb:hover { background: #8b949e; }
  </style>
</head>
<body>

<!-- Custom header -->
<div class="topbar">
  <div class="topbar-logo">🔐</div>
  <div>
    <div class="topbar-title">IAM Cloud Security</div>
    <div class="topbar-subtitle">Identity and Access Management API</div>
  </div>
  <div class="topbar-badge">v1.0.0 LIVE</div>
</div>

<!-- Stats bar -->
<div class="statsbar">
  <div class="stat">
    <div class="stat-value">14</div>
    <div class="stat-label">Endpoints</div>
  </div>
  <div class="stat">
    <div class="stat-value">15/15</div>
    <div class="stat-label">Tests passing</div>
  </div>
  <div class="stat">
    <div class="stat-value">JWT</div>
    <div class="stat-label">Auth method</div>
  </div>
  <div class="stat">
    <div class="stat-value">RBAC</div>
    <div class="stat-label">Authorization</div>
  </div>
  <div class="stat">
    <div class="stat-value">Argon2id</div>
    <div class="stat-label">Password hashing</div>
  </div>
  <div class="stat">
    <div class="stat-value">SHA-256</div>
    <div class="stat-label">Audit chain</div>
  </div>
</div>

<!-- Swagger UI -->
<div id="swagger-ui"></div>

<script src="https://unpkg.com/swagger-ui-dist/swagger-ui-bundle.js"></script>
<script>
  SwaggerUIBundle({
    url: "/openapi.json",
    dom_id: '#swagger-ui',
    presets: [SwaggerUIBundle.presets.apis, SwaggerUIBundle.SwaggerUIStandalonePreset],
    layout: "BaseLayout",
    deepLinking: true,
    defaultModelsExpandDepth: -1,
    defaultModelExpandDepth: 2,
    displayRequestDuration: true,
    filter: true,
    syntaxHighlight: { activated: true, theme: "monokai" },
    tryItOutEnabled: false,
  })
</script>
</body>
</html>
""")
