"""Core data types and the rule catalogue."""
from __future__ import annotations

from dataclasses import asdict, dataclass

SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3}


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str  # low | medium | high
    owasp: str
    fix: str


RULES: dict[str, Rule] = {r.id: r for r in [
    Rule("DRF001", "Endpoint explicitly allows anonymous access (AllowAny or empty permission_classes)", "medium",
         "API2:2023 Broken Authentication",
         "Confirm the endpoint is meant to be public. Otherwise use IsAuthenticated "
         "or a custom permission class."),
    Rule("DRF002", "Endpoint has no permission_classes and the effective default is AllowAny", "high",
         "API5:2023 Broken Function Level Authorization",
         "Set REST_FRAMEWORK['DEFAULT_PERMISSION_CLASSES'] = ['rest_framework.permissions.IsAuthenticated'] "
         "or add permission_classes to this view."),
    Rule("DRF003", "ModelSerializer exposes all model fields (fields = '__all__')", "medium",
         "API3:2023 Broken Object Property Level Authorization",
         "List the fields explicitly and mark server-controlled fields in read_only_fields "
         "(e.g. owner, is_staff, balance)."),
    Rule("DRF004", "ModelSerializer uses exclude (new model fields become exposed automatically)", "low",
         "API3:2023 Broken Object Property Level Authorization",
         "Prefer an explicit fields list so new model fields are never exposed by accident."),
    Rule("DRF005", "Object endpoint is not scoped to the requesting user (possible BOLA)", "medium",
         "API1:2023 Broken Object Level Authorization",
         "Override get_queryset() to filter by request.user (e.g. Model.objects.filter(owner=self.request.user)) "
         "or add an object-level permission class with has_object_permission()."),
    Rule("DRF006", "No throttling configured for the API", "low",
         "API4:2023 Unrestricted Resource Consumption",
         "Set REST_FRAMEWORK['DEFAULT_THROTTLE_CLASSES'] and DEFAULT_THROTTLE_RATES "
         "(e.g. AnonRateThrottle / UserRateThrottle)."),
    Rule("DRF007", "Authentication endpoint without throttling (brute force possible)", "medium",
         "API4:2023 Unrestricted Resource Consumption",
         "Add throttle_classes to login/register/password/token views (e.g. a ScopedRateThrottle with a low rate) "
         "or set REST_FRAMEWORK['DEFAULT_THROTTLE_CLASSES']."),
    Rule("DJ001", "DEBUG = True hardcoded in a non-development settings file", "medium",
         "API8:2023 Security Misconfiguration",
         "Read DEBUG from the environment, e.g. DEBUG = os.environ.get('DJANGO_DEBUG') == '1'."),
    Rule("DJ002", "CORS allows every origin", "medium",
         "API8:2023 Security Misconfiguration",
         "Replace CORS_ALLOW_ALL_ORIGINS with CORS_ALLOWED_ORIGINS = ['https://your-frontend.example']."),
    Rule("DJ003", "ALLOWED_HOSTS contains '*'", "medium",
         "API8:2023 Security Misconfiguration",
         "List the real host names, e.g. ALLOWED_HOSTS = ['api.example.com']."),
    Rule("DJ004", "SECRET_KEY is hardcoded or has a hardcoded fallback", "high",
         "API8:2023 Security Misconfiguration",
         "Load SECRET_KEY from the environment without a default, e.g. SECRET_KEY = os.environ['DJANGO_SECRET_KEY'], "
         "and rotate the leaked key."),
    Rule("DJ005", "CsrfViewMiddleware is missing from MIDDLEWARE", "high",
         "API8:2023 Security Misconfiguration",
         "Add 'django.middleware.csrf.CsrfViewMiddleware' to MIDDLEWARE."),
    Rule("DJ006", "View is exempt from CSRF protection (csrf_exempt)", "medium",
         "API8:2023 Security Misconfiguration",
         "Remove csrf_exempt. For token-only APIs use DRF TokenAuthentication/JWT instead of disabling CSRF."),
]}


@dataclass
class Finding:
    rule_id: str
    path: str      # relative, posix style
    line: int
    message: str   # specific detail, e.g. the view name
    confidence: str = "high"  # high | low

    @property
    def rule(self) -> Rule:
        return RULES[self.rule_id]

    @property
    def severity(self) -> str:
        return self.rule.severity

    def to_dict(self) -> dict:
        d = asdict(self)
        d.update(severity=self.severity, title=self.rule.title, owasp=self.rule.owasp, fix=self.rule.fix)
        return d
