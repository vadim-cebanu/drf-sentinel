import json
import textwrap
from pathlib import Path

import pytest

from drf_sentinel.cli import main
from drf_sentinel.engine import Options, scan


def make(root: Path, files: dict[str, str]) -> Path:
    for rel, code in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(code).lstrip(), encoding="utf-8")
    return root


def ids(root: Path, **kw) -> list[str]:
    return [f.rule_id for f in scan(root, Options(**kw)).findings]


SECURE_SETTINGS = """
    import os
    SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
    DEBUG = os.environ.get("DJANGO_DEBUG") == "1"
    ALLOWED_HOSTS = ["api.example.com"]
    MIDDLEWARE = [
        "django.middleware.security.SecurityMiddleware",
        "django.middleware.csrf.CsrfViewMiddleware",
    ]
    REST_FRAMEWORK = {
        "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
        "DEFAULT_THROTTLE_CLASSES": ["rest_framework.throttling.UserRateThrottle"],
    }
"""


# ------------------------------------------------------------------ views
def test_drf_default_allowany_flags_view_and_missing_throttle(tmp_path):
    make(tmp_path, {
        "proj/settings.py": "SECRET_KEY = __import__('os').environ['K']\n",
        "app/views.py": """
            from rest_framework.views import APIView
            class Orders(APIView):
                def get(self, request): ...
        """,
    })
    found = ids(tmp_path)
    assert "DRF002" in found
    assert "DRF006" in found


def test_secure_project_is_clean(tmp_path):
    make(tmp_path, {
        "proj/settings.py": SECURE_SETTINGS,
        "app/views.py": """
            from rest_framework import viewsets
            from .models import Order
            class OrderViewSet(viewsets.ModelViewSet):
                serializer_class = None
                def get_queryset(self):
                    return Order.objects.filter(owner=self.request.user)
        """,
        "app/serializers.py": """
            from rest_framework import serializers
            class OrderSerializer(serializers.ModelSerializer):
                class Meta:
                    model = None
                    fields = ["id", "total"]
                    read_only_fields = ["id"]
        """,
    })
    assert ids(tmp_path) == []


def test_bola_on_writable_viewset(tmp_path):
    make(tmp_path, {
        "proj/settings.py": SECURE_SETTINGS,
        "app/views.py": """
            from rest_framework import viewsets
            from .models import Order
            class OrderViewSet(viewsets.ModelViewSet):
                queryset = Order.objects.all()
        """,
    })
    res = scan(tmp_path, Options())
    assert [f.rule_id for f in res.findings] == ["DRF005"]
    assert res.findings[0].confidence == "high"
    assert "Order objects" in res.findings[0].message


def test_bola_skipped_with_custom_object_permission(tmp_path):
    make(tmp_path, {
        "proj/settings.py": SECURE_SETTINGS,
        "app/views.py": """
            from rest_framework import viewsets, permissions
            from .models import Order
            class IsOwner(permissions.BasePermission):
                def has_object_permission(self, request, view, obj):
                    return obj.owner == request.user
            class OrderViewSet(viewsets.ModelViewSet):
                queryset = Order.objects.all()
                permission_classes = [permissions.IsAuthenticated, IsOwner]
        """,
    })
    assert ids(tmp_path) == []


def test_bola_skipped_with_composed_permission(tmp_path):
    make(tmp_path, {
        "proj/settings.py": SECURE_SETTINGS,
        "app/views.py": """
            from rest_framework import viewsets
            from rest_framework.permissions import IsAuthenticated
            from .perms import IsOwner
            from .models import Order
            class OrderViewSet(viewsets.ModelViewSet):
                queryset = Order.objects.all()
                permission_classes = [IsAuthenticated & IsOwner]
        """,
    })
    assert ids(tmp_path) == []


def test_readonly_bola_is_low_confidence_and_can_be_hidden(tmp_path):
    make(tmp_path, {
        "proj/settings.py": SECURE_SETTINGS,
        "app/views.py": """
            from rest_framework import viewsets
            from .models import Product
            class ProductViewSet(viewsets.ReadOnlyModelViewSet):
                queryset = Product.objects.all()
        """,
    })
    res = scan(tmp_path, Options())
    assert [(f.rule_id, f.confidence) for f in res.findings] == [("DRF005", "low")]
    assert ids(tmp_path, include_low_confidence=False) == []


def test_explicit_allowany_is_drf001_not_drf002(tmp_path):
    make(tmp_path, {
        "proj/settings.py": SECURE_SETTINGS,
        "app/views.py": """
            from rest_framework.generics import CreateAPIView
            from rest_framework.permissions import AllowAny
            class Register(CreateAPIView):
                permission_classes = (AllowAny,)
        """,
    })
    assert ids(tmp_path) == ["DRF001"]


def test_permissions_inherited_from_project_base_class(tmp_path):
    make(tmp_path, {
        "proj/settings.py": "SECRET_KEY = __import__('os').environ['K']\n"
                            "REST_FRAMEWORK = {'DEFAULT_THROTTLE_CLASSES': ['x.Y']}\n",
        "app/base.py": """
            from rest_framework.views import APIView
            from rest_framework.permissions import IsAuthenticated
            class SecureAPIView(APIView):
                permission_classes = [IsAuthenticated]
        """,
        "app/views.py": """
            from .base import SecureAPIView
            class Orders(SecureAPIView):
                def get(self, request): ...
        """,
    })
    assert ids(tmp_path) == []


def test_function_views(tmp_path):
    make(tmp_path, {
        "proj/settings.py": "REST_FRAMEWORK = {'DEFAULT_THROTTLE_CLASSES': ['x.Y']}\n",
        "app/views.py": """
            from rest_framework.decorators import api_view, permission_classes
            from rest_framework.permissions import IsAuthenticated, AllowAny

            @api_view(["GET"])
            def open_view(request): ...

            @api_view(["GET"])
            @permission_classes([IsAuthenticated])
            def closed_view(request): ...

            @api_view(["POST"])
            @permission_classes([AllowAny])
            def public_view(request): ...
        """,
    })
    res = scan(tmp_path, Options())
    got = sorted((f.rule_id, f.message.split("(")[0]) for f in res.findings)
    assert got == [("DRF001", "public_view"), ("DRF002", "open_view")]


def test_dynamic_rest_framework_is_not_guessed(tmp_path):
    make(tmp_path, {
        "proj/settings.py": """
            REST_FRAMEWORK = {}
            REST_FRAMEWORK["DEFAULT_PERMISSION_CLASSES"] = ["rest_framework.permissions.IsAuthenticated"]
        """,
        "app/views.py": """
            from rest_framework.views import APIView
            class Orders(APIView):
                pass
        """,
    })
    assert "DRF002" not in ids(tmp_path)
    assert "DRF006" not in ids(tmp_path)


def test_no_settings_found_means_no_permission_guess(tmp_path):
    make(tmp_path, {"app/views.py": """
        from rest_framework.views import APIView
        class Orders(APIView):
            pass
    """})
    assert ids(tmp_path) == []


# ------------------------------------------------------------ serializers
def test_serializer_rules(tmp_path):
    make(tmp_path, {"app/serializers.py": """
        from rest_framework import serializers
        class A(serializers.ModelSerializer):
            class Meta:
                model = None
                fields = "__all__"
        class B(serializers.HyperlinkedModelSerializer):
            class Meta:
                model = None
                exclude = ["password"]
        class C(serializers.Serializer):
            class Meta:
                fields = "__all__"
    """})
    assert sorted(ids(tmp_path)) == ["DRF003", "DRF004"]


# --------------------------------------------------------------- settings
def test_settings_rules(tmp_path):
    make(tmp_path, {"proj/settings.py": """
        import os
        SECRET_KEY = "django-insecure-abc"
        DEBUG = True
        ALLOWED_HOSTS = ["*"]
        CORS_ALLOW_ALL_ORIGINS = True
        CORS_ALLOW_CREDENTIALS = True
        MIDDLEWARE = ["django.middleware.security.SecurityMiddleware"]
        REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"]}
    """})
    res = scan(tmp_path, Options())
    assert sorted(f.rule_id for f in res.findings) == ["DJ001", "DJ002", "DJ003", "DJ004", "DJ005"]
    assert any("CORS_ALLOW_CREDENTIALS" in f.message for f in res.findings)


def test_secret_key_env_fallback(tmp_path):
    make(tmp_path, {"proj/settings.py": """
        import os
        SECRET_KEY = os.environ.get("DJANGO_SECRET_KEY", "dev-secret")
    """})
    assert ids(tmp_path) == ["DJ004"]


def test_dev_settings_package_is_not_flagged_for_debug(tmp_path):
    make(tmp_path, {
        "proj/settings/base.py": SECURE_SETTINGS,
        "proj/settings/dev.py": """
            from .base import *
            DEBUG = True
            ALLOWED_HOSTS = ["*"]
            MIDDLEWARE += ["debug_toolbar.middleware.DebugToolbarMiddleware"]
        """,
    })
    assert ids(tmp_path) == []


# ------------------------------------------------------------ csrf_exempt
def test_csrf_exempt(tmp_path):
    make(tmp_path, {
        "app/views.py": """
            from django.views.decorators.csrf import csrf_exempt
            from django.utils.decorators import method_decorator

            @csrf_exempt
            def hook(request): ...

            @method_decorator(csrf_exempt, name="dispatch")
            class V: ...
        """,
        "app/other.py": "from django.views.decorators.csrf import csrf_exempt\n",
    })
    res = scan(tmp_path, Options())
    assert [(f.rule_id, f.path) for f in res.findings] == [("DJ006", "app/views.py")] * 2


# ------------------------------------------------------------ suppression
def test_inline_suppression(tmp_path):
    make(tmp_path, {
        "proj/settings.py": SECURE_SETTINGS,
        "app/views.py": """
            from rest_framework.generics import CreateAPIView
            from rest_framework.permissions import AllowAny
            class Register(CreateAPIView):  # drf-sentinel: ignore[DRF001]
                permission_classes = [AllowAny]
            class Login(CreateAPIView):  # drf-sentinel: ignore[DRF003]
                permission_classes = [AllowAny]
        """,
    })
    res = scan(tmp_path, Options())
    assert [f.message for f in res.findings] == ["Login sets AllowAny"]
    assert res.suppressed == 1


def test_unparsable_file_is_skipped(tmp_path):
    make(tmp_path, {"app/broken.py": "def x(:\n", "app/serializers.py": """
        from rest_framework import serializers
        class A(serializers.ModelSerializer):
            class Meta:
                fields = "__all__"
    """})
    res = scan(tmp_path, Options())
    assert [f.rule_id for f in res.findings] == ["DRF003"]
    assert len(res.parse_errors) == 1


def test_migrations_and_venv_are_ignored(tmp_path):
    bad = 'SECRET_KEY = "x"\n'
    make(tmp_path, {".venv/lib/settings.py": bad, "app/migrations/settings.py": bad})
    assert ids(tmp_path) == []


def test_unknown_rule_in_disable_is_an_error(tmp_path):
    with pytest.raises(ValueError):
        scan(tmp_path, Options(disable=["NOPE1"]))


# -------------------------------------------------------------------- CLI
def test_cli_exit_codes_and_formats(tmp_path, capsys):
    make(tmp_path, {"proj/settings.py": 'SECRET_KEY = "hardcoded"\n'})
    assert main([str(tmp_path)]) == 1                       # high finding, default fail-on=high
    assert main([str(tmp_path), "--fail-on", "none"]) == 0
    assert main([str(tmp_path), "--disable", "DJ004"]) == 0
    capsys.readouterr()

    assert main([str(tmp_path), "--format", "sarif", "--fail-on", "none"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["version"] == "2.1.0"
    result = doc["runs"][0]["results"][0]
    assert result["ruleId"] == "DJ004" and result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "proj/settings.py"

    assert main([str(tmp_path), "--format", "json", "--fail-on", "none"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["findings"][0]["owasp"].startswith("API8")


def test_cli_reads_pyproject_config(tmp_path):
    make(tmp_path, {
        "pyproject.toml": '[tool.drf-sentinel]\ndisable = ["DJ004"]\nfail-on = "medium"\n',
        "proj/settings.py": 'SECRET_KEY = "hardcoded"\n',
    })
    assert main([str(tmp_path)]) == 0


def test_cli_bad_path(tmp_path):
    assert main([str(tmp_path / "missing")]) == 2


def test_cli_list_rules(capsys):
    assert main(["--list-rules"]) == 0
    assert "DRF005" in capsys.readouterr().out


# ------------------------------------------------- regressions (real repos)
def test_settings_detected_by_content_not_only_by_name(tmp_path):
    make(tmp_path, {
        "config/django/base.py": """
            INSTALLED_APPS = ["rest_framework"]
            REST_FRAMEWORK = {
                "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],
                "DEFAULT_THROTTLE_CLASSES": ["rest_framework.throttling.UserRateThrottle"],
            }
        """,
        "app/apis.py": """
            from rest_framework.views import APIView
            class UserListApi(APIView):
                pass
        """,
    })
    assert ids(tmp_path) == []


def test_test_files_skipped_by_default(tmp_path):
    make(tmp_path, {
        "proj/settings.py": SECURE_SETTINGS,
        "app/tests/test_api.py": 'SECRET_KEY = "x"\nINSTALLED_APPS = []\n',
        "app/test_views.py": """
            from rest_framework.permissions import AllowAny
            from rest_framework.views import APIView
            class Example(APIView):
                permission_classes = [AllowAny]
        """,
    })
    assert ids(tmp_path) == []
    assert ids(tmp_path, include_tests=True) == ["DRF001"]


def test_bola_with_request_user_check_is_low_confidence(tmp_path):
    make(tmp_path, {
        "proj/settings.py": SECURE_SETTINGS,
        "app/views.py": """
            from rest_framework import generics
            from .models import Comment
            class CommentDelete(generics.DestroyAPIView):
                queryset = Comment.objects.all()
                def destroy(self, request, pk=None):
                    c = Comment.objects.get(pk=pk)
                    if c.author != request.user:
                        raise PermissionError
                    c.delete()
        """,
    })
    res = scan(tmp_path, Options())
    assert [(f.rule_id, f.confidence) for f in res.findings] == [("DRF005", "low")]


def test_dev_settings_may_hardcode_secret_and_cors(tmp_path):
    make(tmp_path, {
        "proj/settings/base.py": SECURE_SETTINGS,
        "proj/settings/local.py": """
            from .base import *
            SECRET_KEY = "local-only"
            CORS_ALLOW_ALL_ORIGINS = True
        """,
    })
    assert ids(tmp_path) == []


def test_production_override_wins_over_base(tmp_path):
    make(tmp_path, {
        "config/django/base.py": """
            INSTALLED_APPS = []
            ALLOWED_HOSTS = ["*"]
            CORS_ALLOW_ALL_ORIGINS = True
            DEBUG = True
            SECRET_KEY = "base-only"
        """,
        "config/django/production.py": """
            from .base import *
            import os
            ALLOWED_HOSTS = os.environ["HOSTS"].split(",")
            CORS_ALLOW_ALL_ORIGINS = False
            DEBUG = False
            SECRET_KEY = os.environ["DJANGO_SECRET_KEY"]
        """,
    })
    assert ids(tmp_path) == []


def test_production_file_is_still_checked(tmp_path):
    make(tmp_path, {"config/settings/production.py": """
        INSTALLED_APPS = []
        DEBUG = True
        ALLOWED_HOSTS = ["*"]
    """})
    assert sorted(ids(tmp_path)) == ["DJ001", "DJ003"]


# ------------------------------------------------------- DRF007 (v0.2)
NO_THROTTLE_SETTINGS = """
    import os
    SECRET_KEY = os.environ["K"]
    REST_FRAMEWORK = {"DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"]}
"""


def test_auth_views_without_throttling(tmp_path):
    make(tmp_path, {
        "proj/settings.py": NO_THROTTLE_SETTINGS,
        "app/views.py": """
            from rest_framework.views import APIView
            from rest_framework.throttling import AnonRateThrottle
            from rest_framework.decorators import api_view, throttle_classes

            class LoginAPIView(APIView):
                pass

            class SignUpView(APIView):
                throttle_classes = [AnonRateThrottle]

            class AuthorList(APIView):
                pass

            @api_view(["POST"])
            def password_reset(request): ...

            @api_view(["POST"])
            @throttle_classes([AnonRateThrottle])
            def verify_otp(request): ...
        """,
        "proj/urls.py": """
            from django.urls import path
            from rest_framework.authtoken.views import obtain_auth_token
            from rest_framework_simplejwt.views import TokenObtainPairView
            urlpatterns = [
                path("token/", TokenObtainPairView.as_view()),
                path("api-token-auth/", obtain_auth_token),
            ]
        """,
    })
    res = scan(tmp_path, Options(disable=["DRF006"]))
    got = sorted((f.rule_id, f.message.split(" ")[0]) for f in res.findings)
    assert got == [("DRF007", "LoginAPIView"), ("DRF007", "TokenObtainPairView"),
                   ("DRF007", "obtain_auth_token"), ("DRF007", "password_reset()")]


def test_auth_rule_silent_when_default_throttle_exists(tmp_path):
    make(tmp_path, {
        "proj/settings.py": SECURE_SETTINGS,
        "app/views.py": """
            from rest_framework.views import APIView
            class LoginAPIView(APIView):
                pass
        """,
    })
    assert ids(tmp_path) == []


def test_auth_rule_silent_when_throttle_config_unknown(tmp_path):
    make(tmp_path, {
        "proj/settings.py": "REST_FRAMEWORK = build_rf()\n",
        "app/views.py": """
            from rest_framework.views import APIView
            class LoginAPIView(APIView):
                pass
        """,
    })
    assert "DRF007" not in ids(tmp_path)


def test_auth_name_tokens():
    from drf_sentinel.rules import is_auth_name
    assert is_auth_name("UserSessionLoginApi") and is_auth_name("SignInView") and is_auth_name("sign_up")
    assert not is_auth_name("AuthorList") and not is_auth_name("CountryList")


def test_empty_permission_classes_is_public(tmp_path):
    make(tmp_path, {
        "proj/settings.py": SECURE_SETTINGS,
        "app/views.py": """
            from rest_framework.views import APIView
            from rest_framework.decorators import api_view, permission_classes
            class TokenProvisionView(APIView):
                permission_classes = []

            @api_view(["GET"])
            @permission_classes([])
            def health(request): ...
        """,
    })
    res = scan(tmp_path, Options())
    assert sorted(f.message for f in res.findings) == [
        "TokenProvisionView sets permission_classes = [] (same as AllowAny)",
        "health() sets permission_classes([]) (same as AllowAny)",
    ]


# ------------------------------------------- regressions from BotAudit (v0.2.1)
def test_django_auth_views_are_not_drf_views(tmp_path):
    """django.contrib.auth LoginView ignores throttle_classes -> must not be reported as DRF007."""
    make(tmp_path, {
        "proj/settings.py": NO_THROTTLE_SETTINGS,
        "app/api.py": "from rest_framework.views import APIView\n",
        "proj/urls.py": """
            from django.urls import path
            from django.contrib.auth import views as auth_views
            from django.contrib.auth.views import LoginView, PasswordResetConfirmView
            urlpatterns = [
                path("login/", LoginView.as_view()),
                path("a/", auth_views.LoginView.as_view()),
                path("reset/<token>/", PasswordResetConfirmView.as_view()),
            ]
        """,
    })
    assert "DRF007" not in ids(tmp_path)


def test_drf_auth_views_via_module_alias_are_reported(tmp_path):
    make(tmp_path, {
        "proj/settings.py": NO_THROTTLE_SETTINGS,
        "proj/urls.py": """
            from django.urls import path
            from rest_framework_simplejwt import views as jwt_views
            from dj_rest_auth.views import LoginView
            urlpatterns = [
                path("token/", jwt_views.TokenObtainPairView.as_view()),
                path("login/", LoginView.as_view()),
            ]
        """,
    })
    res = scan(tmp_path, Options(disable=["DRF006"]))
    assert sorted(f.message.split(" ")[0] for f in res.findings) == ["LoginView", "TokenObtainPairView"]


def test_plain_django_project_gets_no_drf_findings(tmp_path):
    make(tmp_path, {
        "proj/settings.py": "import os\nSECRET_KEY = os.environ['K']\nINSTALLED_APPS = []\n",
        "app/views.py": """
            from django.views import View
            class LoginView(View):
                pass
        """,
    })
    assert ids(tmp_path) == []
