"""One redirect trust boundary for the custom login and allauth account flows."""
from django.conf import settings
from django.http.request import split_domain_port
from django.utils.http import url_has_allowed_host_and_scheme
from django.views.decorators.debug import sensitive_variables

from allauth.account.adapter import DefaultAccountAdapter
from allauth.account.views import ConfirmEmailView
from allauth.core import context
from .auth_throttle_guard import mark_password_verification


def is_safe_auth_redirect(request, destination):
    host = request.get_host()
    domain, _ = split_domain_port(host)
    # Wildcard request admission must not authorize arbitrary absolute redirects.
    allowed_hosts = {host} if domain in settings.ALLOWED_HOSTS else set()
    return (
        bool(destination)
        and not any(ord(char) < 32 or ord(char) == 127 for char in destination)
        and url_has_allowed_host_and_scheme(
            destination, allowed_hosts=allowed_hosts, require_https=request.is_secure(),
        )
    )


class AccountRedirectAdapter(DefaultAccountAdapter):
    @sensitive_variables()
    def pre_authenticate(self, request, **credentials):
        super().pre_authenticate(request, **credentials)
        # Allauth's existing pre-verification rate checks have accepted this call.
        mark_password_verification(request)

    def is_safe_url(self, url):
        return is_safe_auth_redirect(context.request, url)


class AccountConfirmEmailView(ConfirmEmailView):
    def logout_other_user(self, confirmation):
        # Viewing another account's confirmation must not clear the current session.
        if self.request.method not in {"GET", "HEAD"}:
            super().logout_other_user(confirmation)

    def get_next_url(self):
        # Preserve the configured confirmation destination after the allauth upgrade.
        return None
