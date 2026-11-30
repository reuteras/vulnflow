# Runs INSIDE OpenCVE's webserver: mounted read-only by
# stacks/opencve/docker-compose.override.yaml as opencve/conf/vulnflow_sso.py and used as
# SOCIALACCOUNT_ADAPTER by vulnflow's block in OpenCVE's settings.py (vulnflow.sh
# opencve_set_origins) once single sign-on through tsidp is set up (#143).
# Checked against OpenCVE v3.1.0 (web/users/adapters.py, organizations/models.py
# Membership) and django-allauth 65.13.0 (socialaccount/adapter.py; the openid_connect
# provider puts the userinfo response in extra_data["userinfo"]).
#
#   - Sign-up only through tsidp, and only with one of vulnflow's groups claim values
#     (vulnflow-<...>, from [access.*] in machines.toml): local sign-up stays closed
#     (ENABLE_REGISTER = False in the same block), and allauth's own is_open_for_signup
#     follows that flag for social sign-ups too.
#   - Every login sets the person's role in the organisation: owner with vulnflow-admin,
#     member with any other vulnflow-* claim. Without one, the login is refused, so
#     removing someone from the tailnet group locks them out at their next login.
#   - Accounts are never linked by email (SOCIALACCOUNT_EMAIL_AUTHENTICATION off in the
#     block): tsidp sends no email_verified, so a matching address proves nothing.
# Not importable from vulnflow (needs Django, allauth and OpenCVE); its pure part is tested
# with stand-in modules.
from allauth.core.exceptions import ImmediateHttpResponse
from django.conf import settings
from django.contrib import messages
from django.shortcuts import redirect
from django.utils import timezone
from organizations.models import Membership, Organization
from users.adapters import SocialAccountAdapter as OpenCVESocialAccountAdapter

PROVIDER = "tsidp"
CLAIM_PREFIX = "vulnflow-"
ADMIN_CLAIM = "vulnflow-admin"


def groups_claim(extra_data):
    """vulnflow's values of the groups claim (userinfo, else the ID token). DT and others
    accept a list or a comma-separated string; so does this."""
    data = extra_data or {}
    for part in (data.get("userinfo"), data.get("id_token"), data):
        if isinstance(part, dict) and "groups" in part:
            raw = part["groups"]
            if isinstance(raw, str):
                raw = raw.strip("[]").split(",")
            values = raw if isinstance(raw, list) else []
            return sorted({str(v).strip() for v in values if str(v).strip().startswith(CLAIM_PREFIX)})
    return []


def org_role(groups):
    """The organisation role for these claim values, or None (no access)."""
    if not groups:
        return None
    return Membership.OWNER if ADMIN_CLAIM in groups else Membership.MEMBER


class SocialAccountAdapter(OpenCVESocialAccountAdapter):
    def _groups(self, sociallogin):
        if sociallogin.account.provider != PROVIDER:
            return []
        return groups_claim(sociallogin.account.extra_data)

    def is_open_for_signup(self, request, sociallogin):
        # local sign-up is off (ENABLE_REGISTER); tsidp users with a role may sign up
        return bool(self._groups(sociallogin))

    def pre_social_login(self, request, sociallogin):
        super().pre_social_login(request, sociallogin)
        if sociallogin.account.provider != PROVIDER:
            return
        if org_role(self._groups(sociallogin)) is None:
            messages.error(request, "Your tailnet login has no vulnflow role.")
            raise ImmediateHttpResponse(redirect("account_login"))
        if sociallogin.is_existing:
            self._set_role(sociallogin.user, self._groups(sociallogin))

    def save_user(self, request, sociallogin, form=None):
        user = super().save_user(request, sociallogin, form)
        self._set_role(user, self._groups(sociallogin))
        return user

    def _set_role(self, user, groups):
        role = org_role(groups)
        org = Organization.objects.filter(name=settings.VULNFLOW_OPENCVE_ORG).first()
        if role is None or org is None:
            return
        membership, created = Membership.objects.get_or_create(
            user=user,
            organization=org,
            defaults={"role": role, "date_joined": timezone.now()},
        )
        if not created and membership.role != role:
            membership.role = role
            membership.save(update_fields=["role"])
