from django import forms
from django.contrib.auth import get_user_model
from django.contrib.auth.forms import AuthenticationForm
from django.db.models import Value
from django.db.models.functions import Lower
from .auth_throttle_guard import mark_password_verification


class EmailAuthenticationForm(AuthenticationForm):
    def clean(self):
        email = self.cleaned_data.get("username")
        password = self.cleaned_data.get("password")
        if email is None or password is None:
            return super().clean()

        mark_password_verification(self.request)
        user_model = get_user_model()
        try:
            # Match the database lowercasing used by allauth's email migration.
            user = user_model._default_manager.alias(login_email=Lower("email")).get(
                login_email=Lower(Value(email)),
            )
        except (user_model.DoesNotExist, user_model.MultipleObjectsReturned):
            # Keep the dummy password hash that ModelBackend uses for unknown users.
            user_model().set_password(password)
            raise self.get_invalid_login_error() from None

        self.cleaned_data["username"] = user.get_username()
        cleaned_data = super().clean()
        if self.get_user().pk != user.pk:
            # The email may have been reassigned between lookup and authentication.
            self.user_cache = None
            raise self.get_invalid_login_error()
        return cleaned_data


INPUT_CLS = (
    "w-full px-4 py-2 bg-slate-900/60 border border-slate-700 rounded-lg "
    "text-slate-100 placeholder-slate-500 "
    "focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-blue-500 "
    "transition"
)

TEXTAREA_CLS = (
    "w-full px-4 py-3 rounded-lg border transition resize-none "
    "bg-white text-slate-900 placeholder-slate-400 border-slate-300 "
    "focus:outline-none focus:ring-2 focus:ring-blue-500 focus:border-blue-500 "
    "dark:bg-slate-700 dark:text-slate-100 dark:placeholder-slate-400 dark:border-slate-600"
)

class JoinRequestForm(forms.Form):
    email = forms.EmailField(
        label="Email",
        widget=forms.EmailInput(attrs={
            "class": INPUT_CLS,
            "placeholder": "name@company.com",
            "autocomplete": "email",
        }),
    )
    full_name = forms.CharField(
        label="Full name",
        required=False,
        max_length=120,
        widget=forms.TextInput(attrs={
            "class": INPUT_CLS,
            "placeholder": "Your name",
            "autocomplete": "name",
        }),
    )
    company = forms.CharField(
        label="Company",
        required=False,
        max_length=120,
        widget=forms.TextInput(attrs={
            "class": INPUT_CLS,
            "placeholder": "Company / Organization",
            "autocomplete": "organization",
        }),
    )
    message = forms.CharField(
        label="Message (optional)",
        required=False,
        widget=forms.Textarea(attrs={
            "class": TEXTAREA_CLS,
            "placeholder": "Short context (e.g., what you need access to)",
            "rows": 5,
        }),
    )
