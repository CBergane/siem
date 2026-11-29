from django import forms

from .models import Severity, Status


class IncidentCreationForm(forms.Form):
    title = forms.CharField(max_length=255, widget=forms.TextInput(attrs={"class": "siem-input", "autocomplete": "off"}))
    description = forms.CharField(required=False, max_length=20000, strip=False,
        widget=forms.Textarea(attrs={"class": "siem-input", "rows": 6}))
    severity = forms.ChoiceField(choices=[("", "Select incident severity"), *Severity.choices])

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        for name, field in self.fields.items():
            field.widget.attrs["aria-describedby"] = "id_"+name+"_errors"+(" incident-description-help" if name=="description" else "")


class IncidentFilterForm(forms.Form):
    view = forms.ChoiceField(choices=[("open", "Open"), ("all", "All")], required=False)
    status = forms.ChoiceField(choices=[("", "All statuses"), *Status.choices], required=False)
    severity = forms.ChoiceField(choices=[("", "All severities"), *Severity.choices], required=False)
    assignee = forms.CharField(required=False, max_length=36)


class IncidentAssignmentForm(forms.Form):
    action = forms.ChoiceField(choices=[("self", "Assign to me"), ("member", "Assign member"), ("unassign", "Unassign")])
    assignee_member_id = forms.CharField(required=False, max_length=36)
    expected_version = forms.IntegerField(min_value=1)


class IncidentNoteForm(forms.Form):
    body = forms.CharField(max_length=20000, strip=False,
        widget=forms.Textarea(attrs={"class": "siem-input", "rows": 4, "aria-describedby": "incident-note-help"}))
    expected_version = forms.IntegerField(min_value=1, widget=forms.HiddenInput)

    def clean_body(self):
        body = self.cleaned_data["body"]
        if not body.strip():
            raise forms.ValidationError("Enter a note with non-whitespace content.")
        return body


class IncidentAlertLinkForm(forms.Form):
    alert_id = forms.UUIDField(widget=forms.TextInput(attrs={"class": "siem-input",
        "autocomplete": "off", "aria-describedby": "incident-alert-link-help"}))
    expected_version = forms.IntegerField(min_value=1, widget=forms.HiddenInput)


class IncidentLifecycleForm(forms.Form):
    to_status = forms.ChoiceField(choices=Status.choices)
    explanation = forms.CharField(required=False, max_length=20000, strip=False)
    expected_version = forms.IntegerField(min_value=1)
