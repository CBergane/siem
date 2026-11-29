from django.urls import path
from . import views

app_name = "incidents"
urlpatterns = [
    path("", views.incident_list, name="list"),
    path("from-alert/<uuid:alert_id>/", views.from_alert, name="from_alert"),
    path("<uuid:incident_id>/assignment/", views.incident_assignment, name="assignment"),
    path("<uuid:incident_id>/alerts/", views.incident_link_alert, name="link_alert"),
    path("<uuid:incident_id>/notes/", views.incident_add_note, name="add_note"),
    path("<uuid:incident_id>/lifecycle/", views.incident_lifecycle, name="lifecycle"),
    path("<uuid:incident_id>/", views.incident_detail, name="detail"),
]
