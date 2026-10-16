from django.conf import settings
from django.test import SimpleTestCase

from config.celery import app


class CeleryConfigurationTests(SimpleTestCase):
    def test_schedule_uses_registered_tasks_once(self):
        app.autodiscover_tasks(force=True)
        tasks = [entry['task'] for entry in app.conf.beat_schedule.values()]
        self.assertCountEqual(tasks, [
            'alerts.evaluate_alert_rules',
            'logs.prune_inventory_snapshots',
        ])
        for task in tasks:
            with self.subTest(task=task):
                self.assertIn(task, app.tasks)

    def test_alert_interval_and_retention_schedule(self):
        schedule = app.conf.beat_schedule
        self.assertEqual(schedule['evaluate-alert-rules']['schedule'], 120.0)
        self.assertEqual(schedule['evaluate-alert-rules']['options']['expires'], 60.0)
        prune = schedule['prune-inventory-snapshots']
        self.assertEqual(prune['args'], (30,))
        self.assertEqual(prune['schedule'].hour, {3})
        self.assertEqual(prune['schedule'].minute, {30})

    def test_timezone_matches_django(self):
        self.assertEqual(app.conf.timezone, settings.TIME_ZONE)
