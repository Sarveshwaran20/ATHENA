from django.apps import AppConfig
from django.db.backends.signals import connection_created


def _configure_sqlite_pragmas(sender, connection, **kwargs):
    if connection.vendor == 'sqlite':
        with connection.cursor() as cursor:
            cursor.execute('PRAGMA journal_mode=WAL;')
            cursor.execute('PRAGMA synchronous=NORMAL;')
            cursor.execute('PRAGMA temp_store=MEMORY;')
            cursor.execute('PRAGMA busy_timeout=5000;')


class GuardConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'guard'
    verbose_name = 'Athena Live Security Guard'

    def ready(self):
        connection_created.connect(_configure_sqlite_pragmas, dispatch_uid='guard_sqlite_pragmas')
