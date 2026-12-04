# Generated manually to match guard/models.py BastionConfig and BastionEventRecord

import django.db.models.deletion
import django.utils.timezone
import guard.models
from django.conf import settings
from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('guard', '0001_initial'),
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='BastionConfig',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('shield_enabled', models.BooleanField(default=True)),
                ('core_engine', models.BooleanField(default=True)),
                ('smart_sync', models.BooleanField(default=True)),
                ('shield_guard', models.BooleanField(default=True)),
                ('session_taint', models.CharField(default='TRUSTED', max_length=32)),
                ('rbac_policy', models.JSONField(blank=True, default=guard.models.default_rbac_policy)),
                ('canary_rules', models.JSONField(blank=True, default=guard.models.default_canary_rules)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('owner', models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name='bastion_config', to=settings.AUTH_USER_MODEL)),
            ],
        ),
        migrations.CreateModel(
            name='BastionEventRecord',
            fields=[
                ('id', models.CharField(max_length=64, primary_key=True, serialize=False)),
                ('ts', models.DateTimeField(default=django.utils.timezone.now)),
                ('tool', models.CharField(max_length=128)),
                ('args', models.JSONField(blank=True, default=dict)),
                ('source', models.CharField(default='workspace:docs', max_length=255)),
                ('taint', models.CharField(default='TRUSTED_USER', max_length=32)),
                ('verdict', models.CharField(default='ALLOW', max_length=16)),
                ('state', models.CharField(default='EXECUTED', max_length=16)),
                ('rule', models.CharField(blank=True, default='', max_length=64)),
                ('asset', models.CharField(blank=True, default='', max_length=128)),
                ('reason', models.TextField(blank=True, default='')),
                ('remediation', models.CharField(blank=True, default='', max_length=255)),
                ('latency_ms', models.FloatField(default=0.0)),
                ('checks', models.JSONField(blank=True, default=list)),
                ('hidden', models.BooleanField(default=False)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('approval_request', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='bastion_events', to='guard.approvalrequest')),
                ('incident', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='bastion_events', to='guard.incident')),
                ('owner', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='bastion_events', to=settings.AUTH_USER_MODEL)),
                ('tool_request', models.OneToOneField(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='bastion_event', to='guard.toolactionrequest')),
            ],
            options={
                'ordering': ['-ts', '-created_at'],
            },
        ),
    ]
