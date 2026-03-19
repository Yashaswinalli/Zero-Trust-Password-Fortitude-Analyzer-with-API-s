from django.db import models
import hashlib
import json


class PasswordAnalysis(models.Model):
    STRENGTH_CHOICES = [
        ('critical', 'Critical'),
        ('weak', 'Weak'),
        ('fair', 'Fair'),
        ('good', 'Good'),
        ('strong', 'Strong'),
        ('excellent', 'Excellent'),
    ]

    password_hash = models.CharField(max_length=64, help_text="SHA256 hash of analyzed password")
    password_preview = models.CharField(max_length=20, default='', help_text="Masked preview (e.g. P***d)")
    zero_trust_score = models.IntegerField(default=0, help_text="0-100 Zero Trust composite score")
    strength_label = models.CharField(max_length=20, choices=STRENGTH_CHOICES, default='weak')
    entropy_bits = models.FloatField(default=0.0, help_text="Shannon entropy in bits")
    password_length = models.IntegerField(default=0)
    breach_count = models.IntegerField(default=0, help_text="Times found in HaveIBeenPwned database")
    is_breached = models.BooleanField(default=False)
    zxcvbn_score = models.IntegerField(default=0, help_text="zxcvbn score 0-4")
    crack_time_display = models.CharField(max_length=100, default='instant')
    has_uppercase = models.BooleanField(default=False)
    has_lowercase = models.BooleanField(default=False)
    has_digits = models.BooleanField(default=False)
    has_symbols = models.BooleanField(default=False)
    suggestions = models.JSONField(default=list)
    warnings = models.JSONField(default=list)
    analyzed_at = models.DateTimeField(auto_now_add=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)

    class Meta:
        ordering = ['-analyzed_at']
        verbose_name = 'Password Analysis'
        verbose_name_plural = 'Password Analyses'

    def __str__(self):
        return f"Analysis [{self.strength_label.upper()}] score={self.zero_trust_score} @ {self.analyzed_at.strftime('%Y-%m-%d %H:%M')}"

    @property
    def score_color(self):
        if self.zero_trust_score >= 80:
            return '#00ff88'
        elif self.zero_trust_score >= 60:
            return '#88ff00'
        elif self.zero_trust_score >= 40:
            return '#ffcc00'
        elif self.zero_trust_score >= 20:
            return '#ff8800'
        return '#ff2244'

    @property
    def risk_level(self):
        if self.is_breached:
            return 'COMPROMISED'
        if self.zero_trust_score >= 80:
            return 'TRUSTED'
        elif self.zero_trust_score >= 60:
            return 'ACCEPTABLE'
        elif self.zero_trust_score >= 40:
            return 'MODERATE RISK'
        elif self.zero_trust_score >= 20:
            return 'HIGH RISK'
        return 'CRITICAL RISK'


class APILog(models.Model):
    endpoint = models.CharField(max_length=200)
    method = models.CharField(max_length=10)
    status_code = models.IntegerField()
    response_time_ms = models.FloatField(default=0.0)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.TextField(blank=True, default='')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f"{self.method} {self.endpoint} → {self.status_code}"


class CommonPassword(models.Model):
    password = models.CharField(max_length=200, unique=True)

    def __str__(self):
        return self.password
