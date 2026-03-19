from django.contrib import admin
from .models import PasswordAnalysis, APILog, CommonPassword


@admin.register(PasswordAnalysis)
class PasswordAnalysisAdmin(admin.ModelAdmin):
    list_display = ['id', 'password_preview', 'zero_trust_score', 'strength_label',
                    'is_breached', 'breach_count', 'password_length', 'analyzed_at']
    list_filter = ['strength_label', 'is_breached', 'has_uppercase', 'has_lowercase',
                   'has_digits', 'has_symbols']
    readonly_fields = ['password_hash', 'password_preview', 'analyzed_at']
    search_fields = ['password_preview', 'strength_label']
    ordering = ['-analyzed_at']


@admin.register(APILog)
class APILogAdmin(admin.ModelAdmin):
    list_display = ['id', 'endpoint', 'method', 'status_code', 'response_time_ms', 'created_at']
    list_filter = ['method', 'status_code']
    readonly_fields = ['created_at']
    ordering = ['-created_at']


@admin.register(CommonPassword)
class CommonPasswordAdmin(admin.ModelAdmin):
    list_display = ['id', 'password']
    search_fields = ['password']

admin.site.site_header = 'Zero Trust Password Fortitude — Admin'
admin.site.site_title = 'ZTPFA Admin'
admin.site.index_title = 'Dashboard'
