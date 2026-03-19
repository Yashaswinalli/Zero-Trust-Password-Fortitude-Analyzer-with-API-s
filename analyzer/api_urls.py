from django.urls import path
from . import api_views

urlpatterns = [
    path('analyze/', api_views.PasswordAnalyzeAPIView.as_view(), name='api_analyze'),
    path('history/', api_views.AnalysisHistoryAPIView.as_view(), name='api_history'),
    path('stats/', api_views.StatsAPIView.as_view(), name='api_stats'),
    path('logs/', api_views.APILogsView.as_view(), name='api_logs'),
]
