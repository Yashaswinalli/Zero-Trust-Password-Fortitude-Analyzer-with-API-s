from django.urls import path
from . import views

app_name = 'analyzer'

urlpatterns = [
    path('', views.HomeView.as_view(), name='home'),
    path('analyze/', views.AnalyzeView.as_view(), name='analyze'),
    path('history/', views.HistoryView.as_view(), name='history'),
    path('api-docs/', views.APIDocsView.as_view(), name='api_docs'),
]
