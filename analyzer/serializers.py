from rest_framework import serializers
from .models import PasswordAnalysis, APILog

class PasswordInputSerializer(serializers.Serializer):
    password = serializers.CharField(required=True, min_length=1, max_length=128)

class PasswordAnalysisSerializer(serializers.ModelSerializer):
    risk_level = serializers.ReadOnlyField()
    score_color = serializers.ReadOnlyField()
    
    class Meta:
        model = PasswordAnalysis
        fields = '__all__'

class APILogSerializer(serializers.ModelSerializer):
    class Meta:
        model = APILog
        fields = '__all__'

class StatsSerializer(serializers.Serializer):
    total_analyses = serializers.IntegerField()
    breached_count = serializers.IntegerField()
    avg_score = serializers.FloatField()
    excellent_count = serializers.IntegerField()
    strong_count = serializers.IntegerField()
    good_count = serializers.IntegerField()
    fair_count = serializers.IntegerField()
    weak_count = serializers.IntegerField()
    critical_count = serializers.IntegerField()
    breach_rate_percent = serializers.FloatField()