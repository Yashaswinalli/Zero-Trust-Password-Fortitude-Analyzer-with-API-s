import time
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework import status, generics
from django.db.models import Avg, Count

from .models import PasswordAnalysis, APILog
from .serializers import (
    PasswordAnalysisSerializer, PasswordInputSerializer,
    APILogSerializer, StatsSerializer
)
from .utils import analyze_password, save_analysis_result
from .views import get_client_ip


def log_api_request(request, endpoint, status_code, response_time_ms):
    
    try:
        APILog.objects.create(
            endpoint=endpoint,
            method=request.method,
            status_code=status_code,
            response_time_ms=response_time_ms,
            ip_address=get_client_ip(request) or None,
            user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
        )
    except Exception:
        pass


class PasswordAnalyzeAPIView(APIView):
    def post(self, request):
        start = time.time()
        serializer = PasswordInputSerializer(data=request.data)

        if not serializer.is_valid():
            elapsed = (time.time() - start) * 1000
            log_api_request(request, '/api/analyze/', 400, elapsed)
            return Response(serializer.errors, status=status.HTTP_400_BAD_REQUEST)

        password = serializer.validated_data['password']
        ip = get_client_ip(request)
        result = analyze_password(password, ip)
        elapsed = (time.time() - start) * 1000

        analysis = save_analysis_result(result)

        result['analysis_time_ms'] = round(elapsed, 2)
        result['id'] = analysis.id
        result['risk_level'] = analysis.risk_level

        # Remove raw password data from response
        result.pop('ip_address', None)

        log_api_request(request, '/api/analyze/', 200, elapsed)
        return Response(result, status=status.HTTP_200_OK)


class AnalysisHistoryAPIView(generics.ListAPIView):
    queryset = PasswordAnalysis.objects.all()
    serializer_class = PasswordAnalysisSerializer

    def list(self, request, *args, **kwargs):
        start = time.time()
        response = super().list(request, *args, **kwargs)
        elapsed = (time.time() - start) * 1000
        log_api_request(request, '/api/history/', 200, elapsed)
        return response


class StatsAPIView(APIView):

    def get(self, request):
        start = time.time()
        qs = PasswordAnalysis.objects.all()
        total = qs.count()
        breached = qs.filter(is_breached=True).count()
        avg = qs.aggregate(avg=Avg('zero_trust_score'))['avg'] or 0

        strength_dist = {
            item['strength_label']: item['count']
            for item in qs.values('strength_label').annotate(count=Count('id'))
        }

        data = {
            'total_analyses': total,
            'breached_count': breached,
            'avg_score': round(float(avg), 2),
            'excellent_count': strength_dist.get('excellent', 0),
            'strong_count': strength_dist.get('strong', 0),
            'good_count': strength_dist.get('good', 0),
            'fair_count': strength_dist.get('fair', 0),
            'weak_count': strength_dist.get('weak', 0),
            'critical_count': strength_dist.get('critical', 0),
            'breach_rate_percent': round((breached / total * 100) if total > 0 else 0, 2),
        }

        serializer = StatsSerializer(data=data)
        serializer.is_valid()

        elapsed = (time.time() - start) * 1000
        log_api_request(request, '/api/stats/', 200, elapsed)
        return Response(serializer.data)


class APILogsView(generics.ListAPIView):
    queryset = APILog.objects.all()
    serializer_class = APILogSerializer
