import time
from django.shortcuts import render, get_object_or_404
from django.http import JsonResponse
from django.views import View
from django.views.generic import TemplateView, ListView
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_exempt
from django.db.models import Avg, Count
import json

from .models import PasswordAnalysis, APILog
from .utils import analyze_password, save_analysis_result


def get_client_ip(request):
    x_forwarded = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded:
        return x_forwarded.split(',')[0].strip()
    return request.META.get('REMOTE_ADDR')


class HomeView(TemplateView):
    template_name = 'analyzer/home.html'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['total_analyses'] = PasswordAnalysis.objects.count()
        ctx['breached_count'] = PasswordAnalysis.objects.filter(is_breached=True).count()
        avg = PasswordAnalysis.objects.aggregate(avg=Avg('zero_trust_score'))['avg']
        ctx['avg_score'] = round(avg, 1) if avg else 0
        ctx['recent_analyses'] = PasswordAnalysis.objects.all()[:5]
        return ctx


class AnalyzeView(View):
    template_name = 'analyzer/analyze.html'

    def get(self, request):
        return render(request, self.template_name)

    def post(self, request):
        is_ajax = request.headers.get('X-Requested-With') == 'XMLHttpRequest' or \
                  request.content_type == 'application/json'

        if is_ajax or request.content_type == 'application/json':
            try:
                body = json.loads(request.body)
                password = body.get('password', '')
            except (json.JSONDecodeError, AttributeError):
                password = request.POST.get('password', '')
        else:
            password = request.POST.get('password', '')

        if not password:
            if is_ajax:
                return JsonResponse({'error': 'Password cannot be empty'}, status=400)
            return render(request, self.template_name, {'error': 'Please enter a password.'})

        start_time = time.time()
        ip = get_client_ip(request)
        result = analyze_password(password, ip)
        elapsed = (time.time() - start_time) * 1000

        analysis = save_analysis_result(result)

        result['id'] = analysis.id
        result['analysis_time_ms'] = round(elapsed, 2)
        result['risk_level'] = analysis.risk_level

        if is_ajax:
            return JsonResponse(result)

        return render(request, self.template_name, {'result': result, 'analysis': analysis})


class HistoryView(ListView):
    model = PasswordAnalysis
    template_name = 'analyzer/history.html'
    context_object_name = 'analyses'
    paginate_by = 15

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        qs = PasswordAnalysis.objects.all()
        ctx['total'] = qs.count()
        ctx['breached'] = qs.filter(is_breached=True).count()
        avg = qs.aggregate(avg=Avg('zero_trust_score'))['avg']
        ctx['avg_score'] = round(avg, 1) if avg else 0
        ctx['strength_distribution'] = list(
            qs.values('strength_label').annotate(count=Count('id')).order_by('strength_label')
        )
        return ctx


class APIDocsView(TemplateView):
    template_name = 'analyzer/api_docs.html'

    def get_context_data(self, **kwargs):
        ctx = super().get_context_data(**kwargs)
        ctx['api_logs'] = APILog.objects.all()[:10]
        return ctx
