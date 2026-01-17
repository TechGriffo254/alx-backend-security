"""
Views for IP tracking application with rate limiting.

Includes example views demonstrating:
- Rate limiting for authenticated vs anonymous users
- Sensitive endpoints (login, API auth)
"""
from django.http import JsonResponse
from django.views.decorators.http import require_http_methods
from django.contrib.auth.decorators import login_required
from django_ratelimit.decorators import ratelimit
from ipware import get_client_ip


# Task 3: Rate-limited views

@ratelimit(key='ip', rate='5/m', method='POST')
@require_http_methods(["GET", "POST"])
def login_view(request):
    """
    Login endpoint with rate limiting.
    
    Rate limit: 5 requests per minute for anonymous users (by IP)
    
    This prevents brute-force attacks on the login endpoint.
    """
    was_limited = getattr(request, 'limited', False)
    
    if was_limited:
        return JsonResponse({
            'error': 'Too many login attempts. Please try again later.',
            'rate_limit': '5 requests per minute'
        }, status=429)
    
    # Actual login logic would go here
    if request.method == 'POST':
        return JsonResponse({
            'message': 'Login endpoint (POST)',
            'note': 'Implement actual authentication logic here'
        })
    
    return JsonResponse({
        'message': 'Login endpoint (GET)',
        'rate_limit': '5 requests per minute (anonymous)'
    })


@ratelimit(key='user_or_ip', rate='10/m', method='POST')
@require_http_methods(["POST"])
def api_auth_view(request):
    """
    API authentication endpoint with rate limiting.
    
    Rate limit:
    - 10 requests per minute for authenticated users (by user ID)
    - 5 requests per minute for anonymous users (by IP)
    """
    was_limited = getattr(request, 'limited', False)
    
    if was_limited:
        limit_rate = '10/m' if request.user.is_authenticated else '5/m'
        return JsonResponse({
            'error': 'Rate limit exceeded',
            'rate_limit': limit_rate
        }, status=429)
    
    client_ip, _ = get_client_ip(request)
    
    return JsonResponse({
        'message': 'API authentication endpoint',
        'client_ip': client_ip,
        'authenticated': request.user.is_authenticated,
        'rate_limit': '10/m (authenticated) or 5/m (anonymous)'
    })


@ratelimit(key='user', rate='10/m')
@login_required
def protected_view(request):
    """
    Protected view with rate limiting for authenticated users.
    
    Rate limit: 10 requests per minute per authenticated user
    """
    was_limited = getattr(request, 'limited', False)
    
    if was_limited:
        return JsonResponse({
            'error': 'Rate limit exceeded',
            'rate_limit': '10 requests per minute'
        }, status=429)
    
    return JsonResponse({
        'message': 'Protected endpoint',
        'user': request.user.username,
        'rate_limit': '10 requests per minute (authenticated)'
    })


@ratelimit(key='ip', rate='5/m')
def public_api_view(request):
    """
    Public API endpoint with rate limiting.
    
    Rate limit: 5 requests per minute for anonymous users (by IP)
    """
    was_limited = getattr(request, 'limited', False)
    
    if was_limited:
        return JsonResponse({
            'error': 'Rate limit exceeded',
            'rate_limit': '5 requests per minute'
        }, status=429)
    
    client_ip, _ = get_client_ip(request)
    
    return JsonResponse({
        'message': 'Public API endpoint',
        'client_ip': client_ip,
        'rate_limit': '5 requests per minute'
    })


def status_view(request):
    """
    System status endpoint (no rate limiting).
    
    Returns basic system information and client IP.
    """
    client_ip, is_routable = get_client_ip(request)
    
    return JsonResponse({
        'status': 'ok',
        'client_ip': client_ip,
        'is_routable': is_routable,
        'authenticated': request.user.is_authenticated,
        'tracking_enabled': True
    })
