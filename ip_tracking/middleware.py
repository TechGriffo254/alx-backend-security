"""
IP Tracking Middleware

This middleware:
1. Logs all incoming requests (Task 0)
2. Blocks blacklisted IPs (Task 1)
3. Adds geolocation data to logs (Task 2)
"""
import logging
import requests
from django.http import HttpResponse
from django.core.cache import cache
from django.conf import settings
from django.utils.deprecation import MiddlewareMixin
from ipware import get_client_ip
from .models import RequestLog, BlockedIP

logger = logging.getLogger(__name__)


class IPTrackingMiddleware(MiddlewareMixin):
    """
    Middleware for IP tracking, blacklisting, and geolocation.
    """
    
    def process_request(self, request):
        """
        Process incoming request before view is called.
        
        1. Extract client IP address
        2. Check if IP is blacklisted (return 403 if blocked)
        3. Log request with geolocation data
        """
        # Get client IP address (handles proxies, forwarded headers)
        client_ip, is_routable = get_client_ip(request)
        
        if not client_ip:
            client_ip = '0.0.0.0'  # Fallback if IP cannot be determined
        
        # Store IP in request for easy access in views
        request.client_ip = client_ip
        
        # Task 1: Check if IP is blacklisted
        if self._is_ip_blocked(client_ip):
            logger.warning(f"Blocked request from blacklisted IP: {client_ip}")
            return HttpResponse(
                '<h1>403 Forbidden</h1><p>Your IP address has been blocked.</p>',
                status=403,
                content_type='text/html'
            )
        
        # Task 0 & 2: Log the request (with geolocation)
        if settings.IP_TRACKING_ENABLED:
            self._log_request(request, client_ip)
        
        return None  # Continue processing
    
    def _is_ip_blocked(self, ip_address):
        """
        Check if an IP is in the blocklist.
        
        Uses Redis cache for fast lookup (24-hour cache).
        Falls back to database if cache miss.
        """
        cache_key = f'blocked_ip:{ip_address}'
        
        # Check cache first
        cached_result = cache.get(cache_key)
        if cached_result is not None:
            return cached_result
        
        # Check database
        is_blocked = BlockedIP.objects.filter(
            ip_address=ip_address,
            is_active=True
        ).exists()
        
        # Cache the result for 24 hours
        cache.set(cache_key, is_blocked, timeout=86400)
        
        return is_blocked
    
    def _log_request(self, request, ip_address):
        """
        Log request to database with geolocation data.
        
        Retrieves geolocation data (country, city) from API and caches it.
        """
        try:
            # Get geolocation data (cached for 24 hours)
            geo_data = self._get_geolocation(ip_address)
            
            # Create log entry
            RequestLog.objects.create(
                ip_address=ip_address,
                path=request.path,
                method=request.method,
                user_agent=request.META.get('HTTP_USER_AGENT', '')[:500],
                country=geo_data.get('country'),
                city=geo_data.get('city'),
                is_authenticated=request.user.is_authenticated if hasattr(request, 'user') else False
            )
        except Exception as e:
            logger.error(f"Error logging request: {e}")
    
    def _get_geolocation(self, ip_address):
        """
        Get geolocation data for an IP address.
        
        Uses ipinfo.io API (free tier: 50k requests/month).
        Results are cached for 24 hours to minimize API calls.
        
        Returns:
            dict: {'country': str, 'city': str}
        """
        # Check cache first
        cache_key = f'geo:{ip_address}'
        cached_geo = cache.get(cache_key)
        
        if cached_geo:
            return cached_geo
        
        # Skip private/local IPs
        if self._is_private_ip(ip_address):
            geo_data = {'country': 'Local', 'city': 'Local'}
            cache.set(cache_key, geo_data, timeout=settings.IPGEOLOCATION_CACHE_TIMEOUT)
            return geo_data
        
        # Fetch from API
        try:
            # Using ipinfo.io (free tier)
            url = f'https://ipinfo.io/{ip_address}/json'
            
            # Add token if configured
            params = {}
            if settings.IPGEOLOCATION_API_KEY:
                params['token'] = settings.IPGEOLOCATION_API_KEY
            
            response = requests.get(url, params=params, timeout=3)
            
            if response.status_code == 200:
                data = response.json()
                geo_data = {
                    'country': data.get('country', 'Unknown'),
                    'city': data.get('city', 'Unknown')
                }
            else:
                geo_data = {'country': 'Unknown', 'city': 'Unknown'}
                logger.warning(f"Geolocation API returned {response.status_code} for {ip_address}")
        
        except requests.RequestException as e:
            logger.error(f"Geolocation API error: {e}")
            geo_data = {'country': 'Unknown', 'city': 'Unknown'}
        
        # Cache for 24 hours
        cache.set(cache_key, geo_data, timeout=settings.IPGEOLOCATION_CACHE_TIMEOUT)
        
        return geo_data
    
    def _is_private_ip(self, ip_address):
        """
        Check if IP is private/local.
        """
        private_ranges = [
            '127.', '10.', '172.16.', '172.17.', '172.18.', '172.19.',
            '172.20.', '172.21.', '172.22.', '172.23.', '172.24.', '172.25.',
            '172.26.', '172.27.', '172.28.', '172.29.', '172.30.', '172.31.',
            '192.168.', '0.0.0.0', 'localhost'
        ]
        return any(ip_address.startswith(prefix) for prefix in private_ranges)
