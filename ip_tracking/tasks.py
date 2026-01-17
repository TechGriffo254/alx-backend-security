"""
Celery tasks for IP tracking and anomaly detection.

Task 4: Anomaly Detection
- Runs hourly (configured in celery.py beat_schedule)
- Flags IPs exceeding 100 requests/hour
- Flags IPs accessing sensitive paths frequently
"""
import logging
from datetime import timedelta
from django.utils import timezone
from django.conf import settings
from django.db.models import Count
from celery import shared_task
from .models import RequestLog, SuspiciousIP, BlockedIP

logger = logging.getLogger(__name__)


@shared_task(name='ip_tracking.tasks.detect_anomalies')
def detect_anomalies():
    """
    Detect suspicious IP activity and flag anomalies.
    
    Runs hourly via Celery Beat to:
    1. Identify IPs exceeding request threshold (100/hour)
    2. Identify IPs frequently accessing sensitive paths
    3. Create SuspiciousIP entries for review
    4. Optionally auto-block severe cases
    
    Returns:
        dict: Summary of detected anomalies
    """
    logger.info("Starting anomaly detection task...")
    
    # Define time window (last hour)
    time_window = timezone.now() - timedelta(hours=1)
    threshold = settings.IP_TRACKING_ANOMALY_THRESHOLD
    sensitive_paths = settings.IP_TRACKING_SENSITIVE_PATHS
    
    stats = {
        'high_volume_ips': 0,
        'sensitive_access_ips': 0,
        'total_flagged': 0,
        'auto_blocked': 0
    }
    
    # Task 4.1: Detect high-volume IPs (exceeding threshold)
    high_volume_ips = detect_high_volume_ips(time_window, threshold)
    stats['high_volume_ips'] = len(high_volume_ips)
    
    for ip_data in high_volume_ips:
        flag_suspicious_ip(
            ip_address=ip_data['ip_address'],
            reason='high_volume',
            request_count=ip_data['count'],
            details=f"Exceeded threshold of {threshold} requests/hour with {ip_data['count']} requests"
        )
        stats['total_flagged'] += 1
        
        # Auto-block if severely exceeding threshold (3x)
        if ip_data['count'] > (threshold * 3):
            auto_block_ip(ip_data['ip_address'], f"Auto-blocked: {ip_data['count']} requests in 1 hour")
            stats['auto_blocked'] += 1
    
    # Task 4.2: Detect suspicious access to sensitive paths
    sensitive_access_ips = detect_sensitive_path_access(time_window, sensitive_paths)
    stats['sensitive_access_ips'] = len(sensitive_access_ips)
    
    for ip_data in sensitive_access_ips:
        flag_suspicious_ip(
            ip_address=ip_data['ip_address'],
            reason='sensitive_access',
            request_count=ip_data['count'],
            details=f"Made {ip_data['count']} requests to sensitive paths: {ip_data['paths']}"
        )
        stats['total_flagged'] += 1
    
    logger.info(f"Anomaly detection completed: {stats}")
    return stats


def detect_high_volume_ips(time_window, threshold):
    """
    Find IPs exceeding the request threshold in the time window.
    
    Args:
        time_window (datetime): Start of time window
        threshold (int): Maximum allowed requests
    
    Returns:
        list: IPs with request counts exceeding threshold
    """
    high_volume = RequestLog.objects.filter(
        timestamp__gte=time_window
    ).values('ip_address').annotate(
        count=Count('id')
    ).filter(
        count__gt=threshold
    ).order_by('-count')
    
    return list(high_volume)


def detect_sensitive_path_access(time_window, sensitive_paths, min_requests=5):
    """
    Find IPs frequently accessing sensitive paths.
    
    Args:
        time_window (datetime): Start of time window
        sensitive_paths (list): List of sensitive path patterns
        min_requests (int): Minimum requests to flag
    
    Returns:
        list: IPs with suspicious sensitive path access
    """
    suspicious_ips = []
    
    for path_pattern in sensitive_paths:
        # Find IPs accessing this sensitive path
        access_logs = RequestLog.objects.filter(
            timestamp__gte=time_window,
            path__startswith=path_pattern
        ).values('ip_address').annotate(
            count=Count('id')
        ).filter(
            count__gte=min_requests
        )
        
        for ip_data in access_logs:
            # Get actual paths accessed
            paths_accessed = RequestLog.objects.filter(
                ip_address=ip_data['ip_address'],
                timestamp__gte=time_window,
                path__startswith=path_pattern
            ).values_list('path', flat=True).distinct()[:5]
            
            suspicious_ips.append({
                'ip_address': ip_data['ip_address'],
                'count': ip_data['count'],
                'paths': ', '.join(paths_accessed)
            })
    
    return suspicious_ips


def flag_suspicious_ip(ip_address, reason, request_count, details):
    """
    Create or update a SuspiciousIP entry.
    
    Args:
        ip_address (str): IP address to flag
        reason (str): Reason code (high_volume, sensitive_access, etc.)
        request_count (int): Number of requests in detection window
        details (str): Additional details
    """
    # Check if already flagged recently (within 24 hours)
    recent_flag = SuspiciousIP.objects.filter(
        ip_address=ip_address,
        reason=reason,
        detected_at__gte=timezone.now() - timedelta(hours=24),
        resolved=False
    ).first()
    
    if recent_flag:
        # Update existing flag
        recent_flag.request_count = max(recent_flag.request_count, request_count)
        recent_flag.details = details
        recent_flag.detected_at = timezone.now()
        recent_flag.save()
        logger.info(f"Updated existing flag for {ip_address}")
    else:
        # Create new flag
        SuspiciousIP.objects.create(
            ip_address=ip_address,
            reason=reason,
            request_count=request_count,
            details=details
        )
        logger.warning(f"Flagged suspicious IP: {ip_address} - {reason}")


def auto_block_ip(ip_address, reason):
    """
    Automatically block an IP that severely violates policies.
    
    Args:
        ip_address (str): IP to block
        reason (str): Reason for blocking
    """
    # Check if already blocked
    if BlockedIP.objects.filter(ip_address=ip_address, is_active=True).exists():
        return
    
    BlockedIP.objects.create(
        ip_address=ip_address,
        reason=reason,
        blocked_by='anomaly_detector'
    )
    logger.critical(f"Auto-blocked IP: {ip_address} - {reason}")


@shared_task(name='ip_tracking.tasks.cleanup_old_logs')
def cleanup_old_logs(days=30):
    """
    Clean up old request logs to manage database size.
    
    Args:
        days (int): Delete logs older than this many days
    
    Returns:
        dict: Number of logs deleted
    """
    cutoff_date = timezone.now() - timedelta(days=days)
    
    deleted_count, _ = RequestLog.objects.filter(
        timestamp__lt=cutoff_date
    ).delete()
    
    logger.info(f"Cleaned up {deleted_count} old request logs (older than {days} days)")
    
    return {'deleted_count': deleted_count}


@shared_task(name='ip_tracking.tasks.generate_security_report')
def generate_security_report():
    """
    Generate a security report summary.
    
    Returns:
        dict: Security metrics and statistics
    """
    now = timezone.now()
    last_24h = now - timedelta(hours=24)
    last_7d = now - timedelta(days=7)
    
    report = {
        'timestamp': now.isoformat(),
        'requests_24h': RequestLog.objects.filter(timestamp__gte=last_24h).count(),
        'requests_7d': RequestLog.objects.filter(timestamp__gte=last_7d).count(),
        'blocked_ips': BlockedIP.objects.filter(is_active=True).count(),
        'suspicious_ips_24h': SuspiciousIP.objects.filter(
            detected_at__gte=last_24h,
            resolved=False
        ).count(),
        'suspicious_ips_total': SuspiciousIP.objects.filter(resolved=False).count(),
        'top_countries': list(
            RequestLog.objects.filter(timestamp__gte=last_24h)
            .exclude(country__isnull=True)
            .values('country')
            .annotate(count=Count('id'))
            .order_by('-count')[:5]
        ),
        'top_paths': list(
            RequestLog.objects.filter(timestamp__gte=last_24h)
            .values('path')
            .annotate(count=Count('id'))
            .order_by('-count')[:10]
        )
    }
    
    logger.info(f"Generated security report: {report['requests_24h']} requests in last 24h")
    
    return report
