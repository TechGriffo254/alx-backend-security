"""
Django admin configuration for IP tracking models.
"""
from django.contrib import admin
from django.utils.html import format_html
from .models import RequestLog, BlockedIP, SuspiciousIP


@admin.register(RequestLog)
class RequestLogAdmin(admin.ModelAdmin):
    """Admin interface for RequestLog model."""
    
    list_display = [
        'ip_address', 'method', 'path', 'country', 'city',
        'is_authenticated', 'timestamp'
    ]
    list_filter = [
        'method', 'is_authenticated', 'country', 'timestamp'
    ]
    search_fields = ['ip_address', 'path', 'country', 'city']
    date_hierarchy = 'timestamp'
    readonly_fields = [
        'ip_address', 'timestamp', 'path', 'method',
        'user_agent', 'country', 'city', 'is_authenticated'
    ]
    
    def has_add_permission(self, request):
        return False  # Logs are created automatically
    
    def has_change_permission(self, request, obj=None):
        return False  # Logs should not be modified


@admin.register(BlockedIP)
class BlockedIPAdmin(admin.ModelAdmin):
    """Admin interface for BlockedIP model."""
    
    list_display = [
        'ip_address', 'is_active_colored', 'reason_short',
        'blocked_by', 'blocked_at'
    ]
    list_filter = ['is_active', 'blocked_at']
    search_fields = ['ip_address', 'reason', 'blocked_by']
    date_hierarchy = 'blocked_at'
    readonly_fields = ['blocked_at']
    
    fieldsets = (
        ('IP Information', {
            'fields': ('ip_address', 'is_active')
        }),
        ('Block Details', {
            'fields': ('reason', 'blocked_by', 'blocked_at')
        }),
    )
    
    def is_active_colored(self, obj):
        """Display active status with color."""
        if obj.is_active:
            return format_html(
                '<span style="color: red; font-weight: bold;">● Active</span>'
            )
        return format_html(
            '<span style="color: gray;">○ Inactive</span>'
        )
    is_active_colored.short_description = 'Status'
    
    def reason_short(self, obj):
        """Display truncated reason."""
        if obj.reason and len(obj.reason) > 50:
            return obj.reason[:50] + '...'
        return obj.reason or '-'
    reason_short.short_description = 'Reason'


@admin.register(SuspiciousIP)
class SuspiciousIPAdmin(admin.ModelAdmin):
    """Admin interface for SuspiciousIP model."""
    
    list_display = [
        'ip_address', 'reason_colored', 'request_count',
        'resolved_status', 'detected_at'
    ]
    list_filter = ['reason', 'resolved', 'detected_at']
    search_fields = ['ip_address', 'details', 'resolved_by']
    date_hierarchy = 'detected_at'
    readonly_fields = ['detected_at', 'request_count']
    
    fieldsets = (
        ('IP Information', {
            'fields': ('ip_address', 'reason', 'request_count', 'details')
        }),
        ('Detection Details', {
            'fields': ('detected_at',)
        }),
        ('Resolution', {
            'fields': ('resolved', 'resolved_at', 'resolved_by'),
            'classes': ('collapse',)
        }),
    )
    
    actions = ['mark_as_resolved', 'block_selected_ips']
    
    def reason_colored(self, obj):
        """Display reason with color coding."""
        colors = {
            'high_volume': 'orange',
            'sensitive_access': 'red',
            'rapid_requests': 'darkorange',
            'failed_auth': 'darkred',
            'other': 'gray'
        }
        color = colors.get(obj.reason, 'black')
        return format_html(
            '<span style="color: {}; font-weight: bold;">{}</span>',
            color,
            obj.get_reason_display()
        )
    reason_colored.short_description = 'Reason'
    
    def resolved_status(self, obj):
        """Display resolved status with color."""
        if obj.resolved:
            return format_html(
                '<span style="color: green;">✓ Resolved</span>'
            )
        return format_html(
            '<span style="color: red;">✗ Active</span>'
        )
    resolved_status.short_description = 'Status'
    
    def mark_as_resolved(self, request, queryset):
        """Action to mark selected IPs as resolved."""
        from django.utils import timezone
        count = queryset.update(
            resolved=True,
            resolved_at=timezone.now(),
            resolved_by=request.user.username
        )
        self.message_user(request, f'{count} suspicious IP(s) marked as resolved.')
    mark_as_resolved.short_description = 'Mark selected as resolved'
    
    def block_selected_ips(self, request, queryset):
        """Action to block selected suspicious IPs."""
        from django.core.cache import cache
        blocked_count = 0
        
        for suspicious_ip in queryset:
            # Create blocked IP entry
            BlockedIP.objects.get_or_create(
                ip_address=suspicious_ip.ip_address,
                defaults={
                    'reason': f'Blocked from suspicious activity: {suspicious_ip.get_reason_display()}',
                    'blocked_by': request.user.username
                }
            )
            
            # Invalidate cache
            cache_key = f'blocked_ip:{suspicious_ip.ip_address}'
            cache.set(cache_key, True, timeout=86400)
            
            blocked_count += 1
        
        self.message_user(request, f'{blocked_count} IP(s) have been blocked.')
    block_selected_ips.short_description = 'Block selected IPs'
