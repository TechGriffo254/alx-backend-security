"""
Models for IP tracking, blacklisting, and anomaly detection.

This module contains all database models for the IP tracking system:
- RequestLog: Logs every incoming request with IP, timestamp, path, and geolocation
- BlockedIP: Maintains a blacklist of IPs to block
- SuspiciousIP: Flags IPs detected as suspicious by anomaly detection
"""
from django.db import models
from django.utils import timezone


class RequestLog(models.Model):
    """
    Logs incoming requests with IP address, timestamp, path, and geolocation data.
    
    Used for:
    - Security auditing
    - Traffic analysis
    - Geolocation analytics
    - Anomaly detection
    """
    ip_address = models.GenericIPAddressField(
        verbose_name="IP Address",
        db_index=True,
        help_text="Client IP address"
    )
    timestamp = models.DateTimeField(
        default=timezone.now,
        db_index=True,
        help_text="Request timestamp"
    )
    path = models.CharField(
        max_length=500,
        db_index=True,
        help_text="Request path/URL"
    )
    method = models.CharField(
        max_length=10,
        default='GET',
        help_text="HTTP method (GET, POST, etc.)"
    )
    user_agent = models.TextField(
        blank=True,
        null=True,
        help_text="User agent string"
    )
    country = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        db_index=True,
        help_text="Country from geolocation"
    )
    city = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="City from geolocation"
    )
    is_authenticated = models.BooleanField(
        default=False,
        help_text="Whether user was authenticated"
    )
    
    class Meta:
        ordering = ['-timestamp']
        indexes = [
            models.Index(fields=['ip_address', 'timestamp']),
            models.Index(fields=['timestamp', 'path']),
        ]
        verbose_name = "Request Log"
        verbose_name_plural = "Request Logs"
    
    def __str__(self):
        return f"{self.ip_address} - {self.path} - {self.timestamp}"


class BlockedIP(models.Model):
    """
    Maintains a blacklist of IP addresses to block.
    
    Blocked IPs will receive 403 Forbidden responses.
    Can be managed via Django admin or management commands.
    """
    ip_address = models.GenericIPAddressField(
        unique=True,
        verbose_name="IP Address",
        help_text="IP address to block"
    )
    reason = models.TextField(
        blank=True,
        null=True,
        help_text="Reason for blocking this IP"
    )
    blocked_at = models.DateTimeField(
        default=timezone.now,
        help_text="When this IP was blocked"
    )
    blocked_by = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="Who blocked this IP (admin username or system)"
    )
    is_active = models.BooleanField(
        default=True,
        help_text="Whether this block is currently active"
    )
    
    class Meta:
        ordering = ['-blocked_at']
        verbose_name = "Blocked IP"
        verbose_name_plural = "Blocked IPs"
    
    def __str__(self):
        status = "Active" if self.is_active else "Inactive"
        return f"{self.ip_address} ({status})"


class SuspiciousIP(models.Model):
    """
    Flags IP addresses detected as suspicious by anomaly detection.
    
    IPs are flagged based on:
    - High request volume (exceeding threshold)
    - Suspicious access patterns (sensitive paths)
    - Other anomaly detection criteria
    """
    REASON_CHOICES = [
        ('high_volume', 'High Request Volume'),
        ('sensitive_access', 'Suspicious Path Access'),
        ('rapid_requests', 'Rapid Sequential Requests'),
        ('failed_auth', 'Multiple Failed Authentication Attempts'),
        ('other', 'Other Suspicious Activity'),
    ]
    
    ip_address = models.GenericIPAddressField(
        verbose_name="IP Address",
        db_index=True,
        help_text="Suspicious IP address"
    )
    reason = models.CharField(
        max_length=50,
        choices=REASON_CHOICES,
        default='other',
        help_text="Reason for flagging"
    )
    details = models.TextField(
        blank=True,
        null=True,
        help_text="Additional details about the suspicious activity"
    )
    request_count = models.IntegerField(
        default=0,
        help_text="Number of requests in the detection window"
    )
    detected_at = models.DateTimeField(
        default=timezone.now,
        db_index=True,
        help_text="When this IP was flagged"
    )
    resolved = models.BooleanField(
        default=False,
        help_text="Whether this issue has been resolved/reviewed"
    )
    resolved_at = models.DateTimeField(
        blank=True,
        null=True,
        help_text="When this was resolved"
    )
    resolved_by = models.CharField(
        max_length=100,
        blank=True,
        null=True,
        help_text="Who resolved this (admin username)"
    )
    
    class Meta:
        ordering = ['-detected_at']
        indexes = [
            models.Index(fields=['ip_address', 'resolved']),
            models.Index(fields=['detected_at', 'reason']),
        ]
        verbose_name = "Suspicious IP"
        verbose_name_plural = "Suspicious IPs"
    
    def __str__(self):
        status = "Resolved" if self.resolved else "Active"
        return f"{self.ip_address} - {self.get_reason_display()} ({status})"
