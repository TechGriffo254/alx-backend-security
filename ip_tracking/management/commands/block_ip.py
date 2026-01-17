"""
Management command to block an IP address.

Usage:
    python manage.py block_ip <ip_address> [--reason "reason text"]
    python manage.py block_ip 192.168.1.100 --reason "Spam bot detected"
"""
from django.core.management.base import BaseCommand, CommandError
from django.core.cache import cache
from ip_tracking.models import BlockedIP


class Command(BaseCommand):
    help = 'Block an IP address by adding it to the blacklist'
    
    def add_arguments(self, parser):
        parser.add_argument(
            'ip_address',
            type=str,
            help='The IP address to block'
        )
        parser.add_argument(
            '--reason',
            type=str,
            default='Blocked via management command',
            help='Reason for blocking this IP'
        )
        parser.add_argument(
            '--blocked-by',
            type=str,
            default='system',
            help='Username or system that initiated the block'
        )
    
    def handle(self, *args, **options):
        ip_address = options['ip_address']
        reason = options['reason']
        blocked_by = options['blocked_by']
        
        # Validate IP format (basic validation)
        if not self._is_valid_ip(ip_address):
            raise CommandError(f'Invalid IP address format: {ip_address}')
        
        # Check if already blocked
        existing = BlockedIP.objects.filter(ip_address=ip_address).first()
        
        if existing:
            if existing.is_active:
                self.stdout.write(
                    self.style.WARNING(f'IP {ip_address} is already blocked')
                )
                return
            else:
                # Reactivate the block
                existing.is_active = True
                existing.reason = reason
                existing.blocked_by = blocked_by
                existing.save()
                self.stdout.write(
                    self.style.SUCCESS(f'Reactivated block for IP: {ip_address}')
                )
        else:
            # Create new block
            BlockedIP.objects.create(
                ip_address=ip_address,
                reason=reason,
                blocked_by=blocked_by
            )
            self.stdout.write(
                self.style.SUCCESS(f'Successfully blocked IP: {ip_address}')
            )
        
        # Invalidate cache
        cache_key = f'blocked_ip:{ip_address}'
        cache.delete(cache_key)
        cache.set(cache_key, True, timeout=86400)
        
        self.stdout.write(f'Reason: {reason}')
        self.stdout.write(f'Blocked by: {blocked_by}')
    
    def _is_valid_ip(self, ip_address):
        """Basic IP address validation"""
        parts = ip_address.split('.')
        if len(parts) != 4:
            return False
        try:
            return all(0 <= int(part) <= 255 for part in parts)
        except (ValueError, TypeError):
            return False
